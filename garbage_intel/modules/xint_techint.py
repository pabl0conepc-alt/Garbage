"""TECHINT — inteligência técnica (módulo ``xint_techint``).

Extrai inteligência das características técnicas de artefatos e sistemas
a partir de especificações abertas e dados públicos: registros CVE
(CVE.org), fraquezas e padrões de ataque (MITRE CWE/CAPEC/ATT&CK),
cadeia de suprimento de software (deps.dev, PyPI, npm, crates.io,
Maven Central, RustSec, Go Vuln DB, Debian Security Tracker, SPDX),
padrões e registros (IANA, RFC Editor, IEEE OUI, Tranco, Public Suffix
List), web/TLS (MDN Observatory, SSL Labs, CSP, banners), fingerprints
(JARM, JA4/JA4H/JA4S, ClientHello, cifras, SCT, assinaturas de arquivo,
hashes) e infraestrutura/SBOM (PeeringDB, Wappalyzer, HTTP Archive,
inventário de pacotes e risco de supply chain).

Só fontes lícitas, públicas e passivas — com duas exceções ativas
documentadas: ``techint_jarm_fingerprint_compute`` (10 ClientHellos
TLS) e os scans remotos do Observatory/SSL Labs (o scanner remoto
busca o host público; o histórico de scans do Observatory é público).
JARM só roda contra infraestrutura própria, alvo com autorização
documentada ou serviço público; sem varredura em massa. A função
exige ``alvo_autorizado=True`` explícito.

Limitação LGPD (Lei 13.709/2018): nenhuma fonte aqui coleta dado
pessoal. Os únicos nomes que aparecem são mantenedores públicos de
pacotes (crates.io/PyPI/npm) e autores de RFCs — dados já publicados,
sem enriquecimento e sem cruzamento com dados restritos. Nada de busca
facial, nada de doxxing, nada de acesso não autorizado.

Chaves: nenhuma fonte exige chave paga. O HTTP Archive exige conta
Google gratuita para consultar o BigQuery público; a função
correspondente devolve erro explicando isso, com a consulta SQL pronta.
"""

from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import io
import json
import os
import re
import socket
import struct
import time
import zipfile
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode
from xml.etree import ElementTree as ET

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError
from ..offline_guard import assert_network_allowed as _assert_network_allowed

FETCH: Callable[..., FetchResult] = net.fetch

_TIMEOUT = 25.0
_MAX_BYTES = 4 * 1024 * 1024
_BIG_BYTES = 32 * 1024 * 1024
_HUGE_BYTES = 96 * 1024 * 1024

_CVE_HOST = "cveawg.mitre.org"
_CVE_URL = "https://cveawg.mitre.org/api/cve/"
_CWE_HOST = "cwe-api.mitre.org"
_CWE_URL = "https://cwe-api.mitre.org/api/v1/"
_CAPEC_HOST = "capec.mitre.org"
_CAPEC_URL = "https://capec.mitre.org/data/xml/capec_latest.xml.zip"
_GITHUB_RAW_HOST = "raw.githubusercontent.com"
_ATTCK_URL = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
_DEPS_HOST = "api.deps.dev"
_DEPS_URL = "https://api.deps.dev/v3/"
_PYPI_HOST = "pypi.org"
_NPM_HOST = "registry.npmjs.org"
_CRATES_HOST = "crates.io"
_MAVEN_HOST = "search.maven.org"
_MAVEN_URL = "https://search.maven.org/solrsearch/select"
_RUSTSEC_HOST = "rustsec.org"
_RUSTSEC_URL = "https://rustsec.org/advisories/"
_GITHUB_API_HOST = "api.github.com"
_GOVULN_HOST = "vuln.go.dev"
_GOVULN_URL = "https://vuln.go.dev/"
_DEBIAN_HOST = "security-tracker.debian.org"
_DEBIAN_JSON = "https://security-tracker.debian.org/tracker/data/json"
_DEBIAN_PKG = "https://security-tracker.debian.org/tracker/source-package/"
_SPDX_HOST = "spdx.org"
_SPDX_LIST = "https://spdx.org/licenses/licenses.json"
_SPDX_DETAIL = "https://raw.githubusercontent.com/spdx/license-list-data/main/json/details/"
_IANA_HOST = "www.iana.org"
_IANA_BASE = "https://www.iana.org/assignments/"
_RFC_HOST = "www.rfc-editor.org"
_RFC_URL = "https://www.rfc-editor.org/rfc/"
_IEEE_HOST = "standards-oui.ieee.org"
_IEEE_OUI = "https://standards-oui.ieee.org/oui/oui.csv"
_TRANCO_HOST = "tranco-list.eu"
_TRANCO_ZIP = "https://tranco-list.eu/top-1m.csv.zip"
_PSL_HOST = "publicsuffix.org"
_PSL_URL = "https://publicsuffix.org/list/public_suffix_list.dat"
_OBS_HOST = "observatory-api.mdn.mozilla.net"
_OBS_URL = "https://observatory-api.mdn.mozilla.net/api/v2/"
_SSLLABS_HOST = "api.ssllabs.com"
_SSLLABS_URL = "https://api.ssllabs.com/api/v3/analyze"
_PEERINGDB_HOST = "www.peeringdb.com"
_PEERINGDB_URL = "https://www.peeringdb.com/api/"
_WAPPALYZER_HOST = "raw.githubusercontent.com"
_WAPPALYZER_BASE = "https://raw.githubusercontent.com/AliasIO/wappalyzer/master/src/technologies/"
_JA4_CSV_HOST = "raw.githubusercontent.com"
_JA4_CSV_URL = "https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4.csv"
_CT_LOG_LIST_HOST = "www.gstatic.com"
_CT_LOG_LIST = "https://www.gstatic.com/ct/log_list/v3/log_list.json"

_CVE_RE = re.compile(r"\ACVE-\d{4}-\d{4,}\Z")
_CWE_RE = re.compile(r"\ACWE-\d+\Z")
_RUSTSEC_RE = re.compile(r"\ARUSTSEC-\d{4}-\d{4}\Z")
_ATTACK_RE = re.compile(r"\AT\d{4}(\.\d{3})?\Z")
_HEX_RE = re.compile(r"\A[0-9a-fA-F]+\Z")
_MAC_RE = re.compile(r"\A[0-9A-Fa-f]{2}([:.\-]?[0-9A-Fa-f]{2}){2,5}\Z")


# ---------------------------------------------------------------------------
# Auxiliares


def _now_iso() -> str:
    """Instante atual em UTC (ISO 8601)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _fail(
    source: str,
    error: str,
    *,
    status: int | None = None,
    rate_limited: bool = False,
    retry_after: int | None = None,
) -> dict[str, Any]:
    """Monta o retorno de erro remoto (nunca levanta exceção)."""
    result: dict[str, Any] = {"source": source, "ok": False, "error": error}
    if status is not None:
        result["status"] = status
    if rate_limited:
        result["rate_limited"] = True
    if retry_after is not None:
        result["retry_after"] = retry_after
    return result


def _ok(source: str, **fields: Any) -> dict[str, Any]:
    """Monta o retorno de sucesso: sempre com ``source``, ``ok`` e data."""
    result: dict[str, Any] = {"source": source, "ok": True, "coletado_em": _now_iso()}
    result.update(fields)
    return result


def _header(result: FetchResult, name: str) -> str | None:
    """Lê um cabeçalho sem depender da caixa (case-insensitive)."""
    wanted = name.lower()
    for key, value in (result.headers or {}).items():
        if key.lower() == wanted:
            return value
    return None


def _fetch(
    source: str,
    url: str,
    host: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_BYTES,
    method: str = "GET",
    body: bytes | None = None,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Um GET/POST via FETCH; devolve (resultado, None) ou (None, erro)."""
    try:
        result = FETCH(
            url,
            method=method,
            headers=headers,
            body=body,
            allowed_hosts=(host,),
            max_bytes=max_bytes,
            timeout=_TIMEOUT,
        )
    except NetworkError as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    if result.status == 429:
        raw = _header(result, "Retry-After")
        try:
            retry_after = int(raw.strip()) if raw else None
        except ValueError:
            retry_after = None
        return None, _fail(
            source,
            f"{source} limitou a requisição (HTTP 429)",
            status=429,
            rate_limited=True,
            retry_after=retry_after,
        )
    if result.status == 404:
        return None, _fail(source, f"registro não encontrado em {source} (HTTP 404)", status=404)
    if result.status >= 400:
        return None, _fail(source, f"{source} respondeu HTTP {result.status}", status=result.status)
    return result, None


def _fetch_json(
    source: str,
    url: str,
    host: str,
    *,
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_BYTES,
) -> tuple[Any | None, dict[str, Any] | None]:
    """GET JSON via FETCH; devolve (dados, None) ou (None, erro)."""
    result, error = _fetch(source, url, host, headers=headers, max_bytes=max_bytes)
    if error is not None:
        return None, error
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, _fail(source, f"{source} devolveu JSON inválido: {exc}")


def _fetch_text(
    source: str,
    url: str,
    host: str,
    *,
    max_bytes: int = _MAX_BYTES,
) -> tuple[str | None, dict[str, Any] | None]:
    """GET texto via FETCH; devolve (texto, None) ou (None, erro)."""
    result, error = _fetch(source, url, host, max_bytes=max_bytes)
    if error is not None:
        return None, error
    return result.body.decode("utf-8", errors="replace"), None


def _as_list(data: Any) -> list[Any]:
    """Normaliza um payload para lista."""
    if isinstance(data, list):
        return data
    if data is None:
        return []
    return [data]


def _to_float(value: Any, default: float | None = None) -> float | None:
    """Converte para float; devolve ``default`` quando inválido."""
    if value is None or value == "":
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _to_int(value: Any, default: int | None = None) -> int | None:
    """Converte para int; devolve ``default`` quando inválido."""
    result = _to_float(value)
    return default if result is None else int(result)


def _first(dados: dict[str, Any], *keys: str) -> Any:
    """Primeiro valor presente entre as chaves candidatas (case-insensitive)."""
    lowered = {str(k).lower(): v for k, v in dados.items()}
    for key in keys:
        if key.lower() in lowered:
            return lowered[key.lower()]
    return None


def _validate_nonempty(value: object, *, label: str = "o valor") -> str:
    """Valida uma string não vazia (limite 200 caracteres)."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label} precisa ser uma string não vazia")
    clean = value.strip()
    if len(clean) > 200:
        raise ValidationError(f"{label} excede 200 caracteres")
    return clean


def _validate_limit(value: object, *, default: int = 50, maximum: int = 1000) -> int:
    """Valida um limite de resultados (1..maximum)."""
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(1, min(maximum, number))


def _validate_host(value: object, *, label: str = "o host") -> str:
    """Valida um hostname ou IP (sem esquema, sem caminho)."""
    host = _validate_nonempty(value, label=label).lower()
    if "://" in host or "/" in host or ":" in host and host.count(":") > 1:
        raise ValidationError(f"{label} inválido: {value!r} (esperado só hostname ou IP)")
    if not re.match(r"\A[A-Za-z0-9._-]+\Z", host):
        raise ValidationError(f"{label} inválido: {value!r}")
    return host


def _text_of(value: Any) -> str:
    """Extrai texto de um nó (string, dict com #text, ou lista)."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return str(value.get("#text") or value.get("text") or "")
    if isinstance(value, list):
        return " ".join(_text_of(v) for v in value)
    return "" if value is None else str(value)


def _parse_csv_text(text: str, *, delimiter: str = ",") -> list[dict[str, str]]:
    """Parseia CSV em texto; devolve lista de dicionários por linha."""
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    rows: list[dict[str, str]] = []
    for row in reader:
        clean = {str(k).strip(): ("" if v is None else str(v).strip()) for k, v in row.items() if k}
        if any(clean.values()):
            rows.append(clean)
    return rows


def _semver_parts(version: str) -> tuple[int, ...]:
    """Versão semântica em tupla de inteiros (para comparação)."""
    base = str(version).strip().lstrip("v").split("-")[0].split("+")[0]
    parts: list[int] = []
    for chunk in base.split("."):
        try:
            parts.append(int(chunk))
        except ValueError:
            parts.append(0)
    return tuple(parts) if parts else (0,)


def _semver_lt(a: str, b: str) -> bool:
    """True quando a versão ``a`` é menor que ``b`` (semver simples)."""
    pa, pb = _semver_parts(a), _semver_parts(b)
    length = max(len(pa), len(pb))
    pa += (0,) * (length - len(pa))
    pb += (0,) * (length - len(pb))
    return pa < pb


# ---------------------------------------------------------------------------
# Vulnerabilidades e fraquezas — CVE.org / CWE / CAPEC / ATT&CK


def _validate_cve(cve_id: object) -> str:
    """Normaliza e valida um identificador CVE."""
    if not isinstance(cve_id, str):
        raise ValidationError("o CVE precisa ser uma string (ex.: 'CVE-2024-1234')")
    clean = cve_id.strip().upper()
    if not _CVE_RE.match(clean):
        raise ValidationError(f"CVE inválido: {cve_id!r} (esperado 'CVE-AAAA-NNNN')")
    return clean


def techint_cve_record_fetch(cve_id: str) -> dict[str, Any]:
    """Registro CVE canônico em JSON 5.x (CVE.org / MITRE, sem chave)."""
    cve = _validate_cve(cve_id)
    data, error = _fetch_json("cve_org", f"{_CVE_URL}{cve}", _CVE_HOST)
    if error is not None:
        return error
    container = ((data or {}).get("containers", {}) or {}).get("cna", {}) or {}
    afetados: list[dict[str, Any]] = []
    for produto in _as_list(container.get("affected")):
        afetados.append({
            "fornecedor": produto.get("vendor"),
            "produto": produto.get("product"),
            "versoes": produto.get("versions"),
        })
    metricas: list[dict[str, Any]] = []
    for metrica in _as_list(container.get("metrics")):
        for chave, valor in (metrica or {}).items():
            if isinstance(valor, dict):
                metricas.append({"sistema": chave, "pontuacao": valor.get("baseScore"),
                                 "severidade": valor.get("baseSeverity"),
                                 "vetor": valor.get("vectorString")})
    return _ok(
        "cve_org",
        cve=cve,
        estado=((data or {}).get("cveMetadata", {}) or {}).get("state"),
        atribuidor=((data or {}).get("cveMetadata", {}) or {}).get("assignerShortName"),
        data_publicacao=((data or {}).get("cveMetadata", {}) or {}).get("datePublished"),
        descricao=_text_of(_as_list(container.get("descriptions"))[0].get("value")
                           if _as_list(container.get("descriptions")) else None),
        afetados=afetados,
        referencias=[r.get("url") for r in _as_list(container.get("references")) if isinstance(r, dict)],
        metricas=metricas,
        registro=data,
    )


def _validate_cwe(cwe_id: object) -> int:
    """Normaliza um CWE (aceita 'CWE-79' ou 79) para inteiro."""
    if isinstance(cwe_id, int):
        numero = cwe_id
    elif isinstance(cwe_id, str) and _CWE_RE.match(cwe_id.strip().upper()):
        numero = int(cwe_id.strip().upper()[4:])
    elif isinstance(cwe_id, str) and cwe_id.strip().isdigit():
        numero = int(cwe_id.strip())
    else:
        raise ValidationError(f"CWE inválido: {cwe_id!r} (esperado 'CWE-NNN' ou NNN)")
    if numero <= 0:
        raise ValidationError(f"CWE inválido: {cwe_id!r}")
    return numero


def _cwe_weakness_fields(data: dict[str, Any]) -> dict[str, Any]:
    """Extrai os campos úteis de uma resposta da CWE REST API."""
    fraqueza = data.get("Weakness") or data.get("weakness") or data
    if not isinstance(fraqueza, dict):
        return {}
    descricao = fraqueza.get("Description")
    if isinstance(descricao, dict):
        descricao = descricao.get("text") or descricao.get("#text")
    consequencias: list[str] = []
    for item in _as_list((fraqueza.get("Common_Consequences") or {}).get("Consequence")):
        if isinstance(item, dict):
            consequencias.append(_text_of(item.get("Description")) or str(item.get("Scope") or ""))
    mitigacoes: list[str] = []
    for item in _as_list((fraqueza.get("Potential_Mitigations") or {}).get("Mitigation")):
        if isinstance(item, dict):
            mitigacoes.append(_text_of(item.get("Description")))
    return {
        "cwe_id": f"CWE-{fraqueza.get('ID') or fraqueza.get('id')}",
        "nome": fraqueza.get("Name") or fraqueza.get("name"),
        "descricao": descricao,
        "abstracao": fraqueza.get("Abstraction"),
        "estrutura": fraqueza.get("Structure"),
        "status": fraqueza.get("Status"),
        "consequencias": [c for c in consequencias if c],
        "mitigacoes": [m for m in mitigacoes if m],
        "plataformas": fraqueza.get("Applicable_Platforms"),
    }


def techint_cwe_lookup(cwe_id: int | str) -> dict[str, Any]:
    """Fraqueza CWE completa por ID (MITRE CWE REST API, sem chave)."""
    numero = _validate_cwe(cwe_id)
    data, error = _fetch_json("mitre_cwe", f"{_CWE_URL}weakness/{numero}", _CWE_HOST)
    if error is not None:
        return error
    campos = _cwe_weakness_fields(data if isinstance(data, dict) else {})
    if not campos.get("nome") and not campos.get("cwe_id"):
        return _fail("mitre_cwe", f"CWE-{numero} não encontrado na API do MITRE")
    return _ok("mitre_cwe", **campos)


def techint_cwe_top25() -> dict[str, Any]:
    """Top 25 fraquezas mais perigosas (lista oficial, visão 1304 do CWE)."""
    data, error = _fetch_json("mitre_cwe", f"{_CWE_URL}view/1304", _CWE_HOST)
    if error is not None:
        return error
    view = data.get("View") or data.get("view") or data
    membros: list[dict[str, Any]] = []
    for item in _as_list((view or {}).get("Members") or (view or {}).get("members")):
        if isinstance(item, dict):
            membros.append({
                "posicao": len(membros) + 1,
                "cwe_id": f"CWE-{item.get('CWE_ID') or item.get('cwe_id') or item.get('ID')}",
                "nome": item.get("Name") or item.get("name"),
            })
    if not membros:
        # A visão pode vir como lista de objetos com outra chave.
        for item in _as_list(data):
            if isinstance(item, dict) and item.get("CWE_ID"):
                membros.append({"posicao": len(membros) + 1,
                                "cwe_id": f"CWE-{item['CWE_ID']}",
                                "nome": item.get("Name")})
    return _ok("mitre_cwe", top25=membros, total=len(membros),
               fonte_lista="CWE Top 25 Most Dangerous Software Weaknesses (visão 1304)")


def techint_cwe_ancestors(cwe_id: int | str, visao: str = "1000") -> dict[str, Any]:
    """Hierarquia acima de uma fraqueza (visão 1000, CWE REST API)."""
    numero = _validate_cwe(cwe_id)
    view = _validate_nonempty(visao, label="a visão")
    if not view.isdigit():
        raise ValidationError(f"visão inválida: {visao!r} (esperado número, ex.: '1000')")
    data, error = _fetch_json(
        "mitre_cwe",
        f"{_CWE_URL}cwe/{numero}/ancestors?view={view}",
        _CWE_HOST,
    )
    if error is not None:
        return error
    ancestrais: list[dict[str, Any]] = []
    for item in _as_list(data):
        if isinstance(item, dict):
            ancestrais.append({
                "cwe_id": f"CWE-{item.get('ID') or item.get('id') or item.get('CWE_ID')}",
                "nome": item.get("Name") or item.get("name"),
                "niveis_acima": _to_int(item.get("Levels") or item.get("levels")),
            })
    return _ok("mitre_cwe", cwe_id=f"CWE-{numero}", visao=view,
               ancestrais=ancestrais, total=len(ancestrais))


def _capec_zip() -> tuple[ET.Element | None, dict[str, Any] | None]:
    """Baixa o XML do CAPEC (ZIP) e devolve a raiz parseada."""
    result, error = _fetch("mitre_capec", _CAPEC_URL, _CAPEC_HOST, max_bytes=_HUGE_BYTES)
    if error is not None:
        return None, error
    try:
        arquivo = zipfile.ZipFile(io.BytesIO(result.body))
        nome_xml = next((n for n in arquivo.namelist() if n.lower().endswith(".xml")), None)
        if nome_xml is None:
            return None, _fail("mitre_capec", "o ZIP do CAPEC não contém XML")
        return ET.fromstring(arquivo.read(nome_xml).decode("utf-8", errors="replace")), None
    except (zipfile.BadZipFile, ET.ParseError) as exc:
        return None, _fail("mitre_capec", f"o CAPEC devolveu um arquivo inválido: {exc}")


def techint_capec_attack_pattern(capec_id: int | str) -> dict[str, Any]:
    """Padrão de ataque CAPEC por ID (download do XML oficial, sem chave)."""
    try:
        numero = int(capec_id) if isinstance(capec_id, str) and capec_id.strip().isdigit() else int(capec_id)
    except (TypeError, ValueError):
        raise ValidationError(f"CAPEC inválido: {capec_id!r} (esperado inteiro)") from None
    if numero <= 0:
        raise ValidationError(f"CAPEC inválido: {capec_id!r}")
    root, error = _capec_zip()
    if error is not None:
        return error
    ns = {"c": "http://capec.mitre.org/capec-3"}
    for padrao in root.iter():
        if padrao.tag.split("}")[-1] != "Attack_Pattern":
            continue
        if str(padrao.get("ID")) != str(numero):
            continue
        texto: dict[str, str] = {}
        for filho in padrao.iter():
            nome_tag = filho.tag.split("}")[-1]
            if nome_tag in ("Description", "Summary", "Prerequisites", "Mitigations", "Name"):
                texto.setdefault(nome_tag, (filho.text or "").strip())
        return _ok(
            "mitre_capec",
            capec_id=f"CAPEC-{numero}",
            nome=texto.get("Name") or padrao.get("Name"),
            descricao=texto.get("Description") or texto.get("Summary"),
            pre_requisitos=texto.get("Prerequisites"),
            mitigacoes=texto.get("Mitigations"),
            status=padrao.get("Status"),
        )
    return _fail("mitre_capec", f"CAPEC-{numero} não encontrado no catálogo")


def _attack_bundle() -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Baixa o dataset STIX 2.1 do MITRE ATT&CK (enterprise-attack.json)."""
    return _fetch_json("mitre_attack", _ATTCK_URL, _GITHUB_RAW_HOST, max_bytes=_HUGE_BYTES)


def _attack_external_id(obj: dict[str, Any]) -> str | None:
    """ID ATT&CK (Txxxx) de um objeto STIX."""
    for ref in _as_list(obj.get("external_references")):
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            return ref.get("external_id")
    return None


def techint_attack_technique_lookup(technique_id: str) -> dict[str, Any]:
    """Técnica ATT&CK por ID, com tática e plataformas (STIX, sem chave)."""
    codigo = _validate_nonempty(technique_id, label="a technique_id").upper()
    if not _ATTACK_RE.match(codigo):
        raise ValidationError(f"técnica inválida: {technique_id!r} (esperado 'TNNNN' ou 'TNNNN.NNN')")
    data, error = _attack_bundle()
    if error is not None:
        return error
    for obj in _as_list((data or {}).get("objects")):
        if not isinstance(obj, dict) or obj.get("type") != "attack-pattern":
            continue
        if _attack_external_id(obj) != codigo:
            continue
        tatica = None
        for fase in _as_list(obj.get("kill_chain_phases")):
            if isinstance(fase, dict):
                tatica = fase.get("phase_name")
                break
        return _ok(
            "mitre_attack",
            technique_id=codigo,
            nome=obj.get("name"),
            tatica=tatica,
            plataformas=_as_list(obj.get("x_mitre_platforms")),
            descricao=obj.get("description"),
            deteccao=obj.get("x_mitre_detection"),
            revocada=bool(obj.get("revoked")),
            obsoleta=bool(obj.get("x_mitre_deprecated")),
        )
    return _fail("mitre_attack", f"técnica {codigo} não encontrada no ATT&CK Enterprise")


def techint_attack_tactic_list() -> dict[str, Any]:
    """Táticas ATT&CK com suas técnicas (STIX, sem chave)."""
    data, error = _attack_bundle()
    if error is not None:
        return error
    taticas: dict[str, dict[str, Any]] = {}
    tecnicas_por_tatica: dict[str, list[dict[str, str]]] = {}
    for obj in _as_list((data or {}).get("objects")):
        if not isinstance(obj, dict):
            continue
        if obj.get("type") == "x-mitre-tactic":
            nome = obj.get("name")
            if nome:
                taticas[nome] = {
                    "tatica": nome,
                    "descricao": obj.get("description"),
                    "id_curto": (obj.get("x_mitre_shortname") or ""),
                }
        elif obj.get("type") == "attack-pattern":
            codigo = _attack_external_id(obj)
            if not codigo:
                continue
            for fase in _as_list(obj.get("kill_chain_phases")):
                if isinstance(fase, dict) and fase.get("phase_name"):
                    tecnicas_por_tatica.setdefault(fase["phase_name"], []).append(
                        {"technique_id": codigo, "nome": obj.get("name")})
    saida: list[dict[str, Any]] = []
    for nome, info in taticas.items():
        chave = info["id_curto"] or nome
        tecnicas = tecnicas_por_tatica.get(chave, [])
        saida.append({**info, "tecnicas": sorted(tecnicas, key=lambda t: t["technique_id"]),
                      "total_tecnicas": len(tecnicas)})
    saida.sort(key=lambda t: t["tatica"])
    return _ok("mitre_attack", taticas=saida, total=len(saida))


# ---------------------------------------------------------------------------
# Cadeia de suprimento — deps.dev / registros / RustSec / Go / Debian / SPDX


_DEPS_SYSTEMS = ("go", "maven", "npm", "pypi", "cargo")


def _validate_deps_system(sistema: object) -> str:
    """Valida um sistema do deps.dev (go, maven, npm, pypi, cargo)."""
    nome = _validate_nonempty(sistema, label="o sistema").lower()
    if nome not in _DEPS_SYSTEMS:
        raise ValidationError(f"sistema inválido: {sistema!r} (esperado go, maven, npm, pypi ou cargo)")
    return nome


def techint_deps_package_lookup(sistema: str, nome: str) -> dict[str, Any]:
    """Pacote no deps.dev: versões, licenças, projeto (sem chave)."""
    system = _validate_deps_system(sistema)
    package = _validate_nonempty(nome, label="o nome do pacote")
    data, error = _fetch_json(
        "deps_dev",
        f"{_DEPS_URL}systems/{system}/packages/{quote(package, safe='')}",
        _DEPS_HOST,
    )
    if error is not None:
        return error
    versoes: list[dict[str, Any]] = []
    for versao in _as_list((data or {}).get("versions")):
        versoes.append({
            "versao": versao.get("versionKey", {}).get("version"),
            "licencas": _as_list(versao.get("licenses")),
            "publicada_em": versao.get("publishedAt"),
        })
    return _ok(
        "deps_dev",
        sistema=system,
        pacote=package,
        versoes=versoes,
        total_versoes=len(versoes),
        versao_padrao=((data or {}).get("versionKey", {}) or {}).get("version"),
        projeto=((data or {}).get("project", {}) or {}).get("homepage"),
    )


def techint_deps_dependencies(sistema: str, nome: str, versao: str) -> dict[str, Any]:
    """Grafo de dependências de uma versão (diretas e transitivas, deps.dev)."""
    system = _validate_deps_system(sistema)
    package = _validate_nonempty(nome, label="o nome do pacote")
    version = _validate_nonempty(versao, label="a versão")
    data, error = _fetch_json(
        "deps_dev",
        f"{_DEPS_URL}systems/{system}/packages/{quote(package, safe='')}"
        f"/versions/{quote(version, safe='')}/dependencies",
        _DEPS_HOST,
    )
    if error is not None:
        return error
    diretas: list[dict[str, Any]] = []
    transitivas: list[dict[str, Any]] = []
    for no in _as_list((data or {}).get("nodes")):
        entrada = {
            "sistema": (no.get("versionKey", {}) or {}).get("system"),
            "pacote": (no.get("versionKey", {}) or {}).get("name"),
            "versao": (no.get("versionKey", {}) or {}).get("version"),
            "relacao": no.get("relation"),
        }
        arestas = _as_list(no.get("edges"))
        if any(e.get("relation") == "DIRECT" for e in arestas if isinstance(e, dict)):
            diretas.append(entrada)
        else:
            transitivas.append(entrada)
    profundidade = 0
    for no in _as_list((data or {}).get("nodes")):
        profundidade = max(profundidade, len(_as_list(no.get("edges"))))
    return _ok("deps_dev", sistema=system, pacote=package, versao=version,
               diretas=diretas, transitivas=transitivas,
               total_diretas=len(diretas), total_transitivas=len(transitivas),
               profundidade_maxima=profundidade)


def techint_deps_advisory_impact(advisory_id: str) -> dict[str, Any]:
    """Impacto de um advisory: versões afetadas (deps.dev, sem chave)."""
    advisory = _validate_nonempty(advisory_id, label="o advisory_id").upper()
    if not re.match(r"\A[A-Z0-9-]+\Z", advisory):
        raise ValidationError(f"advisory_id inválido: {advisory_id!r}")
    data, error = _fetch_json(
        "deps_dev",
        f"{_DEPS_URL}advisories/{quote(advisory, safe='')}",
        _DEPS_HOST,
    )
    if error is not None:
        return error
    afetados: list[dict[str, Any]] = []
    for pacote in _as_list((data or {}).get("affectedPackages")):
        afetados.append({
            "sistema": (pacote.get("versionKey", {}) or {}).get("system"),
            "pacote": (pacote.get("versionKey", {}) or {}).get("name"),
            "versoes_afetadas": pacote.get("affectedVersions"),
            "corrigido_em": pacote.get("fixedVersion"),
        })
    return _ok(
        "deps_dev",
        advisory_id=advisory,
        titulo=(data or {}).get("title"),
        resumo=(data or {}).get("summary"),
        severidade=(data or {}).get("severity"),
        publicado_em=(data or {}).get("publishedAt"),
        pacotes_afetados=afetados,
        total_pacotes=len(afetados),
    )


def techint_deps_hash_lookup(sha256: str) -> dict[str, Any]:
    """Hash de arquivo → versões de pacotes que o contêm (deps.dev)."""
    digest = _validate_nonempty(sha256, label="o sha256").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValidationError("sha256 inválido (esperado 64 hexadecimais)")
    data, error = _fetch_json(
        "deps_dev",
        f"{_DEPS_URL}query?hash={digest}",
        _DEPS_HOST,
    )
    if error is not None:
        return error
    versoes: list[dict[str, Any]] = []
    for versao in _as_list((data or {}).get("versions")):
        chave = versao.get("versionKey", {}) or {}
        versoes.append({"sistema": chave.get("system"), "pacote": chave.get("name"),
                        "versao": chave.get("version")})
    return _ok("deps_dev", sha256=digest, versoes=versoes, total=len(versoes))


def techint_pypi_package_info(nome: str) -> dict[str, Any]:
    """Pacote PyPI: releases, arquivos, hashes, yanked (JSON API, sem chave)."""
    package = _validate_nonempty(nome, label="o nome do pacote")
    if not re.match(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z", package):
        raise ValidationError(f"nome de pacote inválido: {nome!r}")
    data, error = _fetch_json(
        "pypi",
        f"https://{_PYPI_HOST}/pypi/{quote(package, safe='')}/json",
        _PYPI_HOST,
    )
    if error is not None:
        return error
    info = (data or {}).get("info", {}) or {}
    arquivos: list[dict[str, Any]] = []
    for arquivo in _as_list((data or {}).get("urls")):
        arquivos.append({
            "nome_arquivo": arquivo.get("filename"),
            "url": arquivo.get("url"),
            "sha256": (arquivo.get("digests", {}) or {}).get("sha256"),
            "md5": (arquivo.get("digests", {}) or {}).get("md5"),
            "yanked": bool(arquivo.get("yanked")),
        })
    releases = {versao: bool(dados and dados[0].get("yanked"))
                for versao, dados in ((data or {}).get("releases", {}) or {}).items()}
    return _ok(
        "pypi",
        pacote=package,
        versao_atual=info.get("version"),
        resumo=info.get("summary"),
        licenca=info.get("license"),
        autor=info.get("author"),
        pagina=info.get("home_page"),
        releases=sorted(releases),
        yanked=[v for v, y in releases.items() if y],
        arquivos=arquivos,
    )


def techint_npm_package_info(nome: str) -> dict[str, Any]:
    """Pacote npm: versões, dependências, tarballs (registry, sem chave)."""
    package = _validate_nonempty(nome, label="o nome do pacote")
    if not re.match(r"\A(@[A-Za-z0-9._-]+/)?[A-Za-z0-9][A-Za-z0-9._-]*\Z", package):
        raise ValidationError(f"nome de pacote inválido: {nome!r}")
    data, error = _fetch_json(
        "npm_registry",
        f"https://{_NPM_HOST}/{quote(package, safe='@/')}",
        _NPM_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    versoes = (data or {}).get("versions", {}) or {}
    atual = ((data or {}).get("dist-tags", {}) or {}).get("latest")
    detalhe_atual = versoes.get(atual, {}) if atual else {}
    return _ok(
        "npm_registry",
        pacote=package,
        versao_atual=atual,
        descricao=(data or {}).get("description"),
        licenca=detalhe_atual.get("license"),
        versoes=sorted(versoes),
        dependencias=detalhe_atual.get("dependencies", {}),
        dependencias_dev=detalhe_atual.get("devDependencies", {}),
        tarball=((detalhe_atual.get("dist", {}) or {}).get("tarball")),
        sha512=((detalhe_atual.get("dist", {}) or {}).get("integrity")),
    )


def techint_crates_package_info(nome: str) -> dict[str, Any]:
    """Crate Rust: versões, donos, downloads (crates.io API, sem chave)."""
    crate = _validate_nonempty(nome, label="o nome do crate").lower()
    if not re.match(r"\A[a-z0-9][a-z0-9_-]*\Z", crate):
        raise ValidationError(f"nome de crate inválido: {nome!r}")
    data, error = _fetch_json(
        "crates_io",
        f"https://{_CRATES_HOST}/api/v1/crates/{quote(crate, safe='')}",
        _CRATES_HOST,
    )
    if error is not None:
        return error
    info = (data or {}).get("crate", {}) or {}
    versoes = [v.get("num") for v in _as_list((data or {}).get("versions"))]
    donos = [d.get("login") or d.get("name") for d in _as_list((data or {}).get("owners"))]
    return _ok(
        "crates_io",
        crate=crate,
        versao_atual=info.get("max_version"),
        descricao=info.get("description"),
        licenca=info.get("license"),
        versoes=sorted(versoes),
        donos=[d for d in donos if d],
        downloads=info.get("downloads"),
        pagina=info.get("homepage"),
        repositorio=info.get("repository"),
    )


def techint_maven_artifact_search(
    group_id: str | None = None,
    artifact_id: str | None = None,
    versao: str | None = None,
    limite: int = 20,
) -> dict[str, Any]:
    """Busca artefato no Maven Central (Search API, sem chave)."""
    if not group_id and not artifact_id:
        raise ValidationError("informe group_id ou artifact_id")
    termos: list[str] = []
    if group_id:
        termos.append(f"g:{_validate_nonempty(group_id, label='o group_id')}")
    if artifact_id:
        termos.append(f"a:{_validate_nonempty(artifact_id, label='o artifact_id')}")
    if versao:
        termos.append(f"v:{_validate_nonempty(versao, label='a versão')}")
    params = {"q": " AND ".join(termos), "rows": str(_validate_limit(limite)),
              "wt": "json"}
    data, error = _fetch_json(
        "maven_central",
        f"{_MAVEN_URL}?{urlencode(params)}",
        _MAVEN_HOST,
    )
    if error is not None:
        return error
    artefatos: list[dict[str, Any]] = []
    for doc in _as_list(((data or {}).get("response", {}) or {}).get("docs")):
        artefatos.append({
            "group_id": doc.get("g"),
            "artifact_id": doc.get("a"),
            "versao": doc.get("latestVersion"),
            "versoes": doc.get("versionCount"),
            "sha1": doc.get("sha1"),
            "empacotamento": doc.get("p"),
            "atualizado_em": doc.get("timestamp"),
        })
    return _ok("maven_central", artefatos=artefatos, total=len(artefatos),
               total_encontrado=((data or {}).get("response", {}) or {}).get("numFound"))


def techint_rustsec_advisory_lookup(advisory_id: str) -> dict[str, Any]:
    """Advisory RustSec por ID (rustsec.org, JSON, sem chave)."""
    advisory = _validate_nonempty(advisory_id, label="o advisory_id").upper()
    if not _RUSTSEC_RE.match(advisory):
        raise ValidationError(f"advisory inválido: {advisory_id!r} (esperado 'RUSTSEC-AAAA-NNNN')")
    data, error = _fetch_json(
        "rustsec",
        f"{_RUSTSEC_URL}{advisory}.json",
        _RUSTSEC_HOST,
    )
    if error is not None:
        return error
    return _ok(
        "rustsec",
        advisory_id=advisory,
        titulo=(data or {}).get("title"),
        crate=((data or {}).get("package", {}) or {}).get("name"),
        versoes_afetadas=(data or {}).get("versions"),
        descricao=(data or {}).get("description"),
        data_publicacao=(data or {}).get("date"),
        corrigido_em=(data or {}).get("patched"),
        aliases=_as_list((data or {}).get("aliases")),
        referencias=_as_list((data or {}).get("references")),
        severidade=(data or {}).get("severity"),
    )


def techint_rustsec_advisory_search(crate: str) -> dict[str, Any]:
    """Advisories RustSec de um crate (índice do repositório, GitHub API)."""
    nome = _validate_nonempty(crate, label="o crate").lower()
    if not re.match(r"\A[a-z0-9][a-z0-9_-]*\Z", nome):
        raise ValidationError(f"nome de crate inválido: {crate!r}")
    data, error = _fetch_json(
        "rustsec",
        f"https://{_GITHUB_API_HOST}/repos/RustSec/advisory-db/contents/crates/{quote(nome, safe='')}",
        _GITHUB_API_HOST,
    )
    if error is not None:
        return error
    advisories: list[dict[str, Any]] = []
    for item in _as_list(data):
        if not isinstance(item, dict):
            continue
        nome_arquivo = str(item.get("name") or "")
        if nome_arquivo.endswith(".md"):
            advisories.append({
                "advisory_id": nome_arquivo[:-3],
                "url": item.get("html_url"),
                "caminho": item.get("path"),
            })
    advisories.sort(key=lambda a: a["advisory_id"])
    return _ok("rustsec", crate=nome, advisories=advisories, total=len(advisories))


def techint_go_vuln_check(modulo: str, versao: str) -> dict[str, Any]:
    """Vulns conhecidas de um módulo Go numa versão (Go Vuln DB, sem chave).

    Lê o índice de módulos (``/index/modules.json``) e compara a versão
    informada com a versão corrigida de cada vuln (semver).
    """
    module = _validate_nonempty(modulo, label="o módulo")
    version = _validate_nonempty(versao, label="a versão")
    data, error = _fetch_json(
        "go_vulndb",
        f"{_GOVULN_URL}index/modules.json",
        _GOVULN_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    vulns: list[dict[str, Any]] = []
    encontrado = False
    for entrada in _as_list(data):
        if not isinstance(entrada, dict) or entrada.get("path") != module:
            continue
        encontrado = True
        for vuln in _as_list(entrada.get("vulns")):
            fixo = vuln.get("fixed")
            afetado = fixo is None or _semver_lt(version, fixo)
            vulns.append({
                "vuln_id": vuln.get("id"),
                "modificado_em": vuln.get("modified"),
                "corrigido_em": fixo,
                "afetado_nesta_versao": afetado,
            })
        break
    if not encontrado:
        return _ok("go_vulndb", modulo=module, versao=version, vulns=[],
                   total=0, mensagem="módulo sem vulns registradas no Go Vuln DB")
    afetadas = [v for v in vulns if v["afetado_nesta_versao"]]
    return _ok("go_vulndb", modulo=module, versao=version, vulns=vulns,
               total=len(vulns), total_afetadas=len(afetadas))


def techint_debian_cve_status(cve_id: str) -> dict[str, Any]:
    """Status de um CVE no Debian (Security Tracker, JSON, sem chave)."""
    cve = _validate_cve(cve_id)
    data, error = _fetch_json(
        "debian_security_tracker",
        _DEBIAN_JSON,
        _DEBIAN_HOST,
        max_bytes=_HUGE_BYTES,
    )
    if error is not None:
        return error
    registro = (data or {}).get(cve)
    if not isinstance(registro, dict):
        return _fail("debian_security_tracker", f"{cve} não encontrado no Debian Security Tracker")
    releases: list[dict[str, Any]] = []
    for release, info in ((registro.get("releases", {}) or {}).items()):
        releases.append({
            "release": release,
            "status": (info or {}).get("status"),
            "versao_corrigida": (info or {}).get("fixed_version"),
            "urgencia": (info or {}).get("urgency"),
            "repositorios": (info or {}).get("repositories"),
        })
    corrigidas = [r["release"] for r in releases if r["status"] == "resolved"]
    return _ok(
        "debian_security_tracker",
        cve=cve,
        descricao=registro.get("description"),
        escopo=registro.get("scope"),
        releases=releases,
        releases_corrigidas=corrigidas,
        status_geral="corrigido" if corrigidas else "aberto",
    )


def techint_debian_package_cves(pacote: str, limite: int = 100) -> dict[str, Any]:
    """CVEs abertos de um pacote Debian (página do tracker, parse HTML)."""
    package = _validate_nonempty(pacote, label="o pacote").lower()
    if not re.match(r"\A[a-z0-9][a-z0-9.+_-]*\Z", package):
        raise ValidationError(f"nome de pacote inválido: {pacote!r}")
    text, error = _fetch_text(
        "debian_security_tracker",
        f"{_DEBIAN_PKG}{quote(package, safe='')}",
        _DEBIAN_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    cves: list[dict[str, Any]] = []
    vistos: set[str] = set()
    for match in re.finditer(r"CVE-\d{4}-\d{4,}", text or ""):
        cve = match.group(0)
        if cve in vistos:
            continue
        vistos.add(cve)
        cves.append({"cve_id": cve})
        if len(cves) >= _validate_limit(limite):
            break
    return _ok("debian_security_tracker", pacote=package, cves=cves, total=len(cves),
               aviso="lista extraída da página do tracker; status detalhado em techint_debian_cve_status")


def techint_spdx_license_lookup(license_id: str) -> dict[str, Any]:
    """Licença SPDX por ID, com texto e notas (license-list-data, sem chave)."""
    licenca = _validate_nonempty(license_id, label="o license_id")
    if not re.match(r"\A[A-Za-z0-9][A-Za-z0-9.+-]*\Z", licenca):
        raise ValidationError(f"license_id inválido: {license_id!r}")
    data, error = _fetch_json(
        "spdx_license_list",
        f"{_SPDX_DETAIL}{quote(licenca, safe='')}.json",
        _GITHUB_RAW_HOST,
    )
    if error is not None:
        return error
    return _ok(
        "spdx_license_list",
        license_id=licenca,
        nome=(data or {}).get("name"),
        osi_aprovada=(data or {}).get("isOsiApproved"),
        fsf_livre=(data or {}).get("isFsfLibre"),
        obsoleta=(data or {}).get("isDeprecatedLicenseId"),
        texto=(data or {}).get("licenseText"),
        cabecalho_padrao=(data or {}).get("standardLicenseHeader"),
        url_referencia=(data or {}).get("reference"),
    )


_SPDX_COMPAT: dict[tuple[str, str], tuple[bool, str]] = {
    ("MIT", "Apache-2.0"): (True, "MIT é permissiva; o combinado pode ser Apache-2.0"),
    ("MIT", "GPL-3.0-only"): (True, "MIT é compatível com GPL-3.0 como dependência; o combinado é GPL-3.0"),
    ("Apache-2.0", "GPL-3.0-only"): (True, "Apache-2.0 é compatível com GPL-3.0; o combinado é GPL-3.0"),
    ("Apache-2.0", "GPL-2.0-only"): (False, "Apache-2.0 é incompatível com GPL-2.0 (cláusula de patente)"),
    ("GPL-2.0-only", "GPL-3.0-only"): (False, "GPL-2.0-only e GPL-3.0-only são incompatíveis entre si"),
    ("GPL-3.0-only", "AGPL-3.0-only"): (True, "GPL-3.0 e AGPL-3.0 combinam (cláusula 13 da AGPL)"),
    ("BSD-3-Clause", "GPL-3.0-only"): (True, "BSD-3-Clause é compatível com GPL-3.0"),
    ("MPL-2.0", "GPL-3.0-only"): (True, "MPL-2.0 é compatível com GPL-3.0 (compatibilidade secundária)"),
    ("MPL-2.0", "Apache-2.0"): (True, "MPL-2.0 e Apache-2.0 combinam por arquivo"),
    ("MIT", "MIT"): (True, "mesma licença"),
    ("Apache-2.0", "Apache-2.0"): (True, "mesma licença"),
    ("GPL-3.0-only", "GPL-3.0-only"): (True, "mesma licença"),
    ("Unlicense", "MIT"): (True, "Unlicense é domínio público; combina com MIT"),
    ("CC0-1.0", "MIT"): (True, "CC0-1.0 é domínio público; combina com MIT"),
    ("LGPL-3.0-only", "GPL-3.0-only"): (True, "LGPL-3.0 pode ser relicenciada como GPL-3.0"),
    ("LGPL-2.1-only", "GPL-2.0-only"): (True, "LGPL-2.1 pode ser relicenciada como GPL-2.0"),
    ("EPL-2.0", "GPL-3.0-only"): (False, "EPL-2.0 é incompatível com GPL-3.0 (salvo opção secundária)"),
}


def techint_spdx_license_compatibility(licenca_a: str, licenca_b: str) -> dict[str, Any]:
    """Compatibilidade entre duas licenças (tabela curada, offline).

    Responde se o código sob a licença A pode ser combinado com código
    sob a licença B num mesmo trabalho. Tabela curada das licenças mais
    comuns; pares fora da tabela devolvem ``desconhecida``.
    """
    a = _validate_nonempty(licenca_a, label="a licenca_a")
    b = _validate_nonempty(licenca_b, label="a licenca_b")
    par = (a, b)
    reverso = (b, a)
    if par in _SPDX_COMPAT:
        compativel, nota = _SPDX_COMPAT[par]
    elif reverso in _SPDX_COMPAT:
        compativel, nota = _SPDX_COMPAT[reverso]
    else:
        return _ok("offline", licenca_a=a, licenca_b=b, compativel=None,
                   nota="par fora da tabela curada; consultar o texto das licenças "
                        "ou a matriz de compatibilidade da SPDX",
                   tabela_coberta=sorted({k for par in _SPDX_COMPAT for k in par}))
    return _ok("offline", licenca_a=a, licenca_b=b, compativel=compativel, nota=nota)


# ---------------------------------------------------------------------------
# Padrões e registros — IANA / RFC Editor / IEEE OUI / Tranco / PSL


def _iana_csv(nome_arquivo: str) -> tuple[list[dict[str, str]] | None, dict[str, Any] | None]:
    """Baixa um CSV de registro da IANA e parseia."""
    text, error = _fetch_text(
        "iana_registries",
        f"{_IANA_BASE}{nome_arquivo}",
        _IANA_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return None, error
    return _parse_csv_text(text or ""), None


def techint_iana_port_lookup(porta: int, transporte: str | None = None) -> dict[str, Any]:
    """Serviço registrado numa porta/transporte (IANA, CSV, sem chave)."""
    try:
        port = int(porta)
    except (TypeError, ValueError):
        raise ValidationError(f"porta inválida: {porta!r} (esperado 0 a 65535)") from None
    if not 0 <= port <= 65535:
        raise ValidationError("porta precisa ser de 0 a 65535")
    linhas, error = _iana_csv("service-names-port-numbers/service-names-port-numbers.csv")
    if error is not None:
        return error
    servicos: list[dict[str, Any]] = []
    for row in linhas or []:
        if row.get("Port Number") != str(port):
            continue
        protocolo = row.get("Transport Protocol", "")
        if transporte and transporte.lower() not in protocolo.lower():
            continue
        servicos.append({
            "servico": row.get("Service Name"),
            "porta": port,
            "transporte": protocolo,
            "descricao": row.get("Description"),
            "referencia": row.get("Reference"),
            "responsavel": row.get("Assignee"),
        })
    return _ok("iana_registries", porta=port, transporte=transporte,
               servicos=servicos, total=len(servicos))


def techint_iana_protocol_number(numero: int) -> dict[str, Any]:
    """Protocolo IP por número (IANA, CSV, sem chave)."""
    try:
        num = int(numero)
    except (TypeError, ValueError):
        raise ValidationError(f"número inválido: {numero!r} (esperado 0 a 255)") from None
    if not 0 <= num <= 255:
        raise ValidationError("número de protocolo precisa ser de 0 a 255")
    linhas, error = _iana_csv("protocol-numbers/protocol-numbers.csv")
    if error is not None:
        return error
    for row in linhas or []:
        if row.get("Decimal") != str(num):
            continue
        return _ok("iana_registries", numero=num, nome=row.get("Keyword"),
                   protocolo=row.get("Protocol"),
                   cabecalho_ipv6=row.get("IPv6 Extension Header"),
                   referencia=row.get("Reference"))
    return _fail("iana_registries", f"protocolo {num} não registrado na IANA")


def techint_iana_tls_cipher_lookup(codigo_hex: str) -> dict[str, Any]:
    """Cifra TLS por código hexadecimal (IANA, CSV, sem chave)."""
    codigo = _validate_nonempty(codigo_hex, label="o código_hex").lower().replace("0x", "")
    if not re.fullmatch(r"[0-9a-f]{4}", codigo):
        raise ValidationError(f"código inválido: {codigo_hex!r} (esperado 4 hexadecimais, ex.: 'c02f')")
    linhas, error = _iana_csv("tls-parameters/tls-parameters-4.csv")
    if error is not None:
        return error
    valor = f"0x{codigo[:2].upper()},0x{codigo[2:].upper()}"
    for row in linhas or []:
        if (row.get("Value") or "").replace(" ", "").lower() != valor.replace(" ", "").lower():
            continue
        return _ok("iana_registries", codigo_hex=codigo, nome=row.get("Description"),
                   dtls_ok=row.get("DTLS-OK"), recomendada=row.get("Recommended"),
                   referencia=row.get("Reference"))
    return _fail("iana_registries", f"cifra 0x{codigo} não registrada na IANA")


def techint_iana_media_type_lookup(tipo_subtipo: str) -> dict[str, Any]:
    """Tipo de mídia (MIME) registrado (IANA, CSV por tipo, sem chave)."""
    valor = _validate_nonempty(tipo_subtipo, label="o tipo/subtipo").lower()
    if "/" not in valor:
        raise ValidationError(f"tipo inválido: {tipo_subtipo!r} (esperado 'tipo/subtipo')")
    tipo, subtipo = valor.split("/", 1)
    linhas, error = _iana_csv(f"media-types/{tipo}.csv")
    if error is not None:
        return error
    for row in linhas or []:
        if (row.get("Name") or "").lower() != subtipo:
            continue
        return _ok("iana_registries", tipo_subtipo=valor, nome=row.get("Name"),
                   template=row.get("Template"), referencia=row.get("Reference"))
    return _fail("iana_registries", f"tipo de mídia {valor} não registrado na IANA")


def techint_iana_http_status_lookup(codigo: int) -> dict[str, Any]:
    """Status HTTP por código (IANA, CSV, sem chave)."""
    try:
        num = int(codigo)
    except (TypeError, ValueError):
        raise ValidationError(f"código inválido: {codigo!r} (esperado 100 a 599)") from None
    if not 100 <= num <= 599:
        raise ValidationError("código HTTP precisa ser de 100 a 599")
    linhas, error = _iana_csv("http-status-codes/http-status-codes.csv")
    if error is not None:
        return error
    for row in linhas or []:
        if row.get("Value") != str(num):
            continue
        return _ok("iana_registries", codigo=num, frase=row.get("Description"),
                   referencia=row.get("Reference"))
    return _fail("iana_registries", f"status HTTP {num} não registrado na IANA")


def techint_iana_pen_lookup(pen: int | str) -> dict[str, Any]:
    """Empresa por Private Enterprise Number (IANA, texto, sem chave)."""
    try:
        numero = int(pen)
    except (TypeError, ValueError):
        raise ValidationError(f"PEN inválido: {pen!r} (esperado inteiro)") from None
    if numero < 0:
        raise ValidationError(f"PEN inválido: {pen!r}")
    text, error = _fetch_text(
        "iana_registries",
        f"{_IANA_BASE}enterprise-numbers/enterprise-numbers.txt",
        _IANA_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    linhas = (text or "").splitlines()
    for i, linha in enumerate(linhas):
        if linha.strip() != str(numero):
            continue
        organizacao = linhas[i + 1].strip() if i + 1 < len(linhas) else None
        return _ok("iana_registries", pen=numero, organizacao=organizacao,
                   prefixo_oid=f"1.3.6.1.4.1.{numero}")
    return _fail("iana_registries", f"PEN {numero} não registrado na IANA")


def techint_rfc_lookup(numero: int) -> dict[str, Any]:
    """Metadados de um RFC por número (RFC Editor, JSON, sem chave)."""
    try:
        num = int(numero)
    except (TypeError, ValueError):
        raise ValidationError(f"número inválido: {numero!r} (esperado inteiro positivo)") from None
    if num <= 0:
        raise ValidationError(f"número inválido: {numero!r}")
    data, error = _fetch_json(
        "rfc_editor",
        f"{_RFC_URL}rfc{num}.json",
        _RFC_HOST,
    )
    if error is not None:
        return error
    autores = [a.get("name") for a in _as_list((data or {}).get("authors")) if isinstance(a, dict)]
    return _ok(
        "rfc_editor",
        numero=num,
        titulo=(data or {}).get("title"),
        status=(data or {}).get("status", {}).get("slug") if isinstance((data or {}).get("status"), dict) else (data or {}).get("status"),
        autores=autores,
        data_publicacao=(data or {}).get("published"),
        pagina=(data or {}).get("page_count"),
        obsoleto_por=_as_list((data or {}).get("obsoleted_by")),
        atualizado_por=_as_list((data or {}).get("updated_by")),
        atualiza=_as_list((data or {}).get("updates")),
        torna_obsoleto=_as_list((data or {}).get("obsoletes")),
    )


def techint_rfc_status_check(numero: int) -> dict[str, Any]:
    """Status atual de um RFC: obsoleto? atualizado por qual RFC?"""
    resultado = techint_rfc_lookup(numero)
    if not resultado.get("ok"):
        return resultado
    obsoleto_por = resultado.get("obsoleto_por") or []
    atualizado_por = resultado.get("atualizado_por") or []
    return _ok(
        "rfc_editor",
        numero=resultado["numero"],
        titulo=resultado.get("titulo"),
        status=resultado.get("status"),
        obsoleto=bool(obsoleto_por),
        obsoleto_por=obsoleto_por,
        atualizado=bool(atualizado_por),
        atualizado_por=atualizado_por,
        autores=resultado.get("autores"),
    )


def techint_oui_lookup(prefixo_mac: str) -> dict[str, Any]:
    """Fabricante por prefixo MAC (OUI) (IEEE, CSV, sem chave)."""
    prefixo = _validate_nonempty(prefixo_mac, label="o prefixo_mac").upper()
    if not _MAC_RE.match(prefixo):
        raise ValidationError(f"prefixo MAC inválido: {prefixo_mac!r} (ex.: '00:1A:2B')")
    limpo = re.sub(r"[^0-9A-F]", "", prefixo)[:6]
    text, error = _fetch_text(
        "ieee_oui",
        _IEEE_OUI,
        _IEEE_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    for row in _parse_csv_text(text or ""):
        atribuicao = (row.get("Assignment") or "").replace("-", "").replace(":", "").upper()
        if atribuicao != limpo:
            continue
        return _ok(
            "ieee_oui",
            prefixo_mac=limpo,
            fabricante=row.get("Organization Name"),
            endereco=row.get("Organization Address"),
            registro=row.get("Registry"),
        )
    return _fail("ieee_oui", f"OUI {limpo} não encontrado na base MA-L do IEEE")


def _tranco_cache_path(cache_dir: str | None) -> str:
    """Diretório de cache do Tranco (padrão: ~/.cache/garbeige/tranco)."""
    if cache_dir:
        return os.path.expanduser(cache_dir)
    return os.path.join(os.path.expanduser("~"), ".cache", "garbeige", "tranco")


def _tranco_download() -> tuple[dict[str, str] | None, dict[str, Any] | None]:
    """Baixa o ZIP do Tranco e devolve {domínio: posição}."""
    result, error = _fetch(
        "tranco_list",
        _TRANCO_ZIP,
        _TRANCO_HOST,
        max_bytes=_HUGE_BYTES,
    )
    if error is not None:
        return None, error
    try:
        arquivo = zipfile.ZipFile(io.BytesIO(result.body))
        nome_csv = next((n for n in arquivo.namelist() if n.lower().endswith(".csv")), None)
        if nome_csv is None:
            return None, _fail("tranco_list", "o ZIP do Tranco não contém CSV")
        texto = arquivo.read(nome_csv).decode("utf-8", errors="replace")
    except zipfile.BadZipFile as exc:
        return None, _fail("tranco_list", f"o Tranco devolveu um ZIP inválido: {exc}")
    ranking: dict[str, str] = {}
    for linha in texto.splitlines():
        partes = linha.split(",", 1)
        if len(partes) == 2 and partes[0].strip().isdigit():
            ranking[partes[1].strip().lower()] = partes[0].strip()
    return ranking, None


def techint_tranco_rank_lookup(dominio: str) -> dict[str, Any]:
    """Posição de um domínio no ranking Tranco (top 1M, sem chave)."""
    domain = _validate_host(dominio, label="o domínio")
    ranking, error = _tranco_download()
    if error is not None:
        return error
    posicao = (ranking or {}).get(domain)
    if posicao is None:
        return _ok("tranco_list", dominio=domain, posicao=None,
                   no_top_1m=True, mensagem="domínio fora do top 1M do Tranco")
    return _ok("tranco_list", dominio=domain, posicao=int(posicao), no_top_1m=False)


def techint_tranco_list_download(cache_dir: str | None = None) -> dict[str, Any]:
    """Baixa e guarda a lista Tranco (cache local versionado por data)."""
    result, error = _fetch(
        "tranco_list",
        _TRANCO_ZIP,
        _TRANCO_HOST,
        max_bytes=_HUGE_BYTES,
    )
    if error is not None:
        return error
    diretorio = _tranco_cache_path(cache_dir)
    try:
        os.makedirs(diretorio, exist_ok=True)
    except OSError as exc:
        return _fail("tranco_list", f"não foi possível criar o cache em {diretorio}: {exc}")
    hoje = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    caminho = os.path.join(diretorio, f"top-1m-{hoje}.csv.zip")
    try:
        with open(caminho, "wb") as fh:
            fh.write(result.body)
    except OSError as exc:
        return _fail("tranco_list", f"não foi possível gravar o cache em {caminho}: {exc}")
    try:
        arquivo = zipfile.ZipFile(io.BytesIO(result.body))
        nome_csv = next((n for n in arquivo.namelist() if n.lower().endswith(".csv")), None)
        total = sum(1 for _ in arquivo.read(nome_csv).decode("utf-8", errors="replace").splitlines()) if nome_csv else 0
    except zipfile.BadZipFile:
        total = 0
    return _ok("tranco_list", caminho_cache=caminho, data=hoje, total=total,
               tamanho_bytes=len(result.body), sha256=hashlib.sha256(result.body).hexdigest())


_PSL_CACHE: list[str] | None = None


def _psl_rules() -> tuple[list[str] | None, dict[str, Any] | None]:
    """Baixa a Public Suffix List (cache em memória por processo)."""
    global _PSL_CACHE
    if _PSL_CACHE is not None:
        return _PSL_CACHE, None
    text, error = _fetch_text("public_suffix_list", _PSL_URL, _PSL_HOST,
                              max_bytes=_BIG_BYTES)
    if error is not None:
        return None, error
    regras: list[str] = []
    for linha in (text or "").splitlines():
        linha = linha.strip()
        if not linha or linha.startswith("//"):
            continue
        regras.append(linha)
    _PSL_CACHE = regras
    return regras, None


def _psl_match(hostname: str, regras: list[str]) -> tuple[str, str, str]:
    """Separa sufixo público, domínio registrável e subdomínio (PSL)."""
    rotulos = hostname.lower().strip(".").split(".")
    sufixo = rotulos[-1]
    excecao = False
    for regra in regras:
        if regra.startswith("!"):
            alvo = regra[1:].split(".")
            if len(alvo) <= len(rotulos) and rotulos[-len(alvo):] == alvo:
                sufixo = ".".join(alvo[1:])
                excecao = True
                break
    if not excecao:
        melhor = 0
        for regra in regras:
            if regra.startswith("!"):
                continue
            partes = regra.split(".")
            if len(partes) > len(rotulos):
                continue
            casa = True
            for i, parte in enumerate(reversed(partes)):
                rotulo = rotulos[-1 - i]
                if parte != "*" and parte != rotulo:
                    casa = False
                    break
            if casa and len(partes) > melhor:
                melhor = len(partes)
                sufixo = ".".join(rotulos[-len(partes):]) if partes != ["*"] else ".".join(rotulos[-2:])
        if melhor == 0:
            sufixo = rotulos[-1]
    partes_sufixo = sufixo.split(".")
    if len(rotulos) <= len(partes_sufixo):
        return sufixo, ".".join(rotulos), ""
    registravel = ".".join(rotulos[-(len(partes_sufixo) + 1):])
    subdominio = ".".join(rotulos[: -(len(partes_sufixo) + 1)])
    return sufixo, registravel, subdominio


def techint_public_suffix_parse(dominio: str) -> dict[str, Any]:
    """Separa sufixo público, domínio registrável e subdomínio (PSL, sem chave)."""
    domain = _validate_host(dominio, label="o domínio")
    regras, error = _psl_rules()
    if error is not None:
        return error
    sufixo, registravel, subdominio = _psl_match(domain, regras or [])
    return _ok("public_suffix_list", dominio=domain, sufixo_publico=sufixo,
               dominio_registravel=registravel, subdominio=subdominio)


def techint_public_suffix_registrable(hostname: str) -> dict[str, Any]:
    """Domínio registrável de um hostname (PSL, sem chave)."""
    resultado = techint_public_suffix_parse(hostname)
    if not resultado.get("ok"):
        return resultado
    return _ok("public_suffix_list", hostname=resultado["dominio"],
               dominio_registravel=resultado["dominio_registravel"])


# ---------------------------------------------------------------------------
# Domínios e web — Observatory / SSL Labs / CSP / banners


def techint_observatory_scan(host: str) -> dict[str, Any]:
    """Nota MDN HTTP Observatory de um host (12 testes, sem chave).

    Dispara um scan remoto: o histórico de scans do Observatory é
    público. Escanear só hosts próprios ou públicos.
    """
    hostname = _validate_host(host)
    result, error = _fetch(
        "mdn_observatory",
        f"{_OBS_URL}scan?host={quote(hostname, safe='')}",
        _OBS_HOST,
        method="POST",
    )
    if error is not None:
        return error
    try:
        inicio = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _fail("mdn_observatory", f"o Observatory devolveu JSON inválido: {exc}")
    scan_id = inicio.get("scan_id")
    if not scan_id:
        return _fail("mdn_observatory", "o Observatory não devolveu scan_id")
    dados: dict[str, Any] | None = None
    for _tentativa in range(6):
        dados, error = _fetch_json(
            "mdn_observatory",
            f"{_OBS_URL}getScanResults?scan_id={scan_id}",
            _OBS_HOST,
        )
        if error is not None:
            return error
        estado = (dados or {}).get("state")
        if estado == "FINISHED":
            break
        if estado in ("FAILED", "ABORTED"):
            return _fail("mdn_observatory", f"scan {scan_id} terminou com estado {estado}")
        time.sleep(2)
    if not dados or dados.get("state") != "FINISHED":
        return _fail("mdn_observatory",
                     f"scan {scan_id} não terminou; consulte de novo com o scan_id")
    testes: list[dict[str, Any]] = []
    for nome, detalhe in ((dados.get("tests") or {}) or {}).items():
        if isinstance(detalhe, dict):
            testes.append({
                "nome": nome,
                "passou": detalhe.get("pass"),
                "pontuacao": detalhe.get("score_modifier"),
                "descricao": detalhe.get("score_description"),
                "dica": detalhe.get("recommendation"),
            })
    return _ok(
        "mdn_observatory",
        host=hostname,
        scan_id=scan_id,
        nota=dados.get("grade"),
        score=dados.get("score"),
        testes=testes,
        total_testes=len(testes),
        historico_publico=True,
    )


def techint_ssllabs_scan(host: str) -> dict[str, Any]:
    """Avaliação SSL Labs de um host (nota, cert, cifras, sem chave).

    Dispara análise remota (``publish=off``) e aguarda o resultado
    (polling). Escanear só hosts próprios ou públicos.
    """
    hostname = _validate_host(host)
    dados: dict[str, Any] | None = None
    for _tentativa in range(12):
        dados, error = _fetch_json(
            "ssllabs",
            f"{_SSLLABS_URL}?host={quote(hostname, safe='')}&publish=off"
            "&fromCache=on&maxAge=3&all=done",
            _SSLLABS_HOST,
        )
        if error is not None:
            return error
        estado = (dados or {}).get("status")
        if estado == "READY":
            break
        if estado == "ERROR":
            return _fail("ssllabs", f"SSL Labs devolveu erro: {(dados or {}).get('statusMessage')}")
        time.sleep(5)
    if not dados or dados.get("status") != "READY":
        return _fail("ssllabs", "a análise do SSL Labs não ficou pronta no tempo limite")
    endpoints = _as_list(dados.get("endpoints"))
    if not endpoints:
        return _fail("ssllabs", "o SSL Labs não devolveu endpoints para este host")
    primeiro = endpoints[0] or {}
    detalhes = primeiro.get("details", {}) or {}
    cert = detalhes.get("cert", {}) or {}
    protocolos: list[dict[str, Any]] = []
    for proto in _as_list(detalhes.get("protocols")):
        protocolos.append({"nome": proto.get("name"), "versao": proto.get("version"),
                           "habilitado": proto.get("id") is not None})
    cifras: list[dict[str, Any]] = []
    for suite in _as_list(detalhes.get("suites")):
        for cifra in _as_list(suite.get("list")):
            cifras.append({"nome": cifra.get("name"), "id_hex": cifra.get("id"),
                           "forca": cifra.get("cipherStrength")})
    return _ok(
        "ssllabs",
        host=hostname,
        nota=primeiro.get("grade"),
        endereco_ip=primeiro.get("ipAddress"),
        certificado={
            "emissor": cert.get("issuerLabel"),
            "assunto": cert.get("commonNames"),
            "validade_ate": cert.get("notAfter"),
            "assinatura": cert.get("sigAlg"),
            "tamanho_chave": cert.get("keySize"),
        },
        protocolos=protocolos,
        cifras=cifras,
        total_endpoints=len(endpoints),
    )


_CSP_INSEGURO = ("unsafe-inline", "unsafe-eval", "unsafe-hashes", "*")


def techint_csp_policy_parse(header_csp: str) -> dict[str, Any]:
    """Parse de uma política Content-Security-Policy (offline).

    Devolve diretivas, fontes e sinalizações de insegurança
    (``unsafe-inline``/``unsafe-eval``/curinga, ausência de
    ``default-src`` ou de ``object-src 'none'``).
    """
    header = _validate_nonempty(header_csp, label="o header_csp")
    diretivas: dict[str, list[str]] = {}
    for parte in header.split(";"):
        parte = parte.strip()
        if not parte:
            continue
        tokens = parte.split()
        diretivas[tokens[0].lower()] = tokens[1:]
    problemas: list[str] = []
    for nome, fontes in diretivas.items():
        for fonte in fontes:
            if fonte in _CSP_INSEGURO:
                problemas.append(f"{nome}: fonte insegura '{fonte}'")
    if "default-src" not in diretivas:
        problemas.append("ausência de default-src (política sem fallback)")
    if diretivas.get("object-src") != ["'none'"]:
        problemas.append("object-src não é 'none' (plugins permitidos)")
    if "base-uri" not in diretivas:
        problemas.append("ausência de base-uri (injeção de <base> possível)")
    if "frame-ancestors" not in diretivas:
        problemas.append("ausência de frame-ancestors (clickjacking sem CSP)")
    return _ok(
        "offline",
        diretivas=diretivas,
        total_diretivas=len(diretivas),
        inseguro=bool(problemas),
        problemas=problemas,
        fontes_por_diretiva={k: len(v) for k, v in diretivas.items()},
    )


_BANNER_PATTERNS: list[tuple[re.Pattern, str, str]] = [
    (re.compile(r"Apache/([0-9.]+)", re.I), "Apache HTTP Server", "servidor web"),
    (re.compile(r"nginx/([0-9.]+)", re.I), "nginx", "servidor web"),
    (re.compile(r"Microsoft-IIS/([0-9.]+)", re.I), "Microsoft IIS", "servidor web"),
    (re.compile(r"OpenSSH_([0-9a-z.]+)", re.I), "OpenSSH", "SSH"),
    (re.compile(r"SSH-2\.0-OpenSSH_([0-9a-z.]+)", re.I), "OpenSSH", "SSH"),
    (re.compile(r"vsFTPd ([0-9.]+)", re.I), "vsFTPd", "FTP"),
    (re.compile(r"ProFTPD ([0-9.]+)", re.I), "ProFTPD", "FTP"),
    (re.compile(r"Postfix", re.I), "Postfix", "SMTP"),
    (re.compile(r"Exim ([0-9.]+)", re.I), "Exim", "SMTP"),
    (re.compile(r"MySQL", re.I), "MySQL", "banco de dados"),
    (re.compile(r"PostgreSQL", re.I), "PostgreSQL", "banco de dados"),
    (re.compile(r"Microsoft Windows", re.I), "Microsoft Windows", "sistema operacional"),
    (re.compile(r"Ubuntu", re.I), "Ubuntu", "sistema operacional"),
    (re.compile(r"Debian", re.I), "Debian", "sistema operacional"),
    (re.compile(r"PHP/([0-9.]+)", re.I), "PHP", "linguagem"),
    (re.compile(r"Python/([0-9.]+)", re.I), "Python", "linguagem"),
    (re.compile(r"Node\.js", re.I), "Node.js", "runtime"),
    (re.compile(r"Express", re.I), "Express", "framework web"),
    (re.compile(r"cloudflare", re.I), "Cloudflare", "CDN/WAF"),
    (re.compile(r"AkamaiGHost", re.I), "Akamai", "CDN"),
    (re.compile(r"GWS", re.I), "Google Web Server", "servidor web"),
    (re.compile(r"LiteSpeed", re.I), "LiteSpeed", "servidor web"),
    (re.compile(r"Tomcat/([0-9.]+)", re.I), "Apache Tomcat", "servidor de aplicação"),
    (re.compile(r"Jetty", re.I), "Eclipse Jetty", "servidor de aplicação"),
]


def techint_banner_service_identify(banner: str) -> dict[str, Any]:
    """Identifica serviço por banner (tabela curada, offline).

    Recebe um banner já coletado (ex.: cabeçalho ``Server`` ou banner
    de saudação); não abre conexão. Confiança alta quando há versão.
    """
    texto = _validate_nonempty(banner, label="o banner")
    for padrao, servico, categoria in _BANNER_PATTERNS:
        match = padrao.search(texto)
        if match:
            versao = match.group(1) if match.groups() else None
            return _ok(
                "offline",
                banner=texto,
                servico=servico,
                versao=versao,
                categoria=categoria,
                confianca="alta" if versao else "media",
            )
    return _ok("offline", banner=texto, servico=None, versao=None,
               categoria=None, confianca="baixa",
               mensagem="banner não casou com a tabela curada")


# ---------------------------------------------------------------------------
# Fingerprints de TLS e arquivos — JARM / JA4 / ClientHello / SCT / magic bytes


# 10 sondas JARM (Salesforce, BSD-3): (versão, lista de cifras, ordem,
# GREASE, ALPN, suporte a TLS 1.3, ordem das extensões).
_JARM_ALL_CIPHERS = [
    0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030,
    0xC00A, 0xC009, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035, 0x000A,
]
_JARM_PROBES: list[tuple[str, str, str, str, str, str, str]] = [
    ("TLS_1.2", "ALL", "FORWARD", "NO_GREASE", "APLN", "1.2_SUPPORT", "FORWARD"),
    ("TLS_1.2", "ALL", "REVERSE", "NO_GREASE", "APLN", "1.2_SUPPORT", "FORWARD"),
    ("TLS_1.2", "ALL", "TOP_HALF", "NO_GREASE", "APLN", "1.2_SUPPORT", "REVERSE"),
    ("TLS_1.2", "ALL", "BOTTOM_HALF", "NO_GREASE", "APLN", "1.2_SUPPORT", "FORWARD"),
    ("TLS_1.2", "ALL", "MIDDLE_OUT", "NO_GREASE", "RARE_APLN", "1.2_SUPPORT", "FORWARD"),
    ("TLS_1.1", "ALL", "FORWARD", "NO_GREASE", "APLN", "1.2_SUPPORT", "REVERSE"),
    ("SSLv3", "ALL", "FORWARD", "NO_GREASE", "APLN", "1.2_SUPPORT", "FORWARD"),
    ("TLS_1.3", "ALL", "FORWARD", "GREASE", "APLN", "1.3_SUPPORT", "FORWARD"),
    ("TLS_1.3", "ALL", "FORWARD", "GREASE", "APLN", "1.3_SUPPORT", "REVERSE"),
    ("TLS_1.2", "NO1.3", "FORWARD", "GREASE", "APLN", "1.2_SUPPORT", "FORWARD"),
]

_JARM_VERSIONS = {"SSLv3": 0x0300, "TLS_1": 0x0301, "TLS_1.1": 0x0302,
                  "TLS_1.2": 0x0303, "TLS_1.3": 0x0303}
_JARM_GREASE = 0x0A0A


def _jarm_cipher_order(cifras: list[int], ordem: str) -> list[int]:
    """Ordena a lista de cifras conforme a sonda JARM."""
    if ordem == "FORWARD":
        return list(cifras)
    if ordem == "REVERSE":
        return list(reversed(cifras))
    if ordem == "TOP_HALF":
        return cifras[: len(cifras) // 2]
    if ordem == "BOTTOM_HALF":
        return cifras[len(cifras) // 2:]
    if ordem == "MIDDLE_OUT":
        meio = len(cifras) // 2
        saida: list[int] = []
        for i in range(max(meio, len(cifras) - meio)):
            if meio + i < len(cifras):
                saida.append(cifras[meio + i])
            if meio - 1 - i >= 0:
                saida.append(cifras[meio - 1 - i])
        return saida
    return list(cifras)


def _jarm_extensions(host: str, probe: tuple[str, str, str, str, str, str, str]) -> bytes:
    """Monta as extensões do ClientHello de uma sonda JARM."""
    _, _, _, grease, apln, suporte, _ordem = probe
    extensoes: list[bytes] = []
    sni = host.encode("ascii", errors="ignore")
    extensoes.append(struct.pack(">HH", 0, len(sni) + 5)
                     + struct.pack(">H", len(sni) + 3)
                     + struct.pack(">B", 0) + struct.pack(">H", len(sni)) + sni)
    extensoes.append(struct.pack(">HH", 23, 0))
    extensoes.append(struct.pack(">HH", 65281, 1) + b"\x00")
    grupos = [29, 23, 24, 25, 30]
    corpo_grupos = b"".join(struct.pack(">H", g) for g in grupos)
    extensoes.append(struct.pack(">HH", 10, len(corpo_grupos) + 2)
                     + struct.pack(">H", len(corpo_grupos)) + corpo_grupos)
    extensoes.append(struct.pack(">HH", 11, 1) + b"\x00")
    extensoes.append(struct.pack(">HH", 35, 0))
    alpn = [b"h2", b"http/1.1"] if apln == "APLN" else [b"http/1.1"]
    corpo_alpn = b"".join(struct.pack(">B", len(a)) + a for a in alpn)
    extensoes.append(struct.pack(">HH", 16, len(corpo_alpn) + 1)
                     + struct.pack(">B", len(corpo_alpn)) + corpo_alpn)
    extensoes.append(struct.pack(">HH", 5, 5) + b"\x01\x00\x00\x00\x00")
    sigalgs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
    corpo_sig = b"".join(struct.pack(">H", s) for s in sigalgs)
    extensoes.append(struct.pack(">HH", 13, len(corpo_sig) + 2)
                     + struct.pack(">H", len(corpo_sig)) + corpo_sig)
    extensoes.append(struct.pack(">HH", 18, 0))
    extensoes.append(struct.pack(">HH", 51, 0))
    extensoes.append(struct.pack(">HH", 45, 1) + b"\x01")
    if suporte == "1.3_SUPPORT":
        versoes = [0x0304, 0x0303]
    elif suporte == "1.2_SUPPORT":
        versoes = [0x0303]
    else:
        versoes = []
    if versoes:
        corpo_ver = b"".join(struct.pack(">H", v) for v in versoes)
        extensoes.append(struct.pack(">HH", 43, len(corpo_ver) + 1)
                         + struct.pack(">B", len(corpo_ver)) + corpo_ver)
    extensoes.append(struct.pack(">HH", 27, 0))
    extensoes.append(struct.pack(">HH", 21, 0))
    if grease == "GREASE":
        extensoes.insert(0, struct.pack(">HH", _JARM_GREASE, 0))
    if probe[6] == "REVERSE":
        extensoes = list(reversed(extensoes))
    return b"".join(extensoes)


def _jarm_clienthello(host: str, probe: tuple[str, str, str, str, str, str, str]) -> bytes:
    """Constrói um ClientHello TLS bruto de uma sonda JARM."""
    versao_nome, lista, ordem, grease, _apln, _suporte, _ordem_ext = probe
    versao = _JARM_VERSIONS[versao_nome]
    cifras = [c for c in _JARM_ALL_CIPHERS if lista == "ALL" or c not in (0x1301, 0x1302, 0x1303)]
    cifras = _jarm_cipher_order(cifras, ordem)
    if grease == "GREASE":
        cifras = [_JARM_GREASE] + cifras
    corpo_cifras = b"".join(struct.pack(">H", c) for c in cifras)
    extensoes = _jarm_extensions(host, probe)
    handshake = (
        struct.pack(">B", 1)
        + b"\x00\x00\x00"
        + struct.pack(">H", versao)
        + bytes(32)
        + b"\x00"
        + struct.pack(">H", len(corpo_cifras)) + corpo_cifras
        + b"\x01\x00"
        + struct.pack(">H", len(extensoes)) + extensoes
    )
    handshake = handshake[:1] + struct.pack(">I", len(handshake) - 4)[1:] + handshake[4:]
    registro = struct.pack(">BHH", 22, versao, len(handshake)) + handshake
    return registro


def _jarm_read_serverhello(sock: socket.socket, timeout: float) -> dict[str, Any] | None:
    """Lê registros TLS até o ServerHello (ou alerta); devolve versão/cifra/extensões."""
    sock.settimeout(timeout)
    buffer = b""
    try:
        while len(buffer) < 5:
            chunk = sock.recv(4096)
            if not chunk:
                return None
            buffer += chunk
    except (socket.timeout, OSError):
        return None
    while len(buffer) >= 5:
        tipo, _versao_rec, tamanho = buffer[0], struct.unpack(">H", buffer[1:3])[0], struct.unpack(">H", buffer[3:5])[0]
        while len(buffer) < 5 + tamanho:
            try:
                chunk = sock.recv(4096)
            except (socket.timeout, OSError):
                return None
            if not chunk:
                return None
            buffer += chunk
        corpo = buffer[5:5 + tamanho]
        buffer = buffer[5 + tamanho:]
        if tipo == 21:
            return None
        if tipo != 22 or not corpo:
            continue
        if corpo[0] == 2:
            return _jarm_parse_serverhello(corpo)
        if corpo[0] == 11:
            return None
    return None


def _jarm_parse_serverhello(corpo: bytes) -> dict[str, Any]:
    """Parseia o corpo do handshake ServerHello (tipo 2).

    Layout: cabeçalho (4) + versão (2) + random (32) + tamanho da
    sessão (1) + sessão + cifra (2) + compressão (1) + tamanho das
    extensões (2) + extensões.
    """
    if len(corpo) < 38:
        return {}
    versao = struct.unpack(">H", corpo[4:6])[0]
    pos = 38
    tamanho_sessao = corpo[pos]
    pos += 1 + tamanho_sessao
    if pos + 2 > len(corpo):
        return {"versao": versao}
    cifra = struct.unpack(">H", corpo[pos:pos + 2])[0]
    pos += 2
    pos += 1
    extensoes: list[dict[str, Any]] = []
    if pos + 2 <= len(corpo):
        tamanho_ext = struct.unpack(">H", corpo[pos:pos + 2])[0]
        pos += 2
        fim = min(len(corpo), pos + tamanho_ext)
        while pos + 4 <= fim:
            tipo_ext, tam_ext = struct.unpack(">HH", corpo[pos:pos + 4])
            valor = corpo[pos + 4:pos + 4 + tam_ext]
            extensoes.append({"tipo": tipo_ext, "valor_hex": valor.hex()})
            pos += 4 + tam_ext
    return {"versao": versao, "cifra": cifra, "extensoes": extensoes}


def techint_jarm_fingerprint_compute(
    host: str,
    porta: int = 443,
    alvo_autorizado: bool = False,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """JARM de um servidor TLS (10 ClientHellos + hash de 62 caracteres).

    Implementação em stdlib do algoritmo publicado pela Salesforce:
    10 sondas variando versão TLS, ordem de cifras, GREASE, ALPN e
    extensões. Os primeiros 30 caracteres codificam versão+cifra de
    cada sonda (``000`` = recusa); os últimos 32 são os primeiros
    caracteres do SHA-256 das extensões devolvidas.

    ATIVO e com OPSEC: conecta ao alvo 10 vezes e aparece nos logs
    dele. Só contra infraestrutura própria, alvo com autorização
    documentada ou serviço público — por isso exige
    ``alvo_autorizado=True`` explícito. Sem varredura em massa.
    """
    hostname = _validate_host(host)
    try:
        port = int(porta)
    except (TypeError, ValueError):
        raise ValidationError(f"porta inválida: {porta!r}") from None
    if not 1 <= port <= 65535:
        raise ValidationError("porta precisa ser de 1 a 65535")
    if not alvo_autorizado:
        return _fail(
            "jarm",
            "JARM é ativo (10 conexões TLS) e só roda contra infraestrutura própria, "
            "alvo com autorização documentada ou serviço público: passe "
            "alvo_autorizado=True para confirmar o escopo",
        )
    _assert_network_allowed("jarm")
    if not (1.0 <= float(timeout) <= 60.0):
        raise ValidationError("timeout precisa ser de 1 a 60 segundos")
    partes: list[str] = []
    extensoes_acumuladas: list[str] = []
    respostas: list[dict[str, Any]] = []
    for indice, probe in enumerate(_JARM_PROBES):
        resposta: dict[str, Any] | None = None
        try:
            with socket.create_connection((hostname, port), timeout=float(timeout)) as sock:
                sock.sendall(_jarm_clienthello(hostname, probe))
                resposta = _jarm_read_serverhello(sock, float(timeout))
        except OSError:
            resposta = None
        if resposta is None or not resposta.get("cifra"):
            partes.append("000")
            respostas.append({"sonda": indice + 1, "resposta": None})
            continue
        versao = resposta["versao"]
        digito_versao = str(versao & 0xFF) if versao else "0"
        partes.append(f"{digito_versao}{resposta['cifra'] & 0xFF:02x}")
        texto_ext = "-".join(
            f"{e['tipo']:04x}{e['valor_hex'] if e['tipo'] in (0x0010, 0x002B) else ''}"
            for e in resposta.get("extensoes", [])
        )
        extensoes_acumuladas.append(texto_ext)
        respostas.append({
            "sonda": indice + 1,
            "versao_tls": f"0x{versao:04x}",
            "cifra": f"0x{resposta['cifra']:04x}",
            "extensoes": resposta.get("extensoes", []),
        })
        time.sleep(0.2)
    primeira_parte = "".join(partes)
    hash_ext = hashlib.sha256("|".join(extensoes_acumuladas).encode()).hexdigest()[:32]
    jarm = primeira_parte + hash_ext
    return _ok(
        "jarm",
        host=hostname,
        porta=port,
        jarm=jarm,
        cifra_versao=primeira_parte,
        extensoes_sha256=hash_ext,
        respostas=respostas,
        sondas_respondidas=sum(1 for r in respostas if r["resposta"] is not None),
    )


_JARM_KNOWN: dict[str, str] = {
    "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1": "Cobalt Strike (padrão)",
    "2ad2ad16d2ad2ad22c42d42d00042d58c7162162b6a603d3d90a2b76865b53": "exemplo da documentação JARM",
    "29d29d00029d29d00029d29d00029d29d9a9176c26e0a2e6b1b2b2b2b2b2b2b": "OpenSSL (padrão, exemplo)",
}


def techint_jarm_fingerprint_compare(jarm: str) -> dict[str, Any]:
    """Compara JARM com base curada de fingerprints conhecidos (offline)."""
    valor = _validate_nonempty(jarm, label="o jarm").lower()
    if not re.fullmatch(r"[0-9a-f]{62}", valor):
        raise ValidationError("JARM inválido (esperado 62 hexadecimais)")
    rotulo = _JARM_KNOWN.get(valor)
    primeira = valor[:30]
    sobreposicao = sum(1 for conhecido in _JARM_KNOWN if conhecido[:30] == primeira)
    return _ok(
        "jarm",
        jarm=valor,
        conhecido=rotulo is not None,
        rotulo=rotulo,
        sobreposicao_primeira_parte=sobreposicao,
        nota="base curada pequena; um JARM desconhecido não é, por si só, malicioso",
    )


def techint_ja4_lookup_database(ja4: str) -> dict[str, Any]:
    """Lookup de JA4 na base oficial (CSV FoxIO, sem chave).

    Baixa o CSV de mapeamento do repositório FoxIO/ja4 e procura o
    fingerprint. Sem API REST documentada; registra a data da consulta.
    """
    valor = _validate_nonempty(ja4, label="o ja4")
    if not re.match(r"\A[a-z0-9]{10}_[a-f0-9]{12}_[a-f0-9]{12}\Z", valor):
        raise ValidationError(f"JA4 inválido: {ja4!r} (esperado 't13d1516h2_8daaf6152771_e5627efa2ab1')")
    text, error = _fetch_text(
        "ja4_database",
        _JA4_CSV_URL,
        _JA4_CSV_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    for row in _parse_csv_text(text or ""):
        candidato = (row.get("JA4") or row.get("ja4") or "").strip()
        if candidato == valor:
            return _ok(
                "ja4_database",
                ja4=valor,
                aplicacao=_first(row, "Application", "application", "App", "app"),
                confianca=_first(row, "Confidence", "confidence"),
                data_consulta=_now_iso(),
                registro=row,
            )
    return _ok("ja4_database", ja4=valor, aplicacao=None,
               data_consulta=_now_iso(),
               mensagem="JA4 não encontrado na base FoxIO (CSV atual)")


_JA4H_METHODS = {"GET": "ge", "POST": "po", "HEAD": "he", "PUT": "pu",
                 "DELETE": "de", "OPTIONS": "op", "PATCH": "pa",
                 "TRACE": "tr", "CONNECT": "co"}


def techint_ja4h_fingerprint(
    metodo: str,
    headers: dict[str, str],
    cookies: dict[str, str] | None = None,
    accept_language: str | None = None,
) -> dict[str, Any]:
    """JA4H (fingerprint de cliente HTTP) a partir de método/headers/cookies/idioma.

    Offline, seguindo a especificação JA4+: método (2 letras) + versão
    HTTP (2 dígitos) + nomes de headers ordenados + nomes de cookies
    ordenados + idioma; SHA-256 truncado em 12 caracteres.
    """
    method = _validate_nonempty(metodo, label="o metodo").upper()
    if method not in _JA4H_METHODS:
        raise ValidationError(f"método inválido: {metodo!r} (GET, POST, HEAD, PUT, DELETE, OPTIONS, PATCH, TRACE, CONNECT)")
    if not isinstance(headers, dict) or not headers:
        raise ValidationError("headers precisa ser um dicionário não vazio {nome: valor}")
    nomes_headers = sorted(str(k).lower() for k in headers)
    versao = "11"
    for chave, valor in headers.items():
        if str(chave).lower() == "x-http-version":
            versao = str(valor).replace(".", "")
    nomes_cookies = sorted(str(k) for k in (cookies or {}))
    idioma = (accept_language or "").strip()
    bruto = (
        _JA4H_METHODS[method] + versao
        + ",".join(nomes_headers)
        + ",".join(nomes_cookies)
        + idioma
    )
    digest = hashlib.sha256(bruto.encode()).hexdigest()[:12]
    return _ok(
        "offline",
        ja4h=digest,
        metodo=method,
        versao_http=versao,
        headers=nomes_headers,
        cookies=nomes_cookies,
        accept_language=idioma or None,
        bruto=bruto,
    )


def techint_ja4s_fingerprint(serverhello: bytes | str) -> dict[str, Any]:
    """JA4S (fingerprint de servidor TLS) a partir de ServerHello.

    Aceita bytes brutos (registro TLS ou corpo do handshake) ou string
    hexadecimal. Extrai versão, cifra, extensões ordenadas e ALPN;
    SHA-256 truncado em 12 caracteres.
    """
    if isinstance(serverhello, str):
        try:
            dados = bytes.fromhex(serverhello.strip())
        except ValueError:
            raise ValidationError("serverhello em string precisa ser hexadecimal") from None
    elif isinstance(serverhello, (bytes, bytearray)):
        dados = bytes(serverhello)
    else:
        raise ValidationError("serverhello precisa ser bytes ou string hexadecimal")
    if len(dados) < 5:
        raise ValidationError("serverhello muito curto para um registro TLS")
    corpo = dados
    if dados[0] == 22 and len(dados) >= 5:
        tamanho = struct.unpack(">H", dados[3:5])[0]
        corpo = dados[5:5 + tamanho]
    if not corpo or corpo[0] != 2:
        raise ValidationError("não é um ServerHello (esperado handshake tipo 2)")
    parsed = _jarm_parse_serverhello(corpo)
    if not parsed.get("cifra"):
        raise ValidationError("não foi possível extrair cifra do ServerHello")
    versao = parsed["versao"]
    extensoes = sorted(e["tipo"] for e in parsed.get("extensoes", []))
    alpn = ""
    for ext in parsed.get("extensoes", []):
        if ext["tipo"] == 0x0010 and ext["valor_hex"]:
            try:
                alpn = bytes.fromhex(ext["valor_hex"])[3:].decode("ascii", errors="ignore")
            except (ValueError, IndexError):
                alpn = ""
    bruto = f"{versao & 0xFF:02d}{parsed['cifra']:04x}" + "".join(f"{e:04x}" for e in extensoes) + alpn
    digest = hashlib.sha256(bruto.encode()).hexdigest()[:12]
    return _ok(
        "offline",
        ja4s=digest,
        versao_tls=f"0x{versao:04x}",
        cifra=f"0x{parsed['cifra']:04x}",
        extensoes=[f"0x{e:04x}" for e in extensoes],
        alpn=alpn or None,
        bruto=bruto,
    )


def techint_tls_clienthello_parse(clienthello: bytes | str) -> dict[str, Any]:
    """Parse estruturado de um ClientHello (versão, cifras, extensões, SNI, ALPN).

    Aceita bytes brutos (registro TLS ou corpo do handshake) ou string
    hexadecimal. Offline; nada é enviado.
    """
    if isinstance(clienthello, str):
        try:
            dados = bytes.fromhex(clienthello.strip())
        except ValueError:
            raise ValidationError("clienthello em string precisa ser hexadecimal") from None
    elif isinstance(clienthello, (bytes, bytearray)):
        dados = bytes(clienthello)
    else:
        raise ValidationError("clienthello precisa ser bytes ou string hexadecimal")
    if len(dados) < 5:
        raise ValidationError("clienthello muito curto para um registro TLS")
    corpo = dados
    if dados[0] == 22 and len(dados) >= 5:
        tamanho = struct.unpack(">H", dados[3:5])[0]
        corpo = dados[5:5 + tamanho]
    if not corpo or corpo[0] != 1 or len(corpo) < 38:
        raise ValidationError("não é um ClientHello (esperado handshake tipo 1)")
    versao = struct.unpack(">H", corpo[4:6])[0]
    pos = 38
    tamanho_sessao = corpo[pos]
    pos += 1 + tamanho_sessao
    if pos + 2 > len(corpo):
        raise ValidationError("ClientHello truncado nas cifras")
    tamanho_cifras = struct.unpack(">H", corpo[pos:pos + 2])[0]
    pos += 2
    cifras = [f"0x{struct.unpack('>H', corpo[pos + i:pos + i + 2])[0]:04x}"
              for i in range(0, tamanho_cifras, 2) if pos + i + 2 <= len(corpo)]
    pos += tamanho_cifras
    if pos < len(corpo):
        pos += 1 + corpo[pos]
    extensoes: list[dict[str, Any]] = []
    sni: str | None = None
    alpn: list[str] = []
    grupos: list[str] = []
    if pos + 2 <= len(corpo):
        tamanho_ext = struct.unpack(">H", corpo[pos:pos + 2])[0]
        pos += 2
        fim = min(len(corpo), pos + tamanho_ext)
        while pos + 4 <= fim:
            tipo_ext, tam_ext = struct.unpack(">HH", corpo[pos:pos + 4])
            valor = corpo[pos + 4:pos + 4 + tam_ext]
            extensoes.append({"tipo": f"0x{tipo_ext:04x}", "tamanho": tam_ext})
            if tipo_ext == 0 and len(valor) >= 5:
                try:
                    sni = valor[5:].decode("ascii", errors="ignore") or None
                except (ValueError, IndexError):
                    sni = None
            elif tipo_ext == 16 and len(valor) >= 2:
                p = 1
                while p + 1 < len(valor):
                    tamanho = valor[p]
                    alpn.append(valor[p + 1:p + 1 + tamanho].decode("ascii", errors="ignore"))
                    p += 1 + tamanho
            elif tipo_ext == 10 and len(valor) >= 2:
                total = struct.unpack(">H", valor[:2])[0]
                grupos = [f"0x{struct.unpack('>H', valor[2 + i:4 + i])[0]:04x}"
                          for i in range(0, total, 2) if 4 + i <= len(valor)]
            pos += 4 + tam_ext
    return _ok(
        "offline",
        versao_tls=f"0x{versao:04x}",
        cifras=cifras,
        total_cifras=len(cifras),
        extensoes=extensoes,
        sni=sni,
        alpn=alpn,
        grupos_suportados=grupos,
    )


_CIPHER_STRENGTH: dict[str, tuple[str, str]] = {
    "0x1301": ("forte", "TLS 1.3 AES-128-GCM"),
    "0x1302": ("forte", "TLS 1.3 AES-256-GCM"),
    "0x1303": ("forte", "TLS 1.3 ChaCha20-Poly1305"),
    "0xc02b": ("forte", "ECDHE-ECDSA-AES128-GCM-SHA256"),
    "0xc02f": ("forte", "ECDHE-RSA-AES128-GCM-SHA256"),
    "0xc02c": ("forte", "ECDHE-ECDSA-AES256-GCM-SHA384"),
    "0xc030": ("forte", "ECDHE-RSA-AES256-GCM-SHA384"),
    "0xcca9": ("forte", "ECDHE-ECDSA-CHACHA20-POLY1305"),
    "0xcca8": ("forte", "ECDHE-RSA-CHACHA20-POLY1305"),
    "0xc00a": ("fraca", "ECDHE-ECDSA-AES256-SHA (CBC, sem AEAD)"),
    "0xc009": ("fraca", "ECDHE-ECDSA-AES128-SHA (CBC, sem AEAD)"),
    "0xc013": ("fraca", "ECDHE-RSA-AES128-SHA (CBC, sem AEAD)"),
    "0xc014": ("fraca", "ECDHE-RSA-AES256-SHA (CBC, sem AEAD)"),
    "0x009c": ("fraca", "RSA-AES128-GCM-SHA256 (sem PFS)"),
    "0x009d": ("fraca", "RSA-AES256-GCM-SHA384 (sem PFS)"),
    "0x002f": ("fraca", "RSA-AES128-SHA (CBC, sem PFS)"),
    "0x0035": ("fraca", "RSA-AES256-SHA (CBC, sem PFS)"),
    "0x000a": ("obsoleta", "RSA-3DES-EDE-CBC-SHA (3DES, 112 bits)"),
    "0x0005": ("obsoleta", "RSA-RC4-SHA (RC4 quebrado)"),
    "0x0004": ("obsoleta", "RSA-MD5 (MD5 quebrado)"),
    "0xc012": ("fraca", "ECDHE-RSA-3DES-EDE-CBC-SHA (3DES)"),
    "0x009e": ("fraca", "DHE-RSA-AES128-GCM-SHA256"),
    "0x009f": ("fraca", "DHE-RSA-AES256-GCM-SHA384"),
    "0x006b": ("fraca", "DHE-RSA-AES128-SHA256"),
    "0x006a": ("fraca", "DHE-RSA-AES256-SHA256"),
    "0x0033": ("obsoleta", "DHE-RSA-AES128-SHA (CBC)"),
    "0x0039": ("obsoleta", "DHE-RSA-AES256-SHA (CBC)"),
}


def techint_tls_cipher_suite_rank(cifras: list[str]) -> dict[str, Any]:
    """Ranking de força de cifras (tabela IANA + guia Mozilla, offline)."""
    if not isinstance(cifras, list) or not cifras:
        raise ValidationError("cifras precisa ser uma lista não vazia de códigos (ex.: ['0xc02f'])")
    ordem = {"forte": 0, "fraca": 1, "obsoleta": 2, "desconhecida": 3}
    ranking: list[dict[str, Any]] = []
    for cifra in cifras:
        codigo = str(cifra).lower()
        if not codigo.startswith("0x"):
            codigo = "0x" + codigo
        if not re.fullmatch(r"0x[0-9a-f]{4}", codigo):
            raise ValidationError(f"cifra inválida: {cifra!r} (esperado '0xNNNN')")
        forca, nome = _CIPHER_STRENGTH.get(codigo, ("desconhecida", "cifra fora da tabela curada"))
        ranking.append({"cifra": codigo, "nome": nome, "forca": forca})
    ranking.sort(key=lambda r: ordem[r["forca"]])
    return _ok(
        "offline",
        ranking=ranking,
        total=len(ranking),
        fortes=sum(1 for r in ranking if r["forca"] == "forte"),
        fracas=sum(1 for r in ranking if r["forca"] == "fraca"),
        obsoletas=sum(1 for r in ranking if r["forca"] == "obsoleta"),
        desconhecidas=sum(1 for r in ranking if r["forca"] == "desconhecida"),
    )


def _der_tlv(dados: bytes, pos: int) -> tuple[int, int, bytes, int] | None:
    """Lê um TLV DER em ``pos``; devolve (tag, tamanho, valor, próxima_pos)."""
    if pos + 2 > len(dados):
        return None
    tag = dados[pos]
    pos += 1
    if tag & 0x1F == 0x1F:
        while pos < len(dados) and dados[pos] & 0x80:
            pos += 1
        pos += 1
    if pos >= len(dados):
        return None
    primeiro = dados[pos]
    pos += 1
    if primeiro & 0x80 == 0:
        tamanho = primeiro
    else:
        nbytes = primeiro & 0x7F
        if nbytes == 0 or pos + nbytes > len(dados):
            return None
        tamanho = int.from_bytes(dados[pos:pos + nbytes], "big")
        pos += nbytes
    if pos + tamanho > len(dados):
        return None
    return tag, tamanho, dados[pos:pos + tamanho], pos + tamanho


def _der_find_oid(dados: bytes, oid_bytes: bytes) -> bytes | None:
    """Procura um OID DER nos dados e devolve o valor do TLV seguinte."""
    i = 0
    while i + len(oid_bytes) + 2 <= len(dados):
        idx = dados.find(oid_bytes, i)
        if idx < 0:
            return None
        pos = idx + len(oid_bytes)
        tlv = _der_tlv(dados, pos)
        if tlv is None:
            i = idx + 1
            continue
        return tlv[2]
    return None


def techint_cert_sct_verify(cert_pem: str) -> dict[str, Any]:
    """Verifica SCTs (Certificate Transparency) embutidos num certificado.

    Offline na parte estrutural: parseia o PEM/DER, localiza a extensão
    SCT (OID 1.3.6.1.4.1.11129.2.4.2) e valida a estrutura de cada SCT
    (log id, timestamp, assinatura). A verificação criptográfica da
    assinatura exige a chave pública do log (ECDSA, fora da stdlib) e
    é reportada como não verificada, com o log identificado quando
    presente na lista pública de logs do Chrome.
    """
    pem = _validate_nonempty(cert_pem, label="o cert_pem")
    corpo = re.search(r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----", pem)
    if not corpo:
        raise ValidationError("cert_pem inválido (esperado PEM com BEGIN/END CERTIFICATE)")
    try:
        der = base64.b64decode("".join(corpo.group(1).split()))
    except (binascii.Error, ValueError):
        raise ValidationError("cert_pem com base64 inválido") from None
    oid_sct = bytes([0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02])
    extensao = _der_find_oid(der, oid_sct)
    if extensao is None:
        return _ok("offline", scts=[], total=0,
                   mensagem="certificado sem extensão SCT embutida (OID 1.3.6.1.4.1.11129.2.4.2)")
    if extensao and extensao[0] == 0x04:
        inner = _der_tlv(extensao, 0)
        valor = inner[2] if inner else b""
    else:
        valor = extensao
    scts: list[dict[str, Any]] = []
    pos = 0
    if len(valor) >= 2:
        total_lista = struct.unpack(">H", valor[:2])[0]
        pos = 2
        fim = min(len(valor), 2 + total_lista)
        while pos + 2 <= fim:
            tamanho_sct = struct.unpack(">H", valor[pos:pos + 2])[0]
            pos += 2
            bloco = valor[pos:pos + tamanho_sct]
            pos += tamanho_sct
            if len(bloco) < 43:
                continue
            versao_sct = bloco[0]
            log_id = bloco[1:33].hex()
            timestamp_ms = int.from_bytes(bloco[33:41], "big")
            extensoes_len = struct.unpack(">H", bloco[41:43])[0]
            p = 43 + extensoes_len
            assinatura = bloco[p:].hex() if p < len(bloco) else ""
            scts.append({
                "versao": versao_sct,
                "log_id": log_id,
                "timestamp_ms": timestamp_ms,
                "timestamp_utc": datetime.fromtimestamp(timestamp_ms / 1000, tz=timezone.utc).isoformat(),
                "assinatura_hex": assinatura,
                "estrutura_valida": True,
                "assinatura_verificada": False,
                "nota_verificacao": "verificação criptográfica exige a chave pública do log (ECDSA, fora da stdlib)",
            })
    log_list, log_error = _fetch_json(
        "ct_log_list",
        _CT_LOG_LIST,
        _CT_LOG_LIST_HOST,
        max_bytes=_BIG_BYTES,
    )
    if log_error is None and isinstance(log_list, dict):
        for operador in _as_list(log_list.get("operators")):
            for log in _as_list((operador or {}).get("logs")):
                log_id_b64 = log.get("log_id")
                if not log_id_b64:
                    continue
                try:
                    log_id_hex = base64.b64decode(log_id_b64).hex()
                except (binascii.Error, ValueError):
                    continue
                for sct in scts:
                    if sct["log_id"] == log_id_hex:
                        sct["log"] = log.get("description")
                        sct["operador"] = (operador or {}).get("name")
    return _ok(
        "offline",
        scts=scts,
        total=len(scts),
        validos_estruturalmente=sum(1 for s in scts if s["estrutura_valida"]),
    )


_FILE_SIGNATURES: list[tuple[bytes, str, str, str]] = [
    (bytes.fromhex("89504E470D0A1A0A"), "PNG", "png", "imagem PNG"),
    (bytes.fromhex("FFD8FF"), "JPEG", "jpg", "imagem JPEG"),
    (bytes.fromhex("47494638"), "GIF", "gif", "imagem GIF"),
    (bytes.fromhex("25504446"), "PDF", "pdf", "documento PDF"),
    (bytes.fromhex("504B0304"), "ZIP", "zip", "arquivo ZIP (ou Office/OpenDocument)"),
    (bytes.fromhex("504B0506"), "ZIP vazio", "zip", "arquivo ZIP vazio"),
    (bytes.fromhex("1F8B"), "gzip", "gz", "arquivo gzip"),
    (bytes.fromhex("425A68"), "bzip2", "bz2", "arquivo bzip2"),
    (bytes.fromhex("377ABCAF271C"), "7z", "7z", "arquivo 7-Zip"),
    (bytes.fromhex("526172211A0700"), "RAR", "rar", "arquivo RAR"),
    (bytes.fromhex("7573746172"), "tar", "tar", "arquivo tar"),
    (bytes.fromhex("7F454C46"), "ELF", "", "executável ELF (Linux)"),
    (bytes.fromhex("4D5A"), "PE", "exe", "executável PE (Windows)"),
    (bytes.fromhex("FEEDFACE"), "Mach-O 32", "", "executável Mach-O 32 bits"),
    (bytes.fromhex("FEEDFACF"), "Mach-O 64", "", "executável Mach-O 64 bits"),
    (bytes.fromhex("CAFEBABE"), "Java class / Mach-O fat", "class", "classe Java ou binário Mach-O fat"),
    (bytes.fromhex("53514C69746520666F726D6174203300"), "SQLite", "db", "banco SQLite"),
    (bytes.fromhex("00000018667479706D703432"), "MP4", "mp4", "vídeo MP4"),
    (bytes.fromhex("000000206674797069736F6D"), "MP4", "mp4", "vídeo MP4 (ISO)"),
    (bytes.fromhex("494433"), "MP3", "mp3", "áudio MP3 (ID3)"),
    (bytes.fromhex("FFFB"), "MP3", "mp3", "áudio MP3"),
    (bytes.fromhex("4F676753"), "OGG", "ogg", "áudio/vídeo OGG"),
    (bytes.fromhex("52494646"), "RIFF", "wav", "áudio/vídeo RIFF (WAV/AVI)"),
    (bytes.fromhex("3C3F786D6C"), "XML", "xml", "documento XML"),
    (bytes.fromhex("3C21444F4354595045"), "HTML", "html", "documento HTML"),
    (bytes.fromhex("7B5C727466"), "RTF", "rtf", "documento RTF"),
    (bytes.fromhex("D0CF11E0A1B11AE1"), "OLE", "doc", "documento OLE (Office antigo)"),
    (bytes.fromhex("252150532D41646F6265"), "PostScript", "ps", "documento PostScript"),
    (bytes.fromhex("255044462D"), "PDF", "pdf", "documento PDF"),
    (bytes.fromhex("4D546864"), "MIDI", "mid", "áudio MIDI"),
    (bytes.fromhex("38425053"), "PSD", "psd", "imagem Photoshop"),
    (bytes.fromhex("49492A00"), "TIFF", "tif", "imagem TIFF (little-endian)"),
    (bytes.fromhex("4D4D002A"), "TIFF", "tif", "imagem TIFF (big-endian)"),
    (bytes.fromhex("424D"), "BMP", "bmp", "imagem BMP"),
    (bytes.fromhex("57415645"), "WAV", "wav", "áudio WAV"),
    (bytes.fromhex("664C6143"), "FLAC", "flac", "áudio FLAC"),
    (bytes.fromhex("1A45DFA3"), "MKV/WebM", "mkv", "vídeo Matroska/WebM"),
    (bytes.fromhex("2321"), "script", "sh", "script de texto (shebang)"),
    (bytes.fromhex("504B0304140006000800"), "JAR/APK", "jar", "arquivo JAR/APK"),
]


def techint_file_signature_identify(dados: bytes | str) -> dict[str, Any]:
    """Identifica tipo de arquivo por magic bytes (tabela Kessler, offline).

    Aceita bytes ou string hexadecimal. Devolve o tipo, a extensão
    sugerida e o offset da assinatura.
    """
    if isinstance(dados, str):
        try:
            conteudo = bytes.fromhex(dados.strip())
        except ValueError:
            raise ValidationError("dados em string precisam ser hexadecimais") from None
    elif isinstance(dados, (bytes, bytearray)):
        conteudo = bytes(dados)
    else:
        raise ValidationError("dados precisa ser bytes ou string hexadecimal")
    if len(conteudo) < 2:
        raise ValidationError("dados muito curtos para identificar assinatura (mínimo 2 bytes)")
    melhor: tuple[bytes, str, str, str] | None = None
    for assinatura in _FILE_SIGNATURES:
        if conteudo.startswith(assinatura[0]):
            if melhor is None or len(assinatura[0]) > len(melhor[0]):
                melhor = assinatura
    if melhor is None:
        return _ok("offline", tipo=None, extensao_sugerida=None, offset=None,
                   mensagem="assinatura não encontrada na tabela curada",
                   bytes_iniciais=conteudo[:16].hex())
    return _ok(
        "offline",
        tipo=melhor[1],
        extensao_sugerida=melhor[2],
        descricao=melhor[3],
        offset=0,
        tamanho_assinatura=len(melhor[0]),
    )


def techint_file_extension_mismatch(nome_arquivo: str, dados: bytes | str) -> dict[str, Any]:
    """Extensão declarada × tipo real por assinatura (offline)."""
    nome = _validate_nonempty(nome_arquivo, label="o nome_arquivo")
    extensao = nome.rsplit(".", 1)[-1].lower() if "." in nome else ""
    identificado = techint_file_signature_identify(dados)
    if not identificado.get("ok"):
        return identificado
    sugerida = identificado.get("extensao_sugerida") or ""
    confere = (extensao == sugerida) if sugerida else None
    if confere is False:
        return _ok(
            "offline",
            nome_arquivo=nome,
            extensao_declarada=extensao,
            tipo_real=identificado.get("tipo"),
            extensao_sugerida=sugerida,
            confere=False,
            alerta=f"extensão .{extensao} não confere com o tipo real ({identificado.get('tipo')})",
        )
    return _ok(
        "offline",
        nome_arquivo=nome,
        extensao_declarada=extensao,
        tipo_real=identificado.get("tipo"),
        extensao_sugerida=sugerida,
        confere=confere,
    )


_HASH_PATTERNS: list[tuple[re.Pattern, str, int, str]] = [
    (re.compile(r"\A\$argon2(id|i|d)\$"), "argon2", 0, "Argon2 (i/d/id)"),
    (re.compile(r"\A\$2[aby]\$"), "bcrypt", 0, "bcrypt"),
    (re.compile(r"\A\$6\$"), "sha512crypt", 0, "SHA-512 crypt"),
    (re.compile(r"\A\$5\$"), "sha256crypt", 0, "SHA-256 crypt"),
    (re.compile(r"\A\$1\$"), "md5crypt", 0, "MD5 crypt"),
    (re.compile(r"\A\$7\$"), "scrypt", 0, "scrypt"),
    (re.compile(r"\A\$pbkdf2"), "pbkdf2", 0, "PBKDF2"),
    (re.compile(r"\A[0-9a-fA-F]{32}\Z"), "md5", 128, "MD5 (ou NTLM — mesmo formato)"),
    (re.compile(r"\A[0-9a-fA-F]{40}\Z"), "sha1", 160, "SHA-1"),
    (re.compile(r"\A[0-9a-fA-F]{56}\Z"), "sha224", 224, "SHA-224"),
    (re.compile(r"\A[0-9a-fA-F]{64}\Z"), "sha256", 256, "SHA-256"),
    (re.compile(r"\A[0-9a-fA-F]{96}\Z"), "sha384", 384, "SHA-384"),
    (re.compile(r"\A[0-9a-fA-F]{128}\Z"), "sha512", 512, "SHA-512"),
    (re.compile(r"\A[0-9a-fA-F]{128}\Z"), "sha3-512", 512, "SHA3-512 (mesmo tamanho do SHA-512)"),
    (re.compile(r"\A[a-fA-F0-9]{32}:[a-fA-F0-9]+\Z"), "md5_salted", 128, "MD5 com salt"),
    (re.compile(r"\A[A-Za-z0-9+/]{43}={0,2}\Z"), "base64_32b", 256, "base64 de 32 bytes (possível SHA-256)"),
]


def techint_hash_format_detect(hash_str: str) -> dict[str, Any]:
    """Detecta o formato de um hash (MD5/SHA1/SHA256/bcrypt/argon2…, offline).

    Por tamanho e padrão. Formatos com o mesmo tamanho (ex.: MD5 e
    NTLM, ambos 32 hex) são reportados como candidatos, não como certeza.
    """
    valor = _validate_nonempty(hash_str, label="o hash_str").strip()
    candidatos: list[dict[str, Any]] = []
    for padrao, algoritmo, bits, descricao in _HASH_PATTERNS:
        if padrao.match(valor):
            candidatos.append({"algoritmo": algoritmo, "tamanho_bits": bits,
                               "formato": descricao})
    if not candidatos:
        return _ok("offline", hash=valor, algoritmo=None, tamanho_bits=None,
                   formato=None, candidatos=[],
                   mensagem="formato não reconhecido pela tabela curada")
    return _ok(
        "offline",
        hash=valor,
        algoritmo=candidatos[0]["algoritmo"],
        tamanho_bits=candidatos[0]["tamanho_bits"],
        formato=candidatos[0]["formato"],
        candidatos=candidatos,
    )


# ---------------------------------------------------------------------------
# Infraestrutura, tecnologias e SBOM — PeeringDB / Wappalyzer / SBOM


def techint_peeringdb_ix_search(
    nome: str | None = None,
    cidade: str | None = None,
    limite: int = 20,
) -> dict[str, Any]:
    """Internet Exchange por nome ou cidade (PeeringDB API, sem chave)."""
    params: dict[str, str] = {"limit": str(_validate_limit(limite))}
    if nome:
        params["name__contains"] = _validate_nonempty(nome, label="o nome")
    if cidade:
        params["city__contains"] = _validate_nonempty(cidade, label="a cidade")
    data, error = _fetch_json(
        "peeringdb",
        f"{_PEERINGDB_URL}ix?{urlencode(params)}",
        _PEERINGDB_HOST,
    )
    if error is not None:
        return error
    ixs: list[dict[str, Any]] = []
    for item in _as_list((data or {}).get("data")):
        ixs.append({
            "ix": item.get("name"),
            "nome_longo": item.get("name_long"),
            "cidade": item.get("city"),
            "pais": item.get("country"),
            "redes": item.get("net_count"),
            "url": item.get("website"),
            "id": item.get("id"),
        })
    return _ok("peeringdb", ixs=ixs, total=len(ixs))


def techint_peeringdb_network_search(
    asn: int | None = None,
    nome: str | None = None,
) -> dict[str, Any]:
    """Rede por ASN ou nome, com IXs onde anuncia (PeeringDB API, sem chave)."""
    if asn is None and not nome:
        raise ValidationError("informe asn ou nome")
    params: dict[str, str] = {}
    if asn is not None:
        try:
            numero = int(asn)
        except (TypeError, ValueError):
            raise ValidationError(f"ASN inválido: {asn!r}") from None
        if not 0 <= numero <= 4294967295:
            raise ValidationError("ASN precisa ser de 0 a 4294967295")
        params["asn"] = str(numero)
    if nome:
        params["name__contains"] = _validate_nonempty(nome, label="o nome")
    data, error = _fetch_json(
        "peeringdb",
        f"{_PEERINGDB_URL}net?{urlencode(params)}",
        _PEERINGDB_HOST,
    )
    if error is not None:
        return error
    redes: list[dict[str, Any]] = []
    for item in _as_list((data or {}).get("data")):
        redes.append({
            "rede": item.get("name"),
            "asn": item.get("asn"),
            "ixs": item.get("ix_count"),
            "info": item.get("info_traffic"),
            "url": item.get("website"),
            "id": item.get("id"),
        })
    return _ok("peeringdb", redes=redes, total=len(redes))


_WAPPALYZER_CURATED: list[dict[str, Any]] = [
    {"tecnologia": "WordPress", "categoria": "CMS",
     "headers": {"x-powered-by": "wordpress"}, "html": ["wp-content", "wp-includes"],
     "site": "https://wordpress.org"},
    {"tecnologia": "Drupal", "categoria": "CMS",
     "headers": {"x-generator": "drupal"}, "html": ["Drupal.settings", "sites/default/files"],
     "site": "https://www.drupal.org"},
    {"tecnologia": "Joomla", "categoria": "CMS",
     "headers": {"x-powered-by": "joomla"}, "html": ["media/jui", "Joomla!"],
     "site": "https://www.joomla.org"},
    {"tecnologia": "nginx", "categoria": "Servidor web",
     "headers": {"server": "nginx"}, "html": [], "site": "https://nginx.org"},
    {"tecnologia": "Apache", "categoria": "Servidor web",
     "headers": {"server": "apache"}, "html": [], "site": "https://httpd.apache.org"},
    {"tecnologia": "PHP", "categoria": "Linguagem",
     "headers": {"x-powered-by": "php"}, "html": [], "site": "https://www.php.net"},
    {"tecnologia": "jQuery", "categoria": "Biblioteca JS",
     "headers": {}, "html": ["jquery"], "site": "https://jquery.com"},
    {"tecnologia": "React", "categoria": "Framework JS",
     "headers": {}, "html": ["react", "__REACT"], "site": "https://react.dev"},
    {"tecnologia": "Vue.js", "categoria": "Framework JS",
     "headers": {}, "html": ["vue.js", "__VUE__"], "site": "https://vuejs.org"},
    {"tecnologia": "Angular", "categoria": "Framework JS",
     "headers": {}, "html": ["ng-version", "angular"], "site": "https://angular.dev"},
    {"tecnologia": "Cloudflare", "categoria": "CDN/WAF",
     "headers": {"server": "cloudflare", "cf-ray": ""}, "html": [], "site": "https://www.cloudflare.com"},
    {"tecnologia": "Google Analytics", "categoria": "Analytics",
     "headers": {}, "html": ["google-analytics.com", "gtag("], "site": "https://analytics.google.com"},
    {"tecnologia": "Bootstrap", "categoria": "Framework CSS",
     "headers": {}, "html": ["bootstrap"], "site": "https://getbootstrap.com"},
    {"tecnologia": "Django", "categoria": "Framework web",
     "headers": {"server": "wsgiserver"}, "html": ["csrfmiddlewaretoken"], "site": "https://www.djangoproject.com"},
    {"tecnologia": "Laravel", "categoria": "Framework web",
     "headers": {"x-powered-by": "laravel"}, "html": ["laravel"], "site": "https://laravel.com"},
    {"tecnologia": "Microsoft ASP.NET", "categoria": "Framework web",
     "headers": {"x-powered-by": "asp.net", "x-aspnet-version": ""}, "html": [],
     "site": "https://dotnet.microsoft.com"},
    {"tecnologia": "Node.js", "categoria": "Runtime",
     "headers": {"x-powered-by": "express"}, "html": [], "site": "https://nodejs.org"},
    {"tecnologia": "Express", "categoria": "Framework web",
     "headers": {"x-powered-by": "express"}, "html": [], "site": "https://expressjs.com"},
    {"tecnologia": "MySQL", "categoria": "Banco de dados",
     "headers": {}, "html": ["mysql"], "site": "https://www.mysql.com"},
    {"tecnologia": "Google Tag Manager", "categoria": "Tag manager",
     "headers": {}, "html": ["googletagmanager.com"], "site": "https://tagmanager.google.com"},
]


def techint_wappalyzer_technology_lookup(nome: str) -> dict[str, Any]:
    """Tecnologia por nome na base Wappalyzer (GitHub, sem chave).

    A base aberta é dividida por letra inicial
    (``src/technologies/{letra}.json``); a consulta baixa só o arquivo
    da letra.
    """
    tecnologia = _validate_nonempty(nome, label="o nome").lower()
    letra = tecnologia[0] if tecnologia[0].isalpha() else "_"
    data, error = _fetch_json(
        "wappalyzer",
        f"{_WAPPALYZER_BASE}{letra}.json",
        _WAPPALYZER_HOST,
        max_bytes=_BIG_BYTES,
    )
    if error is not None:
        return error
    for chave, valor in (data or {}).items():
        if not isinstance(valor, dict):
            continue
        if chave.lower() == tecnologia or (valor.get("name") or "").lower() == tecnologia:
            return _ok(
                "wappalyzer",
                tecnologia=valor.get("name") or chave,
                categoria=_as_list(valor.get("cats")),
                site=valor.get("website"),
                implicacoes=valor.get("implies"),
                descricao=valor.get("description"),
            )
    return _fail("wappalyzer", f"tecnologia {nome!r} não encontrada na base Wappalyzer")


def techint_wappalyzer_technology_detect(
    headers: dict[str, str],
    html: str | None = None,
) -> dict[str, Any]:
    """Detecta tecnologias a partir de headers/HTML fornecidos (base local).

    Offline, sobre uma base curada de tecnologias comuns (o mesmo
    formato da base Wappalyzer). Recebe headers e HTML já coletados;
    não abre conexão.
    """
    if not isinstance(headers, dict):
        raise ValidationError("headers precisa ser um dicionário {nome: valor}")
    headers_baixos = {str(k).lower(): str(v).lower() for k, v in headers.items()}
    corpo = (html or "").lower()
    detectadas: list[dict[str, Any]] = []
    for tech in _WAPPALYZER_CURATED:
        evidencias: list[str] = []
        for nome_header, agulha in tech["headers"].items():
            valor = headers_baixos.get(nome_header)
            if valor is not None and (not agulha or agulha in valor):
                evidencias.append(f"header {nome_header}: {valor[:80]}")
        for agulha in tech["html"]:
            if agulha.lower() in corpo:
                evidencias.append(f"HTML contém '{agulha}'")
        if evidencias:
            detectadas.append({
                "tecnologia": tech["tecnologia"],
                "categoria": tech["categoria"],
                "confianca": "alta" if len(evidencias) >= 2 else "media",
                "evidencia": evidencias,
                "site": tech["site"],
            })
    return _ok("wappalyzer", tecnologias=detectadas, total=len(detectadas),
               base="curada local (mesmo formato da base aberta Wappalyzer)")


def techint_http_archive_technology_trend(tecnologia: str, meses: int = 12) -> dict[str, Any]:
    """Tendência de adoção de uma tecnologia na web (HTTP Archive).

    Os dados do HTTP Archive são públicos, mas a consulta exige conta
    Google gratuita com acesso ao BigQuery (projeto
    ``bigquery-public-data``). Sem credencial no código: a função
    devolve erro explicando o requisito e a consulta SQL pronta para
    rodar no console do BigQuery.
    """
    tech = _validate_nonempty(tecnologia, label="a tecnologia")
    meses = max(1, min(120, int(meses)))
    sql = (
        "SELECT FORMAT_DATE('%Y-%m', date) AS mes, "
        "COUNT(DISTINCT url) AS sites, "
        "COUNT(DISTINCT url) / (SELECT COUNT(DISTINCT url) FROM "
        "`bigquery-public-data.httparchive.summary_pages` WHERE date = DATE_TRUNC(CURRENT_DATE(), MONTH)) AS pct_sites "
        f"FROM `bigquery-public-data.httparchive.technologies` "
        f"WHERE app = '{tech}' AND date >= DATE_SUB(CURRENT_DATE(), INTERVAL {meses} MONTH) "
        "GROUP BY mes ORDER BY mes"
    )
    return {
        "source": "http_archive",
        "ok": False,
        "error": "o HTTP Archive exige conta Google gratuita para consultar o BigQuery público "
                 "(dataset bigquery-public-data:httparchive); sem credencial no código. "
                 "Rode a consulta SQL devolvida no console do BigQuery.",
        "tecnologia": tech,
        "meses": meses,
        "consulta_sql": sql,
        "como_obter_acesso": "conta Google gratuita em https://console.cloud.google.com/bigquery "
                             "(o dataset bigquery-public-data é público; o BigQuery cobra só acima da cota gratuita)",
    }


def _sbom_components(sbom: dict[str, Any]) -> list[dict[str, Any]]:
    """Extrai componentes de um SBOM CycloneDX ou SPDX (JSON)."""
    componentes: list[dict[str, Any]] = []
    if "components" in sbom:
        for comp in _as_list(sbom.get("components")):
            if not isinstance(comp, dict):
                continue
            licencas: list[str] = []
            for lic in _as_list(comp.get("licenses")):
                if isinstance(lic, dict):
                    licencas.append(lic.get("license", {}).get("id") or lic.get("expression") or "")
            hashes: dict[str, str] = {}
            for h in _as_list(comp.get("hashes")):
                if isinstance(h, dict) and h.get("alg"):
                    hashes[str(h["alg"]).lower()] = h.get("content", "")
            componentes.append({
                "nome": comp.get("name"),
                "versao": comp.get("version"),
                "tipo": comp.get("type"),
                "licencas": [l for l in licencas if l],
                "hashes": hashes,
                "purl": comp.get("purl"),
            })
    elif "packages" in sbom:
        for pkg in _as_list(sbom.get("packages")):
            if not isinstance(pkg, dict):
                continue
            componentes.append({
                "nome": pkg.get("name"),
                "versao": pkg.get("versionInfo"),
                "tipo": "library",
                "licencas": [pkg.get("licenseConcluded")] if pkg.get("licenseConcluded") else [],
                "hashes": {c.get("algorithm", "").lower().replace("sha", "sha-"): c.get("checksumValue", "")
                           for c in _as_list(pkg.get("checksums")) if isinstance(c, dict)},
                "purl": next((r.get("referenceLocator") for r in _as_list(pkg.get("externalRefs"))
                              if isinstance(r, dict) and r.get("referenceType") == "purl"), None),
            })
    return componentes


def _parse_sbom(sbom_json: str | dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Parseia um SBOM (string JSON ou dict)."""
    if isinstance(sbom_json, dict):
        return sbom_json, None
    if not isinstance(sbom_json, str) or not sbom_json.strip():
        raise ValidationError("sbom_json precisa ser uma string JSON não vazia ou um dicionário")
    try:
        dados = json.loads(sbom_json)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"sbom_json inválido: {exc}") from None
    if not isinstance(dados, dict):
        raise ValidationError("sbom_json precisa ser um objeto JSON (CycloneDX ou SPDX)")
    return dados, None


def techint_sbom_package_inventory(sbom_json: str | dict[str, Any]) -> dict[str, Any]:
    """Inventário de pacotes de um SBOM (CycloneDX/SPDX JSON, offline)."""
    dados, _ = _parse_sbom(sbom_json)
    componentes = _sbom_components(dados or {})
    return _ok(
        "offline",
        formato="CycloneDX" if "components" in (dados or {}) else ("SPDX" if "packages" in (dados or {}) else "desconhecido"),
        pacotes=componentes,
        total=len(componentes),
        sem_versao=sum(1 for c in componentes if not c.get("versao")),
        sem_licenca=sum(1 for c in componentes if not c.get("licencas")),
    )


def _purl_to_deps(purl: str | None, nome: str | None, versao: str | None) -> tuple[str | None, str | None, str | None]:
    """Extrai (sistema, nome, versão) de um purl ou dos campos do SBOM."""
    if purl and purl.startswith("pkg:"):
        partes = purl[4:].split("/", 1)
        sistema = partes[0].split("@")[0]
        resto = partes[1] if len(partes) > 1 else ""
        if "@" in resto:
            nome_purl, versao_purl = resto.rsplit("@", 1)
        else:
            nome_purl, versao_purl = resto, versao
        mapa = {"golang": "go", "maven": "maven", "npm": "npm", "pypi": "pypi", "cargo": "cargo"}
        return mapa.get(sistema), nome_purl.split("/")[-1], versao_purl
    return None, nome, versao


def techint_sbom_vuln_correlate(sbom_json: str | dict[str, Any]) -> dict[str, Any]:
    """Cruza pacotes do SBOM com advisories do deps.dev (sem chave).

    Para cada pacote com purl de ecossistema conhecido (go, maven, npm,
    pypi, cargo), consulta a versão no deps.dev e lê os advisories
    associados. Pacotes sem purl/ecossistema conhecido são reportados
    como não verificados.
    """
    dados, _ = _parse_sbom(sbom_json)
    componentes = _sbom_components(dados or {})
    resultados: list[dict[str, Any]] = []
    for comp in componentes:
        sistema, nome, versao = _purl_to_deps(comp.get("purl"), comp.get("nome"), comp.get("versao"))
        if not sistema or not nome or not versao:
            resultados.append({"pacote": comp.get("nome"), "versao": comp.get("versao"),
                               "vulns": [], "verificado": False,
                               "motivo": "sem purl/ecossistema conhecido para consulta no deps.dev"})
            continue
        data, error = _fetch_json(
            "deps_dev",
            f"{_DEPS_URL}systems/{sistema}/packages/{quote(str(nome), safe='')}"
            f"/versions/{quote(str(versao), safe='')}",
            _DEPS_HOST,
        )
        if error is not None:
            resultados.append({"pacote": nome, "versao": versao, "vulns": [],
                               "verificado": False, "motivo": str(error.get("error"))})
            continue
        vulns: list[dict[str, Any]] = []
        for adv in _as_list((data or {}).get("advisories")):
            vulns.append({"advisory_id": adv.get("id") if isinstance(adv, dict) else str(adv),
                          "titulo": adv.get("title") if isinstance(adv, dict) else None,
                          "severidade": adv.get("severity") if isinstance(adv, dict) else None})
        resultados.append({"pacote": nome, "versao": versao, "sistema": sistema,
                           "vulns": vulns, "verificado": True,
                           "total_vulns": len(vulns)})
    total_vulns = sum(len(r["vulns"]) for r in resultados)
    return _ok("deps_dev", pacotes=resultados, total_pacotes=len(resultados),
               total_vulns=total_vulns,
               verificados=sum(1 for r in resultados if r.get("verificado")))


def techint_license_inventory_scan(lockfile_texto: str, formato: str | None = None) -> dict[str, Any]:
    """Licenças de dependências a partir de lockfiles (offline).

    Parseia package-lock.json, Pipfile.lock, Cargo.lock, poetry.lock,
    Gemfile.lock, composer.lock ou go.mod e devolve pacote, versão e
    licença quando o lockfile a traz. Lockfiles sem campo de licença
    devolvem ``licenca: None`` com risco ``desconhecida`` — a licença
    precisa ser consultada no registro do ecossistema.
    """
    texto = _validate_nonempty(lockfile_texto, label="o lockfile_texto")
    fmt = (formato or "").lower()
    if not fmt:
        if texto.lstrip().startswith("{"):
            fmt = "json"
        elif "[[package]]" in texto:
            fmt = "cargo"
        elif "[[metadata]]" in texto or "name =" in texto:
            fmt = "poetry"
        elif texto.lstrip().startswith("GEM"):
            fmt = "gemfile"
        elif texto.lstrip().startswith("module "):
            fmt = "gomod"
        else:
            fmt = "json"
    pacotes: list[dict[str, Any]] = []
    if fmt == "json":
        try:
            dados = json.loads(texto)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"lockfile JSON inválido: {exc}") from None
        deps = (dados.get("dependencies") or {}) if isinstance(dados, dict) else {}
        if "packages" in dados:
            for caminho, info in (dados.get("packages") or {}).items():
                if not caminho.startswith("node_modules/") or not isinstance(info, dict):
                    continue
                pacotes.append({"pacote": caminho.split("/")[-1], "versao": info.get("version"),
                                "licenca": info.get("license")})
        for nome, info in deps.items():
            if isinstance(info, dict):
                pacotes.append({"pacote": nome, "versao": info.get("version"),
                                "licenca": info.get("license")})
        for nome, info in ((dados.get("default") or {}) if isinstance(dados, dict) else {}).items():
            if isinstance(info, dict):
                pacotes.append({"pacote": nome, "versao": info.get("version"),
                                "licenca": info.get("license")})
    elif fmt == "cargo":
        nome_atual: str | None = None
        versao_atual: str | None = None
        for linha in texto.splitlines():
            linha = linha.strip()
            if linha == "[[package]]":
                if nome_atual:
                    pacotes.append({"pacote": nome_atual, "versao": versao_atual, "licenca": None})
                nome_atual, versao_atual = None, None
            elif linha.startswith('name = '):
                nome_atual = linha.split("=", 1)[1].strip().strip('"')
            elif linha.startswith('version = '):
                versao_atual = linha.split("=", 1)[1].strip().strip('"')
        if nome_atual:
            pacotes.append({"pacote": nome_atual, "versao": versao_atual, "licenca": None})
    elif fmt == "gomod":
        for linha in texto.splitlines():
            linha = linha.strip()
            match = re.match(r"(\S+)\s+v([0-9][^\s]*)", linha)
            if match and not linha.startswith("module"):
                pacotes.append({"pacote": match.group(1), "versao": match.group(2), "licenca": None})
    else:
        for linha in texto.splitlines():
            match = re.match(r"\s{2,4}([A-Za-z0-9_@./-]+)\s+\(?([0-9][^\s)]*)", linha)
            if match:
                pacotes.append({"pacote": match.group(1), "versao": match.group(2), "licenca": None})
    for pacote in pacotes:
        pacote["risco_licenca"] = "desconhecida" if not pacote.get("licenca") else "informada"
    return _ok("offline", formato=fmt, pacotes=pacotes, total=len(pacotes),
               sem_licenca=sum(1 for p in pacotes if not p.get("licenca")))


def techint_supply_chain_risk_score(
    sistema: str,
    nome: str,
    versao: str | None = None,
) -> dict[str, Any]:
    """Score de risco de um pacote (advisories, idade, mantenedores, deps.dev).

    0–100 (maior = mais arriscado). Fatores: advisories registrados na
    versão, idade da versão, número de versões e presença de licença.
    """
    system = _validate_deps_system(sistema)
    package = _validate_nonempty(nome, label="o nome do pacote")
    data, error = _fetch_json(
        "deps_dev",
        f"{_DEPS_URL}systems/{system}/packages/{quote(package, safe='')}",
        _DEPS_HOST,
    )
    if error is not None:
        return error
    versoes = _as_list((data or {}).get("versions"))
    versao_alvo = versao or ((data or {}).get("versionKey", {}) or {}).get("version")
    fatores: list[dict[str, Any]] = []
    score = 0
    if not versoes:
        fatores.append({"fator": "sem versões no deps.dev", "peso": 20})
        score += 20
    else:
        if len(versoes) < 3:
            fatores.append({"fator": "poucas versões publicadas", "peso": 10})
            score += 10
        publicada = None
        for v in versoes:
            if (v.get("versionKey", {}) or {}).get("version") == versao_alvo:
                publicada = v.get("publishedAt")
                break
        if publicada:
            try:
                data_pub = datetime.fromisoformat(str(publicada).replace("Z", "+00:00"))
                idade_dias = (datetime.now(timezone.utc) - data_pub).days
                if idade_dias > 730:
                    fatores.append({"fator": f"versão com {idade_dias} dias (sem atualização)", "peso": 15})
                    score += 15
                elif idade_dias > 365:
                    fatores.append({"fator": f"versão com {idade_dias} dias", "peso": 5})
                    score += 5
            except ValueError:
                pass
    advisories = 0
    if versao_alvo:
        vdata, verror = _fetch_json(
            "deps_dev",
            f"{_DEPS_URL}systems/{system}/packages/{quote(package, safe='')}"
            f"/versions/{quote(str(versao_alvo), safe='')}",
            _DEPS_HOST,
        )
        if verror is None:
            advisories = len(_as_list((vdata or {}).get("advisories")))
            licencas = _as_list((vdata or {}).get("licenses"))
            if not licencas:
                fatores.append({"fator": "versão sem licença declarada", "peso": 10})
                score += 10
    if advisories:
        peso = min(50, advisories * 15)
        fatores.append({"fator": f"{advisories} advisories na versão", "peso": peso})
        score += peso
    score = min(100, score)
    nivel = "baixo" if score < 20 else ("medio" if score < 50 else ("alto" if score < 75 else "critico"))
    return _ok(
        "deps_dev",
        sistema=system,
        pacote=package,
        versao=versao_alvo,
        score=score,
        nivel_risco=nivel,
        fatores=fatores,
        total_versoes=len(versoes),
        total_advisories=advisories,
    )


def techint_technology_fingerprint_cluster(fingerprints: list[dict[str, Any]]) -> dict[str, Any]:
    """Agrupa hosts por fingerprint de tecnologia (JARM + headers + TLS, offline).

    Cada fingerprint precisa de ``host`` e ao menos um de ``jarm``,
    ``ja4``/``ja4s`` ou ``headers``. Hosts com a mesma chave formam um
    cluster.
    """
    if not isinstance(fingerprints, list) or not fingerprints:
        raise ValidationError("fingerprints precisa ser uma lista não vazia")
    clusters: dict[str, list[str]] = {}
    detalhes: dict[str, dict[str, Any]] = {}
    for item in fingerprints:
        if not isinstance(item, dict) or not item.get("host"):
            raise ValidationError("cada fingerprint precisa ser um dicionário com 'host'")
        partes: list[str] = []
        for chave in ("jarm", "ja4", "ja4s", "tls_version", "cipher"):
            if item.get(chave):
                partes.append(f"{chave}={item[chave]}")
        headers = item.get("headers")
        if isinstance(headers, dict):
            partes.append("headers=" + ",".join(f"{k}:{v}" for k, v in sorted(headers.items())))
        if not partes:
            raise ValidationError(f"fingerprint de {item['host']!r} não tem campo de assinatura")
        chave_cluster = "|".join(partes)
        clusters.setdefault(chave_cluster, []).append(str(item["host"]))
        detalhes[chave_cluster] = {"chave": chave_cluster,
                                   "jarm": item.get("jarm"),
                                   "ja4": item.get("ja4"),
                                   "ja4s": item.get("ja4s")}
    saida = [
        {**detalhes[chave], "hosts": hosts, "total_hosts": len(hosts)}
        for chave, hosts in sorted(clusters.items(), key=lambda kv: -len(kv[1]))
    ]
    return _ok("offline", clusters=saida, total_clusters=len(saida),
               total_hosts=len(fingerprints))


# ---------------------------------------------------------------------------
# Catálogo de fontes

SOURCES: dict[str, dict] = {
    "cve_org": {
        "name": "CVE Services API (CVE.org / MITRE)",
        "url": "https://cveawg.mitre.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (leitura)",
        "functions": ["techint_cve_record_fetch", "techint_sbom_vuln_correlate"],
    },
    "mitre_cwe": {
        "name": "MITRE CWE REST API",
        "url": "https://cwe.mitre.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_cwe_lookup", "techint_cwe_top25", "techint_cwe_ancestors"],
    },
    "mitre_capec": {
        "name": "MITRE CAPEC",
        "url": "https://capec.mitre.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (XML para download)",
        "functions": ["techint_capec_attack_pattern"],
    },
    "mitre_attack": {
        "name": "MITRE ATT&CK (STIX)",
        "url": "https://attack.mitre.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_attack_technique_lookup", "techint_attack_tactic_list"],
    },
    "deps_dev": {
        "name": "deps.dev (Google Open Source Insights)",
        "url": "https://api.deps.dev",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_deps_package_lookup", "techint_deps_dependencies",
                      "techint_deps_advisory_impact", "techint_deps_hash_lookup",
                      "techint_sbom_vuln_correlate", "techint_supply_chain_risk_score"],
    },
    "pypi": {
        "name": "PyPI JSON API",
        "url": "https://pypi.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_pypi_package_info"],
    },
    "npm_registry": {
        "name": "npm registry",
        "url": "https://registry.npmjs.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_npm_package_info"],
    },
    "crates_io": {
        "name": "crates.io API",
        "url": "https://crates.io",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_crates_package_info"],
    },
    "maven_central": {
        "name": "Maven Central Search",
        "url": "https://search.maven.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_maven_artifact_search"],
    },
    "rustsec": {
        "name": "RustSec Advisory Database",
        "url": "https://rustsec.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_rustsec_advisory_lookup", "techint_rustsec_advisory_search"],
    },
    "go_vulndb": {
        "name": "Go Vulnerability Database (govulncheck)",
        "url": "https://vuln.go.dev",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_go_vuln_check"],
    },
    "debian_security_tracker": {
        "name": "Debian Security Tracker",
        "url": "https://security-tracker.debian.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_debian_cve_status", "techint_debian_package_cves"],
    },
    "spdx_license_list": {
        "name": "SPDX License List",
        "url": "https://spdx.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_spdx_license_lookup", "techint_spdx_license_compatibility"],
    },
    "iana_registries": {
        "name": "IANA Protocol Registries",
        "url": "https://iana.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_iana_port_lookup", "techint_iana_protocol_number",
                      "techint_iana_tls_cipher_lookup", "techint_iana_media_type_lookup",
                      "techint_iana_http_status_lookup", "techint_iana_pen_lookup",
                      "techint_tls_cipher_suite_rank"],
    },
    "rfc_editor": {
        "name": "RFC Editor",
        "url": "https://rfc-editor.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_rfc_lookup", "techint_rfc_status_check"],
    },
    "ieee_oui": {
        "name": "IEEE OUI / MA-L",
        "url": "https://standards-oui.ieee.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_oui_lookup"],
    },
    "tranco_list": {
        "name": "Tranco List",
        "url": "https://tranco-list.eu",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_tranco_rank_lookup", "techint_tranco_list_download"],
    },
    "public_suffix_list": {
        "name": "Public Suffix List (Mozilla)",
        "url": "https://publicsuffix.org",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_public_suffix_parse", "techint_public_suffix_registrable"],
    },
    "mdn_observatory": {
        "name": "MDN HTTP Observatory API v2",
        "url": "https://observatory-api.mdn.mozilla.net",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (histórico de scans público)",
        "functions": ["techint_observatory_scan"],
    },
    "ssllabs": {
        "name": "Qualys SSL Labs API",
        "url": "https://ssllabs.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_ssllabs_scan"],
    },
    "jarm": {
        "name": "JARM (Salesforce)",
        "url": "https://github.com/salesforce/jarm",
        "needs_key": False,
        "free_tier": "Grátis, código aberto BSD-3 (só alvos autorizados)",
        "functions": ["techint_jarm_fingerprint_compute", "techint_jarm_fingerprint_compare"],
    },
    "ja4_database": {
        "name": "JA4+ Database (FoxIO)",
        "url": "https://ja4db.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave (CSV de mapeamento)",
        "functions": ["techint_ja4_lookup_database"],
    },
    "peeringdb": {
        "name": "PeeringDB",
        "url": "https://peeringdb.com",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_peeringdb_ix_search", "techint_peeringdb_network_search"],
    },
    "wappalyzer": {
        "name": "Wappalyzer (technologies.json)",
        "url": "https://wappalyzer.com",
        "needs_key": False,
        "free_tier": "Grátis, dados abertos no GitHub",
        "functions": ["techint_wappalyzer_technology_lookup",
                      "techint_wappalyzer_technology_detect"],
    },
    "http_archive": {
        "name": "HTTP Archive",
        "url": "https://httparchive.org",
        "needs_key": True,
        "free_tier": "Dados públicos; consulta via BigQuery exige conta Google gratuita",
        "functions": ["techint_http_archive_technology_trend"],
    },
    "ct_log_list": {
        "name": "Chrome CT Log List",
        "url": "https://www.gstatic.com/ct/log_list/v3/log_list.json",
        "needs_key": False,
        "free_tier": "Grátis, sem chave",
        "functions": ["techint_cert_sct_verify"],
    },
    "offline": {
        "name": "Offline (cálculos locais, sem rede)",
        "url": "",
        "needs_key": False,
        "free_tier": "Sempre disponível",
        "functions": ["techint_spdx_license_compatibility", "techint_csp_policy_parse",
                      "techint_banner_service_identify", "techint_ja4h_fingerprint",
                      "techint_ja4s_fingerprint", "techint_tls_clienthello_parse",
                      "techint_tls_cipher_suite_rank", "techint_cert_sct_verify",
                      "techint_file_signature_identify", "techint_file_extension_mismatch",
                      "techint_hash_format_detect", "techint_sbom_package_inventory",
                      "techint_license_inventory_scan", "techint_technology_fingerprint_cluster"],
    },
}

__all__ = [
    "techint_cve_record_fetch",
    "techint_cwe_lookup",
    "techint_cwe_top25",
    "techint_cwe_ancestors",
    "techint_capec_attack_pattern",
    "techint_attack_technique_lookup",
    "techint_attack_tactic_list",
    "techint_deps_package_lookup",
    "techint_deps_dependencies",
    "techint_deps_advisory_impact",
    "techint_deps_hash_lookup",
    "techint_pypi_package_info",
    "techint_npm_package_info",
    "techint_crates_package_info",
    "techint_maven_artifact_search",
    "techint_rustsec_advisory_lookup",
    "techint_rustsec_advisory_search",
    "techint_go_vuln_check",
    "techint_debian_cve_status",
    "techint_debian_package_cves",
    "techint_spdx_license_lookup",
    "techint_spdx_license_compatibility",
    "techint_iana_port_lookup",
    "techint_iana_protocol_number",
    "techint_iana_tls_cipher_lookup",
    "techint_iana_media_type_lookup",
    "techint_iana_http_status_lookup",
    "techint_iana_pen_lookup",
    "techint_rfc_lookup",
    "techint_rfc_status_check",
    "techint_oui_lookup",
    "techint_tranco_rank_lookup",
    "techint_tranco_list_download",
    "techint_public_suffix_parse",
    "techint_public_suffix_registrable",
    "techint_observatory_scan",
    "techint_ssllabs_scan",
    "techint_csp_policy_parse",
    "techint_banner_service_identify",
    "techint_jarm_fingerprint_compute",
    "techint_jarm_fingerprint_compare",
    "techint_ja4_lookup_database",
    "techint_ja4h_fingerprint",
    "techint_ja4s_fingerprint",
    "techint_tls_clienthello_parse",
    "techint_tls_cipher_suite_rank",
    "techint_cert_sct_verify",
    "techint_file_signature_identify",
    "techint_file_extension_mismatch",
    "techint_hash_format_detect",
    "techint_peeringdb_ix_search",
    "techint_peeringdb_network_search",
    "techint_wappalyzer_technology_lookup",
    "techint_wappalyzer_technology_detect",
    "techint_http_archive_technology_trend",
    "techint_sbom_package_inventory",
    "techint_sbom_vuln_correlate",
    "techint_license_inventory_scan",
    "techint_supply_chain_risk_score",
    "techint_technology_fingerprint_cluster",
    "SOURCES",
]
