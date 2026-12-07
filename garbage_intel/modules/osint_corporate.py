"""Empresas e registros públicos (OSINT passivo, só fontes públicas).

Dados cadastrais de empresas via ReceitaWS, variações de razão social,
listas públicas de sanções (OFAC, União Europeia e ONU), busca de marca no
INPI e presença da empresa em redes sociais e buscadores. Nenhuma função
burla autenticação nem acessa dado restrito.

Limitação LGPD: os dados cadastrais de empresas (razão social, endereço,
atividade, situação) são dados públicos de pessoa jurídica. O quadro
societário (``cnpj_partners``) traz nomes de pessoas físicas, mas esses
nomes são dados pessoais **públicos** (publicados pela Receita Federal e
republicados por fontes como a ReceitaWS); o uso aqui é restrito a
investigação documentada, sem cruzamento com dados sensíveis e sem
divulgação fora do relatório da investigação.
"""

from __future__ import annotations

import difflib
import json
import re
import unicodedata
import xml.etree.ElementTree as ET
from typing import Any, Callable
from urllib.parse import quote_plus, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError
from .intel_br_connectors import cnpj_valid

FETCH: Callable[..., FetchResult] = net.fetch

RECEITAWS = "https://receitaws.com.br/v1/cnpj/"
RECEITAWS_HOST = "receitaws.com.br"

# Sufixos de tipo societário que variam na escrita da razão social.
_LEGAL_SUFFIXES = (
    "LTDA",
    "LTDA.",
    "L.T.D.A.",
    "EIRELI",
    "EIRELI.",
    "S.A.",
    "S/A",
    "SA",
    "ME",
    "EPP",
    "EIRELI ME",
    "EIRELI EPP",
    "LTDA ME",
    "LTDA EPP",
    "LTDA - ME",
    "LTDA - EPP",
    "SS",
    "S/S",
)
_SUFFIX_RE = re.compile(
    r"(?:\s+(?:LTDA\.?|L\.T\.D\.A\.?|EIRELI\.?|S\.?A\.?|S/A|ME|EPP|S/S|SS))(?:\s*-\s*(?:ME|EPP))?\s*$",
    re.IGNORECASE,
)
_NON_ALNUM_RE = re.compile(r"[^0-9A-Za-zÀ-ÿ]+")


def _strip_accents(text: str) -> str:
    """Remove acentos (NFKD) sem tocar em outros caracteres."""
    return "".join(char for char in unicodedata.normalize("NFKD", text) if not unicodedata.combining(char))


def _normalize_name(text: str) -> str:
    """Normaliza um nome para comparação: sem acento, minúsculo, só letras e números."""
    cleaned = _strip_accents(str(text or "")).lower()
    cleaned = _NON_ALNUM_RE.sub(" ", cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def _normalize_cnpj(value: str) -> str:
    """Tira a formatação do CNPJ e valida os dígitos verificadores."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("CNPJ vazio")
    digits = re.sub(r"[^0-9A-Za-z]", "", value).upper()
    if not cnpj_valid(digits):
        raise ValidationError("CNPJ inválido (dígitos verificadores não conferem)")
    return digits


def _activities(value: Any) -> list[dict[str, str]]:
    """Normaliza a lista de atividades da ReceitaWS ({code, text})."""
    out = []
    if isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and item.get("text"):
                out.append({"code": str(item.get("code") or ""), "text": str(item["text"])})
    return out


def _receitaws_raw(cnpj: str, fetcher: Callable[..., FetchResult]) -> dict[str, Any] | None:
    """Busca o JSON bruto da ReceitaWS; ``None`` quando o CNPJ não existe."""
    digits = _normalize_cnpj(cnpj)
    result = fetcher(
        f"{RECEITAWS}{digits}",
        headers={"Accept": "application/json"},
        allowed_hosts=(RECEITAWS_HOST,),
    )
    if result.status == 404:
        return None
    if result.status == 429:
        raise NetworkError("a ReceitaWS limitou esta consulta (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a ReceitaWS respondeu HTTP {result.status}")
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a ReceitaWS devolveu JSON inválido") from exc
    if not isinstance(data, dict):
        raise NetworkError("a ReceitaWS devolveu uma resposta inesperada")
    if data.get("status") == "ERROR":
        return None
    return data


# ---------------------------------------------------------------------------
# ReceitaWS


def receitaws_company(cnpj: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Dados públicos de uma empresa pelo CNPJ, via ReceitaWS (sem chave).

    Retorna razão social, nome fantasia, situação, natureza jurídica,
    atividade principal, endereço e capital social. Quando o CNPJ não é
    encontrado, devolve ``{"found": False, ...}`` em vez de levantar erro.
    O ``fetcher`` padrão é o ``FETCH`` do módulo (``garbage_intel.net.fetch``).
    """
    fetcher = fetcher or FETCH
    digits = _normalize_cnpj(cnpj)
    data = _receitaws_raw(digits, fetcher)
    if data is None:
        return {"found": False, "cnpj": digits, "message": "CNPJ não encontrado na ReceitaWS"}
    address_parts = [data.get("logradouro"), data.get("numero"), data.get("complemento"), data.get("bairro")]
    address = ", ".join(str(part) for part in address_parts if part)
    city = ", ".join(str(part) for part in (data.get("municipio"), data.get("uf")) if part)
    return {
        "found": True,
        "cnpj": str(data.get("cnpj") or digits),
        "name": str(data.get("nome") or ""),
        "trade_name": str(data.get("fantasia") or ""),
        "type": str(data.get("tipo") or ""),
        "size": str(data.get("porte") or ""),
        "legal_nature": str(data.get("natureza_juridica") or ""),
        "opened": str(data.get("abertura") or ""),
        "status": str(data.get("situacao") or ""),
        "status_date": str(data.get("data_situacao") or ""),
        "status_reason": str(data.get("motivo_situacao") or ""),
        "main_activity": _activities(data.get("atividade_principal")),
        "secondary_activities": _activities(data.get("atividades_secundarias")),
        "address": address,
        "city": city,
        "zip_code": str(data.get("cep") or ""),
        "phone": str(data.get("telefone") or ""),
        "email": str(data.get("email") or ""),
        "capital": data.get("capital_social"),
        "partners_count": len(data.get("qsa") or []) if isinstance(data.get("qsa"), list) else 0,
        "source_url": f"{RECEITAWS}{digits}",
    }


def cnpj_partners(cnpj: str, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, str]]:
    """Quadro societário (sócios e administradores) de um CNPJ, via ReceitaWS.

    Os nomes são dados pessoais públicos (publicados pela Receita Federal);
    use-os só dentro de uma investigação documentada (ver a docstring do
    módulo). Devolve lista vazia quando o CNPJ não é encontrado.
    O ``fetcher`` padrão é o ``FETCH`` do módulo (``garbage_intel.net.fetch``).
    """
    fetcher = fetcher or FETCH
    digits = _normalize_cnpj(cnpj)
    data = _receitaws_raw(digits, fetcher)
    if data is None:
        return []
    partners = []
    qsa = data.get("qsa")
    if isinstance(qsa, list):
        for item in qsa:
            if not isinstance(item, dict) or not item.get("nome"):
                continue
            partners.append(
                {
                    "name": str(item["nome"]),
                    "role": str(item.get("qual") or ""),
                    "country": str(item.get("pais_origem") or ""),
                    "legal_representative": str(item.get("nome_rep_legal") or ""),
                }
            )
    return partners


# ---------------------------------------------------------------------------
# Variações de nome empresarial


def company_name_variants(name: str) -> list[str]:
    """Variações de escrita de um nome empresarial para buscas.

    Gera a forma original, sem o sufixo societário (LTDA, S.A., EIRELI...),
    com sufixos alternativos, em maiúsculas e em título, e sem acentos.
    A lista é deduplicada preservando a ordem.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("nome empresarial vazio")
    base = re.sub(r"\s+", " ", name.strip())
    stem = _SUFFIX_RE.sub("", base).strip(" .,-")
    if not stem:
        stem = base
    candidates = [
        base,
        stem,
        base.upper(),
        stem.upper(),
        base.title(),
        stem.title(),
        _strip_accents(base),
        _strip_accents(stem),
        f"{stem} LTDA",
        f"{stem} S.A.",
        f"{stem} EIRELI",
        f"{stem} ME",
        f"{stem} EPP",
        re.sub(r"[.,\-/]", "", base),
        re.sub(r"[.,\-/]", "", stem),
    ]
    seen: set[str] = set()
    variants = []
    for candidate in candidates:
        candidate = re.sub(r"\s+", " ", candidate).strip()
        if candidate and candidate not in seen:
            seen.add(candidate)
            variants.append(candidate)
    return variants


# ---------------------------------------------------------------------------
# Listas de sanções (XML público, só biblioteca padrão)


def _local(tag: str) -> str:
    """Nome local de uma tag XML, ignorando o namespace."""
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _parse_xml(data: bytes | str) -> ET.Element:
    """Faz o parse de um XML (bytes ou str); erro de sintaxe vira ValidationError."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    if not raw.strip():
        raise ValidationError("documento XML vazio")
    try:
        return ET.fromstring(raw)
    except ET.ParseError as exc:
        raise ValidationError(f"XML inválido: {exc}") from exc


def _children(element: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in element if _local(child.tag) == name]


def _child_text(element: ET.Element, name: str) -> str:
    for child in element:
        if _local(child.tag) == name:
            return (child.text or "").strip()
    return ""


def _join_names(element: ET.Element, *fields: str) -> str:
    return " ".join(_child_text(element, field) for field in fields if _child_text(element, field)).strip()


def ofac_sdn_parse(data: bytes | str) -> list[dict[str, Any]]:
    """Parse da lista OFAC SDN (XML público do Tesouro dos EUA).

    Cada entrada traz uid, nome, tipo (Individual/Entity/Vessel/Aircraft),
    programas de sanção e eventuais apelidos (aka).
    """
    root = _parse_xml(data)
    entries = []
    for entry in root.iter():
        if _local(entry.tag) != "sdnEntry":
            continue
        name = _join_names(entry, "firstName", "lastName")
        programs = [
            (program.text or "").strip()
            for program_list in _children(entry, "programList")
            for program in _children(program_list, "program")
            if (program.text or "").strip()
        ]
        aliases = []
        for aka_list in _children(entry, "akaList"):
            for aka in _children(aka_list, "aka"):
                alias = _join_names(aka, "firstName", "lastName")
                if alias:
                    aliases.append(alias)
        entries.append(
            {
                "uid": _child_text(entry, "uid"),
                "name": name,
                "type": _child_text(entry, "sdnType"),
                "programs": programs,
                "aliases": aliases,
                "remarks": _child_text(entry, "remarks"),
            }
        )
    return entries


def eu_sanctions_parse(data: bytes | str) -> list[dict[str, Any]]:
    """Parse da lista consolidada de sanções da União Europeia (XML público).

    Cada entidade traz o id lógico, o nome completo, o tipo (person ou
    enterprise) e a base legal (regulamento).
    """
    root = _parse_xml(data)
    entries = []
    for entity in root.iter():
        if _local(entity.tag) != "sanctionEntity":
            continue
        name = ""
        for alias in _children(entity, "nameAlias"):
            if alias.get("wholeName"):
                name = alias.get("wholeName", "").strip()
                break
        subject_type = ""
        for subject in _children(entity, "subjectType"):
            subject_type = (subject.get("code") or "").strip()
            break
        regulation = ""
        for reg in _children(entity, "regulation"):
            regulation = (reg.get("numberTitle") or "").strip()
            break
        entries.append(
            {
                "logical_id": entity.get("logicalId", ""),
                "name": name,
                "type": subject_type,
                "regulation": regulation,
            }
        )
    return entries


def un_sanctions_parse(data: bytes | str) -> list[dict[str, Any]]:
    """Parse da lista consolidada de sanções da ONU (XML público).

    Cobre pessoas (INDIVIDUAL) e entidades (ENTITY): nome completo, número
    de referência, data de inclusão e tipo de lista.
    """
    root = _parse_xml(data)
    entries = []
    for element in root.iter():
        tag = _local(element.tag)
        if tag == "INDIVIDUAL":
            name = _join_names(element, "FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")
            entry_type = "individual"
        elif tag == "ENTITY":
            name = _child_text(element, "FIRST_NAME")
            entry_type = "entity"
        else:
            continue
        entries.append(
            {
                "reference_number": _child_text(element, "REFERENCE_NUMBER"),
                "name": name,
                "type": entry_type,
                "listed_on": _child_text(element, "LISTED_ON"),
                "list_type": _child_text(element, "UN_LIST_TYPE"),
                "data_id": _child_text(element, "DATAID"),
            }
        )
    return entries


def sanctions_match(name: str, lists: dict[str, list[dict[str, Any]]], min_score: float = 0.7) -> list[dict[str, Any]]:
    """Casa um nome contra listas de sanções já carregadas (offline).

    Normaliza acentos e caixa, compara por similaridade de sequência e por
    contenção de tokens: se todos os tokens do nome buscado aparecem na
    entrada, o score é 1.0. Devolve os acertos com score >= ``min_score``,
    ordenados do maior para o menor. Não é prova de identidade: nomes
    parecidos geram falsos positivos e precisam de conferência manual.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("nome vazio para busca em listas de sanções")
    if not isinstance(lists, dict):
        raise ValidationError("as listas de sanções devem ser um dicionário")
    query = _normalize_name(name)
    query_tokens = set(query.split())
    if not query_tokens:
        raise ValidationError("nome vazio para busca em listas de sanções")
    matches = []
    for list_name, entries in lists.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            candidates = [entry.get("name", "")]
            candidates += entry.get("aliases", []) if isinstance(entry.get("aliases"), list) else []
            best = 0.0
            matched_name = ""
            for candidate in candidates:
                target = _normalize_name(candidate)
                if not target:
                    continue
                target_tokens = set(target.split())
                if query_tokens <= target_tokens:
                    score = 1.0
                else:
                    score = difflib.SequenceMatcher(None, query, target).ratio()
                    overlap = len(query_tokens & target_tokens) / max(len(query_tokens), 1)
                    score = max(score, overlap)
                if score > best:
                    best = score
                    matched_name = str(candidate)
            if best >= min_score:
                matches.append(
                    {
                        "list": str(list_name),
                        "entry": entry,
                        "matched_name": matched_name,
                        "score": round(best, 3),
                    }
                )
    return sorted(matches, key=lambda item: item["score"], reverse=True)


# ---------------------------------------------------------------------------
# INPI e presença em redes sociais


def inpi_trademark_search_url(name: str) -> str:
    """URL da busca de marca no INPI (pePI) com a expressão já preenchida.

    A busca do pePI é por formulário; a URL aponta para o controlador de
    marcas com a expressão da pesquisa básica. O portal novo de busca do
    INPI fica em servicos.busca.inpi.gov.br/marcas.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("nome da marca vazio")
    query = urlencode({"Action": "search", "ExpressaoPesquisa": name.strip()})
    return f"https://busca.inpi.gov.br/pePI/servlet/MarcasServletController?{query}"


def company_social_presence(name: str) -> dict[str, str]:
    """URLs de busca de uma empresa em buscadores e redes sociais.

    Só monta URLs de busca pública; nenhuma rede é acessada aqui. Não inclui
    busca por mensageiros: o endereço de uma empresa neles não é verificável
    por URL de busca pública.
    """
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("nome da empresa vazio")
    query = quote_plus(name.strip())
    return {
        "google": f"https://www.google.com/search?q={query}",
        "bing": f"https://www.bing.com/search?q={query}",
        "duckduckgo": f"https://duckduckgo.com/?q={query}",
        "linkedin": f"https://www.linkedin.com/search/results/companies/?keywords={query}",
        "instagram": f"https://www.instagram.com/explore/search/keyword/?q={query}",
        "x": f"https://x.com/search?q={query}",
        "facebook": f"https://www.facebook.com/search/top?q={query}",
        "youtube": f"https://www.youtube.com/results?search_query={query}",
    }
