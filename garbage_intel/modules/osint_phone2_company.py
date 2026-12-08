"""Telefone -> empresa (OSINT passivo, cadeia telefone-CNPJ).

Segunda etapa da cadeia telefone-empresa: o Qual Empresa Me Ligou
(``phone_company_lookup`` em ``osint_phone``) devolve o CNPJ da empresa
dona da linha; aqui o CNPJ é validado offline e enriquecido com fontes
públicas gratuitas e sem chave (CNPJ.ws pública e OpenCNPJ), além dos
links dos portais oficiais que exigem consulta manual.

Fontes já existentes no Garbeige e NÃO duplicadas aqui: BrasilAPI CNPJ,
ReceitaWS, Minha Receita, Portal da Transparência, DOU e dados.gov.br.
Nada de breach, login, certificado digital ou fonte paga (SERPRO,
ReceitaWS comercial, CNPJ.ws comercial, CNPJa, Serasa/SPC — excluídos).

Limitação LGPD: linha de pessoa física (CPF) não devolve titular em
nenhuma fonte desta cadeia. Só ``FETCH`` faz rede, no nível do módulo,
para os testes poderem trocá-lo por mock; as demais funções são offline.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable

from .. import net
from ..errors import ValidationError
from ..net import FetchResult
from .osint_phone import normalize_e164

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "phone2_cnpj_validate",
    "phone2_abr_links",
    "phone2_cnpj_links",
    "phone2_cnpj_ws_lookup",
    "phone2_opencnpj_lookup",
    "phone2_company_chain",
]

# Bases das URLs, montadas por concatenação como em osint_phone.
_SCHEME = "https:" + "//"
_ABR_HOST = "consultanumero.abrtelecom" + ".com.br"
_RECEITA_HOST = "solucoes.receita.fazenda.gov" + ".br"
_REDESIM_HOST = "consultacnpj.redesim.gov" + ".br"
_SIMPLES_HOST = "www8.receita.fazenda.gov" + ".br"
_SINTEGRA_HOST = "www.sintegra.gov" + ".br"
_JUCESP_HOST = "www.jucesponline.sp.gov" + ".br"
_CASADADOS_HOST = "casadosdados" + ".com.br"
_CNPJWS_HOST = "publica.cnpj" + ".ws"
_OPENCNPJ_HOST = "api.opencnpj" + ".org"

_CNPJ_WEIGHTS_1 = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
_CNPJ_WEIGHTS_2 = (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)


# ---------------------------------------------------------------------------
# Internos
# ---------------------------------------------------------------------------

def _check_digit(digits: str, weights: tuple[int, ...]) -> int:
    """Um dígito verificador do CNPJ pelo algoritmo oficial (módulo 11)."""
    remainder = sum(int(d) * w for d, w in zip(digits, weights)) % 11
    return 0 if remainder < 2 else 11 - remainder


def _clean_cnpj(cnpj: Any) -> str:
    """Tira a formatação de um CNPJ, ou levanta erro se não for texto."""
    if not isinstance(cnpj, str):
        raise ValidationError("o CNPJ precisa ser texto", field="cnpj")
    return re.sub(r"\D", "", cnpj)


def _require_valid_cnpj(cnpj: Any) -> str:
    """Devolve os 14 dígitos de um CNPJ válido ou levanta ValidationError."""
    result = phone2_cnpj_validate(cnpj)
    if not result["valid"]:
        raise ValidationError(
            "CNPJ inválido: " + "; ".join(result["reasons"]), field="cnpj"
        )
    assert result["cnpj"] is not None
    return result["cnpj"]


def _text(value: Any, limit: int = 300) -> str:
    """Normaliza um valor qualquer para texto curto, sem quebras."""
    return " ".join(str(value).split())[:limit] if value not in (None, "") else ""


def _join_address(parts: list[Any]) -> str:
    """Junta as partes não vazias de um endereço com vírgula."""
    return ", ".join(_text(part) for part in parts if _text(part))


def _address_from_fields(data: dict[str, Any]) -> str:
    """Monta o endereço a partir dos campos soltos ou do objeto endereco."""
    address = data.get("endereco")
    if isinstance(address, dict):
        return _join_address([
            address.get("logradouro"),
            address.get("numero"),
            address.get("complemento"),
            address.get("bairro"),
            address.get("municipio") or address.get("cidade"),
            address.get("uf"),
            address.get("cep"),
        ])
    if isinstance(address, str):
        return _text(address)
    return _join_address([
        data.get("logradouro"),
        data.get("numero"),
        data.get("complemento"),
        data.get("bairro"),
        data.get("municipio") or data.get("cidade"),
        data.get("uf"),
        data.get("cep"),
    ])


def _situacao(data: dict[str, Any]) -> str:
    """A situação cadastral, aceitando texto ou objeto com descrição."""
    value = data.get("descricao_situacao_cadastral") or data.get("situacao_cadastral")
    if isinstance(value, dict):
        return _text(value.get("descricao") or value.get("codigo"))
    return _text(value)


def _cnae(data: dict[str, Any]) -> str:
    """O CNAE fiscal, com a descrição quando a fonte traz."""
    code = _text(data.get("cnae_fiscal"))
    description = _text(data.get("cnae_fiscal_descricao"))
    if code and description:
        return f"{code} · {description}"
    return code or description


def _fetch_json(url: str, host: str) -> tuple[dict[str, Any] | None, str | None]:
    """GET com FETCH e parse do JSON; erro vira (None, mensagem), sem exceção."""
    try:
        result = FETCH(
            url,
            headers={"Accept": "application/json", "User-Agent": "GARBAGE-workstation (local investigation tool)"},
            allowed_hosts=(host,),
            max_bytes=2 * 1024 * 1024,
            timeout=20.0,
        )
    except Exception as exc:  # erro de rede, política ou resolução
        return None, f"erro de rede: {exc}"
    if result.status >= 400:
        return None, f"a fonte respondeu HTTP {result.status}"
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"a fonte devolveu JSON inválido: {exc}"
    if not isinstance(data, dict):
        return None, "a fonte devolveu JSON sem objeto no topo"
    return data, None


# ---------------------------------------------------------------------------
# Funções públicas
# ---------------------------------------------------------------------------

def phone2_cnpj_validate(cnpj: str) -> dict[str, Any]:
    """Valida um CNPJ offline: formato (14 dígitos) e dígitos verificadores.

    Aceita CNPJ formatado (``11.222.333/0001-81``) e devolve ``valid``,
    ``cnpj`` (os 14 dígitos limpos, ou ``None`` se o formato não fecha)
    e ``reasons`` (lista de motivos). Não levanta erro para entrada
    malformada — só para entrada que não é texto.
    """
    digits = _clean_cnpj(cnpj)
    reasons: list[str] = []
    if len(digits) != 14:
        reasons.append(f"CNPJ precisa de 14 dígitos; foram encontrados {len(digits)}")
        return {"valid": False, "cnpj": None, "reasons": reasons}
    if len(set(digits)) == 1:
        reasons.append("CNPJ com todos os dígitos iguais é inválido")
        return {"valid": False, "cnpj": digits, "reasons": reasons}
    if _check_digit(digits[:12], _CNPJ_WEIGHTS_1) != int(digits[12]):
        reasons.append("primeiro dígito verificador não confere")
    if _check_digit(digits[:13], _CNPJ_WEIGHTS_2) != int(digits[13]):
        reasons.append("segundo dígito verificador não confere")
    return {"valid": not reasons, "cnpj": digits, "reasons": reasons}


def phone2_abr_links(value: str) -> dict[str, str]:
    """Aponta para a consulta de portabilidade da ABR Telecom.

    A Consulta Número da ABR Telecom devolve a operadora atual do número
    e o histórico de portabilidade. O site é interativo e tem CAPTCHA:
    só monta o link e explica o limite, não automatiza a consulta.
    O número é normalizado para E.164 (levanta ``ValidationError`` se
    inválido), mas a consulta em si não usa o número na URL.
    """
    normalize_e164(value)
    return {
        "url": _SCHEME + _ABR_HOST + "/",
        "service": "ABR Telecom — Consulta Número",
        "reveals": "operadora atual + histórico de portabilidade",
        "note": "site interativo com CAPTCHA; consulta manual, não automatizável",
    }


def phone2_cnpj_links(cnpj: str) -> dict[str, str]:
    """Monta os links de enriquecimento por CNPJ (portais e APIs públicas).

    Inclui o comprovante da Receita Federal, Redesim, Simples Nacional,
    Sintegra, Jucesp, Casa dos Dados e as APIs públicas gratuitas CNPJ.ws
    e OpenCNPJ. Só monta as URLs — não executa nenhuma consulta. Levanta
    ``ValidationError`` se o CNPJ for inválido.
    """
    digits = _require_valid_cnpj(cnpj)
    return {
        "receita_comprovante": _SCHEME + _RECEITA_HOST + "/servicos/cnpjreva/cnpjreva_solicitacao.asp",
        "redesim": _SCHEME + _REDESIM_HOST + "/",
        "simples_optantes": _SCHEME + _SIMPLES_HOST + "/SimplesNacional/",
        "sintegra": _SCHEME + _SINTEGRA_HOST + "/",
        "jucesp": _SCHEME + _JUCESP_HOST + "/",
        "casa_dos_dados": _SCHEME + _CASADADOS_HOST + "/solucao/cnpj/ (exige slug da razão social — montar a ficha exige o passo anterior)",
        "cnpj_ws_api": _SCHEME + _CNPJWS_HOST + "/cnpj/" + digits,
        "opencnpj_api": _SCHEME + _OPENCNPJ_HOST + "/" + digits,
    }


def phone2_cnpj_ws_lookup(cnpj: str) -> dict[str, Any]:
    """Consulta o CNPJ na API pública gratuita do CNPJ.ws.

    GET em ``https://publica.cnpj.ws/cnpj/{cnpj}`` via ``FETCH``. Devolve
    ``ok``, ``cnpj``, ``razao_social``, ``fantasia``, ``situacao``,
    ``cnae``, ``endereco`` e ``capital_social``. Erro de HTTP, rede ou
    JSON inválido vira ``{"ok": False, "error": ...}`` sem levantar
    exceção. Levanta ``ValidationError`` se o CNPJ for inválido.
    """
    digits = _require_valid_cnpj(cnpj)
    url = _SCHEME + _CNPJWS_HOST + "/cnpj/" + digits
    data, error = _fetch_json(url, _CNPJWS_HOST)
    if error is not None:
        return {"ok": False, "cnpj": digits, "error": error}
    return {
        "ok": True,
        "cnpj": digits,
        "razao_social": _text(data.get("razao_social")),
        "fantasia": _text(data.get("nome_fantasia")),
        "situacao": _situacao(data),
        "cnae": _cnae(data),
        "endereco": _address_from_fields(data),
        "capital_social": data.get("capital_social"),
    }


def phone2_opencnpj_lookup(cnpj: str) -> dict[str, Any]:
    """Consulta o CNPJ na API pública gratuita do OpenCNPJ.

    GET em ``https://api.opencnpj.org/{cnpj}`` via ``FETCH``. Devolve
    ``ok``, ``cnpj``, ``razao_social``, ``fantasia``, ``situacao``,
    ``cnae``, ``endereco`` e ``qsa`` (quadro de sócios e administradores,
    como a fonte devolve). Erro de HTTP, rede ou JSON inválido vira
    ``{"ok": False, "error": ...}`` sem levantar exceção. Levanta
    ``ValidationError`` se o CNPJ for inválido.
    """
    digits = _require_valid_cnpj(cnpj)
    url = _SCHEME + _OPENCNPJ_HOST + "/" + digits
    data, error = _fetch_json(url, _OPENCNPJ_HOST)
    if error is not None:
        return {"ok": False, "cnpj": digits, "error": error}
    return {
        "ok": True,
        "cnpj": digits,
        "razao_social": _text(data.get("razao_social")),
        "fantasia": _text(data.get("nome_fantasia")),
        "situacao": _situacao(data),
        "cnae": _cnae(data),
        "endereco": _address_from_fields(data),
        "qsa": data.get("qsa") or [],
    }


def phone2_company_chain(value: str) -> dict[str, Any]:
    """Agrega a cadeia telefone -> empresa por CNPJ, com os limites.

    Junta o E.164 do número, o link da ABR Telecom (operadora atual e
    portabilidade), a nota de como obter o CNPJ via Qual Empresa Me
    Ligou (``phone_company_lookup`` em ``osint_phone``) e enriquecê-lo
    com ``phone2_cnpj_links`` / ``phone2_cnpj_ws_lookup`` /
    ``phone2_opencnpj_lookup``, e o limite duro da LGPD: linha de pessoa
    física (CPF) não devolve titular em nenhuma fonte desta cadeia.
    """
    e164 = normalize_e164(value)
    return {
        "e164": e164,
        "abr": phone2_abr_links(value),
        "company_lookup_note": "use phone_company_lookup (osint_phone) para obter o CNPJ via Qual Empresa Me Ligou; com o CNPJ, use phone2_cnpj_links / phone2_cnpj_ws_lookup / phone2_opencnpj_lookup",
        "dados_abertos_note": "Dados Abertos RFB (~7 GB) permitem índice local telefone→CNPJ, mas exigem download + indexação — não implementado como função",
        "hard_limit": "linha de pessoa física (CPF) não devolve titular em nenhuma fonte desta cadeia (LGPD)",
    }
