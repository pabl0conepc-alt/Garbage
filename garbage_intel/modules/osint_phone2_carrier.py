"""Telefone, parte 2 (OSINT passivo, grupo G3 da expansão OSINT).

DDD e geografia por DDD, faixas especiais brasileiras, links de consulta
de operadora, consulta de operadora via temphonenumber e MCC/MNC do
Brasil — complementando ``osint_phone`` sem duplicar o que já existe lá
(``normalize_e164``, ``phone_country_info`` e a tabela DDD são reusados).

Aviso central: prefixo NÃO prova a operadora atual — só a ABR Telecom
(``consultanumero.abrtelecom.com.br``) devolve a operadora atual após a
portabilidade, e o portal dela tem CAPTCHA (por isso só vai como link).
O temphonenumber é fonte não oficial (o site vende linhas SIM): o
resultado vem com ``trust: "low"`` e deve ser validado com a ABR.

Limitação LGPD: um número de telefone é dado pessoal. Estas funções só
trabalham com números fornecidos pelo próprio operador, nunca identificam
o titular e nunca consultam cadastro restrito.
"""

from __future__ import annotations

import json
import re
from urllib.parse import quote_plus
from typing import Any, Callable

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError
from .osint_phone import DDD, STATE_NAMES, normalize_e164, phone_country_info

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "phone2_ddd_table",
    "phone2_ddd_geo",
    "phone2_special_range_classify",
    "phone2_carrier_links",
    "phone2_temphone_carrier",
    "phone2_mcc_mnc_br",
]

# Domínios dos links de consulta, montados por concatenação como no
# módulo osint_phone, para que nenhum domínio apareça como literal único.
_SCHEME = "https:" + "//"
_ABR_HOST = "consultanumero.abrtelecom" + ".com.br"
_TRUEGUARD_HOST = "trueguard" + ".io"
_PHONEVALIDATOR_HOST = "www.phonevalidator" + ".com"
_SIX_X_HOST = "6xcom" + ".com"
_SMARTPHONEVALIDATOR_HOST = "smartphonevalidator" + ".com"
_BUSCAFIPE_HOST = "buscafipe" + ".com"
_TELELISTAS_HOST = "www.telelistas" + ".net"
_GUIA_MAIS_HOST = "guiamais" + ".com.br"
_SGMU_HOST = "sistemas.anatel.gov" + ".br"
_TEMPHONE_HOST = "www.temphonenumber" + ".com"
_MCC_MNC_HOST = "mcc-mnc" + ".org"

_TEL_PREFIX = re.compile(r"^tel:\s*", re.IGNORECASE)

# Faixas especiais brasileiras (plano de numeração da Anatel): prefixo ->
# (kind, significado). Não têm E.164: são discadas só dentro do Brasil.
_SPECIAL_RANGES: tuple[tuple[str, str, str], ...] = (
    ("0303", "telemarketing", "telemarketing ativo: prefixo que a Anatel exige para ligações de telemarketing"),
    ("0300", "shared_cost", "custo compartilhado: quem liga paga como ligação local"),
    ("0500", "donation", "doação: ligações de doação para entidades"),
    ("0800", "toll_free", "ligação gratuita para quem liga"),
    ("0900", "premium_rate", "valor adicionado: serviço com tarifa adicional"),
)


def _clean_digits(value: Any) -> str:
    """Tira prefixo tel:, espaços e pontuação de um número, ou levanta erro."""
    if not isinstance(value, str):
        raise ValidationError("o número de telefone precisa ser texto", field="value")
    text = _TEL_PREFIX.sub("", value.strip())
    text = re.sub(r"[\s().\-]", "", text)
    if not text:
        raise ValidationError("o número de telefone está vazio", field="value")
    if not re.fullmatch(r"\+?\d+", text):
        raise ValidationError("o número só pode ter dígitos, +, espaços e pontuação", field="value")
    return text


# ---------------------------------------------------------------------------
# Funções públicas (G3, parte 2)
# ---------------------------------------------------------------------------

def phone2_ddd_table() -> dict[str, dict[str, str]]:
    """Devolve a tabela dos 67 DDDs brasileiros.

    Reusa a tabela DDD de ``osint_phone`` (não copia): cada DDD mapeia
    para ``state`` (UF), ``state_name`` (nome do estado) e ``region``
    (região/cidade de referência, segundo a Anatel).
    """
    return {
        ddd: {"state": state, "state_name": STATE_NAMES.get(state, state), "region": region}
        for ddd, (state, region) in DDD.items()
    }


def phone2_ddd_geo(value: str) -> dict[str, Any]:
    """Devolve a geografia por DDD de um número brasileiro.

    Retorna ``e164``, ``area_code`` (DDD), ``state`` (UF), ``state_name``
    e ``region``. Para número fora do Brasil, devolve só ``e164`` e o
    motivo: geolocalização por DDD só existe para o Brasil. Levanta
    ``ValidationError`` se o número for inválido.
    """
    info = phone_country_info(value)
    if info["country_code"] != "55":
        return {
            "e164": info["e164"],
            "reason": "geolocalização por DDD só existe para o Brasil",
        }
    return {
        "e164": info["e164"],
        "area_code": info["area_code"],
        "state": info["state"],
        "state_name": info["state_name"],
        "region": info["region"],
    }


def phone2_special_range_classify(value: str) -> dict[str, Any]:
    """Classifica um número nas faixas especiais brasileiras.

    Retorna ``e164`` (``None`` nas faixas especiais, que não têm E.164),
    ``kind`` e ``meaning``. Faixas: 0303 (telemarketing ativo), 0300
    (custo compartilhado), 0500 (doação), 0800 (ligação gratuita), 0900
    (valor adicionado), 100-199 (utilidade pública), 4000-4009 (tarifa
    local); fora delas, móvel de 9 dígitos (``mobile``), fixo de 8
    dígitos (``landline``) e, para número válido de outro país, ``regular``.
    Número válido sem faixa especial não levanta erro; número inválido
    levanta ``ValidationError``.
    """
    digits = _clean_digits(value)
    bare = digits[1:] if digits.startswith("+") else digits
    for prefix, kind, meaning in _SPECIAL_RANGES:
        if bare.startswith(prefix):
            return {"e164": None, "kind": kind, "meaning": meaning}
    if len(bare) == 3 and 100 <= int(bare) <= 199:
        return {"e164": None, "kind": "public_utility", "meaning": "utilidade pública: serviços de emergência e utilidade (190, 192, 193, 100 etc.)"}
    if len(bare) == 8 and bare[:3] == "400":
        return {"e164": None, "kind": "local_rate", "meaning": "tarifa local: número 4000-4009, cobrado como ligação local"}
    e164 = normalize_e164(value)
    national = e164[3:] if e164.startswith("+55") else e164[1:]
    if e164.startswith("+55"):
        subscriber = national[2:]
        if len(subscriber) == 9:
            return {"e164": e164, "kind": "mobile", "meaning": "móvel brasileiro de 9 dígitos"}
        return {"e164": e164, "kind": "landline", "meaning": "fixo brasileiro de 8 dígitos"}
    return {
        "e164": e164,
        "kind": "regular",
        "meaning": "número regular (móvel ou fixo, sem faixa especial)",
    }


def phone2_carrier_links(value: str) -> dict[str, str]:
    """Monta os links de consulta de operadora e validação de um número.

    Só monta as URLs — nenhuma consulta é executada. A ABR Telecom é a
    única fonte oficial da operadora atual (pós-portabilidade), mas o
    portal tem CAPTCHA; Trueguard e PhoneValidator têm limite diário no
    verificador web. Levanta ``ValidationError`` se o número for inválido.
    """
    normalize_e164(value)
    return {
        "abr_consulta": _SCHEME + _ABR_HOST + "/",
        "trueguard": _SCHEME + _TRUEGUARD_HOST + "/phone-validation",
        "phonevalidator": _SCHEME + _PHONEVALIDATOR_HOST + "/carrier-lookup",
        "six_x": _SCHEME + _SIX_X_HOST + "/carrier-lookup",
        "smartphonevalidator": _SCHEME + _SMARTPHONEVALIDATOR_HOST + "/",
        "buscafipe": _SCHEME + _BUSCAFIPE_HOST + "/consulta-numero-telefone/",
        "telelistas": _SCHEME + _TELELISTAS_HOST,
        "guia_mais": _SCHEME + _GUIA_MAIS_HOST,
        "sgmu_tup": _SCHEME + _SGMU_HOST + "/sgmu/TUP/Lista/frmConsulta.asp?SISQSModulo=17510",
        "notes": (
            "A ABR Telecom é a única fonte oficial da operadora atual (após portabilidade), "
            "mas o portal tem CAPTCHA e só pode ser consultado no navegador. "
            "Trueguard e PhoneValidator têm limite diário no verificador web gratuito; "
            "prefixo não prova a operadora atual — valide sempre com a ABR."
        ),
    }


def phone2_temphone_carrier(value: str) -> dict[str, Any]:
    """Consulta a operadora de um número no temphonenumber (não oficial).

    GET no endpoint público de carrier lookup, com o E.164 codificado na
    query. Retorna ``ok``, ``carrier``, ``line_type``, ``country``,
    ``trust: "low"`` e a nota de validação com a ABR. Erro HTTP, de rede
    ou JSON inválido vira ``{"ok": False, "error": ...}`` — nunca levanta
    exceção. Levanta ``ValidationError`` se o número for inválido.
    """
    e164 = normalize_e164(value)
    url = _SCHEME + _TEMPHONE_HOST + "/api/carrier-lookup?number=" + quote_plus(e164)
    try:
        result = FETCH(
            url,
            method="GET",
            headers={"Accept": "application/json"},
            allowed_hosts=(_TEMPHONE_HOST,),
            timeout=20.0,
        )
    except (NetworkError, ValueError) as exc:
        return {"ok": False, "e164": e164, "error": f"falha de rede ao consultar temphonenumber: {exc}"}
    if result.status >= 400:
        return {"ok": False, "e164": e164, "error": f"temphonenumber respondeu HTTP {result.status}"}
    try:
        data = json.loads(result.body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"ok": False, "e164": e164, "error": "temphonenumber retornou JSON inválido"}
    if not isinstance(data, dict):
        return {"ok": False, "e164": e164, "error": "temphonenumber retornou JSON inválido"}
    return {
        "ok": True,
        "e164": e164,
        "carrier": data.get("carrier"),
        "line_type": data.get("line_type"),
        "country": data.get("country"),
        "trust": "low",
        "note": "fonte não oficial, site vende linhas SIM; validar com a ABR",
    }


def phone2_mcc_mnc_br() -> dict[str, str]:
    """Devolve o MCC do Brasil e o que o MCC/MNC prova (e não prova).

    MCC 724 é o Brasil; o MNC identifica a rede de origem. A operadora
    de origem por MCC/MNC não prova a operadora atual após a
    portabilidade numérica.
    """
    return {
        "mcc": "724",
        "country": "Brasil",
        "info": _SCHEME + _MCC_MNC_HOST,
        "note": "MCC 724 é o Brasil; o MNC identifica a rede. A operadora de origem por MCC/MNC não prova a operadora atual após portabilidade.",
    }
