"""Telefone — extração, validação e tabelas (OSINT passivo, lote A06).

Extração de números de texto, detecção de ofuscação e máscara, tabelas
públicas de DDD/UF/região (Anatel), plano de numeração ITU, DDIs,
emergências, MCC/MNC e códigos de operadora brasileiros, classificação
de tipo (premium, gratuito, VoIP, short code) e checagens contra listas
locais fornecidas pelo operador.

Limitação LGPD: um número de telefone é dado pessoal. Estas funções só
trabalham com números fornecidos pelo próprio operador, nunca identificam
o titular, nunca consultam cadastro restrito e nunca burlam autenticação.
As checagens de spam e de vazamento usam apenas listas locais do
operador, nunca rede. A operadora por prefixo é faixa histórica da
Anatel — a portabilidade pode ter mudado a operadora atual.
"""

from __future__ import annotations

import re
from typing import Any, Callable
from urllib.parse import quote

from .. import net
from ..errors import ValidationError
from ..net import FetchResult

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "phone_extract_from_text",
    "phone_obfuscation_detect",
    "phone_ddd_city_map",
    "phone_number_range_check",
    "phone_messaging_app_matrix",
    "phone_timezone_from_code",
    "phone_possible_countries",
    "phone_format_variants",
    "phone_digits_extract",
    "phone_similarity",
    "phone_sequential_detect",
    "phone_vanity_detect",
    "phone_spam_score_local",
    "phone_breach_corpus_check",
    "phone_search_urls",
    "phone_number_age_hint",
    "phone_numbering_plan_table",
    "phone_emergency_numbers",
    "phone_international_format_variants",
    "phone_national_prefix_rules",
    "phone_br_ninth_digit_check",
    "phone_voip_range_check",
    "phone_premium_rate_detect",
    "phone_toll_free_detect",
    "phone_short_code_detect",
    "phone_calling_codes_table",
    "phone_sms_gateway_domains",
    "phone_number_in_url_detect",
    "phone_tel_uri_parse",
    "phone_carrier_mcc_mnc",
    "phone_operator_code_br",
    "phone_area_code_to_region",
    "phone_mask_detect",
]

# DDD -> (cidade principal, UF). Tabela pública da Anatel.
DDD_TABLE: dict[str, tuple[str, str]] = {
    "11": ("São Paulo", "SP"), "12": ("São José dos Campos", "SP"),
    "13": ("Santos", "SP"), "14": ("Bauru", "SP"), "15": ("Sorocaba", "SP"),
    "16": ("Ribeirão Preto", "SP"), "17": ("São José do Rio Preto", "SP"),
    "18": ("Presidente Prudente", "SP"), "19": ("Campinas", "SP"),
    "21": ("Rio de Janeiro", "RJ"), "22": ("Campos dos Goytacazes", "RJ"),
    "24": ("Petrópolis", "RJ"), "27": ("Vitória", "ES"),
    "28": ("Cachoeiro de Itapemirim", "ES"), "31": ("Belo Horizonte", "MG"),
    "32": ("Juiz de Fora", "MG"), "33": ("Governador Valadares", "MG"),
    "34": ("Uberlândia", "MG"), "35": ("Poços de Caldas", "MG"),
    "37": ("Divinópolis", "MG"), "38": ("Montes Claros", "MG"),
    "41": ("Curitiba", "PR"), "42": ("Ponta Grossa", "PR"),
    "43": ("Londrina", "PR"), "44": ("Maringá", "PR"), "45": ("Cascavel", "PR"),
    "46": ("Francisco Beltrão", "PR"), "47": ("Joinville", "SC"),
    "48": ("Florianópolis", "SC"), "49": ("Chapecó", "SC"),
    "51": ("Porto Alegre", "RS"), "53": ("Pelotas", "RS"),
    "54": ("Caxias do Sul", "RS"), "55": ("Santa Maria", "RS"),
    "61": ("Brasília", "DF"), "62": ("Goiânia", "GO"), "63": ("Palmas", "TO"),
    "64": ("Rio Verde", "GO"), "65": ("Cuiabá", "MT"),
    "66": ("Rondonópolis", "MT"), "67": ("Campo Grande", "MS"),
    "68": ("Rio Branco", "AC"), "69": ("Porto Velho", "RO"),
    "71": ("Salvador", "BA"), "73": ("Ilhéus", "BA"), "74": ("Juazeiro", "BA"),
    "75": ("Feira de Santana", "BA"), "77": ("Vitória da Conquista", "BA"),
    "79": ("Aracaju", "SE"), "81": ("Recife", "PE"), "82": ("Maceió", "AL"),
    "83": ("João Pessoa", "PB"), "84": ("Natal", "RN"), "85": ("Fortaleza", "CE"),
    "86": ("Teresina", "PI"), "87": ("Petrolina", "PE"),
    "88": ("Juazeiro do Norte", "CE"), "89": ("Picos", "PI"),
    "91": ("Belém", "PA"), "92": ("Manaus", "AM"), "93": ("Santarém", "PA"),
    "94": ("Marabá", "PA"), "95": ("Boa Vista", "RR"), "96": ("Macapá", "AP"),
    "97": ("Coari", "AM"), "98": ("São Luís", "MA"), "99": ("Imperatriz", "MA"),
}

# DDI -> (país em PT-BR, fuso(s) UTC, comprimento nacional mín/máx).
COUNTRY_TABLE: dict[str, tuple[str, tuple[str, ...], int, int]] = {
    "55": ("Brasil", ("UTC-5", "UTC-4", "UTC-3", "UTC-2"), 10, 11),
    "1": ("EUA e Canadá", ("UTC-10", "UTC-9", "UTC-8", "UTC-7", "UTC-6", "UTC-5", "UTC-4"), 10, 10),
    "44": ("Reino Unido", ("UTC+0", "UTC+1"), 10, 10),
    "33": ("França", ("UTC+1", "UTC+2"), 9, 9),
    "34": ("Espanha", ("UTC+1", "UTC+2"), 9, 9),
    "39": ("Itália", ("UTC+1", "UTC+2"), 9, 11),
    "49": ("Alemanha", ("UTC+1", "UTC+2"), 10, 11),
    "351": ("Portugal", ("UTC+0", "UTC+1"), 9, 9),
    "34": ("Espanha", ("UTC+1", "UTC+2"), 9, 9),
    "52": ("México", ("UTC-8", "UTC-7", "UTC-6", "UTC-5"), 10, 10),
    "54": ("Argentina", ("UTC-3",), 10, 10),
    "56": ("Chile", ("UTC-4", "UTC-3"), 9, 9),
    "57": ("Colômbia", ("UTC-5",), 10, 10),
    "58": ("Venezuela", ("UTC-4",), 10, 10),
    "51": ("Peru", ("UTC-5",), 9, 9),
    "598": ("Uruguai", ("UTC-3",), 8, 8),
    "595": ("Paraguai", ("UTC-4", "UTC-3"), 9, 9),
    "591": ("Bolívia", ("UTC-4",), 8, 8),
    "593": ("Equador", ("UTC-5", "UTC-6"), 9, 9),
    "81": ("Japão", ("UTC+9",), 10, 10),
    "82": ("Coreia do Sul", ("UTC+9",), 9, 10),
    "86": ("China", ("UTC+8",), 11, 11),
    "91": ("Índia", ("UTC+5:30",), 10, 10),
    "7": ("Rússia e Cazaquistão", ("UTC+2", "UTC+3", "UTC+4", "UTC+5", "UTC+6", "UTC+7", "UTC+8", "UTC+9", "UTC+10", "UTC+11", "UTC+12"), 10, 10),
    "61": ("Austrália", ("UTC+8", "UTC+9:30", "UTC+10", "UTC+10:30", "UTC+11"), 9, 9),
    "64": ("Nova Zelândia", ("UTC+12", "UTC+13"), 8, 9),
    "27": ("África do Sul", ("UTC+2",), 9, 9),
    "234": ("Nigéria", ("UTC+1",), 10, 10),
    "20": ("Egito", ("UTC+2",), 10, 10),
    "31": ("Países Baixos", ("UTC+1", "UTC+2"), 9, 9),
    "32": ("Bélgica", ("UTC+1", "UTC+2"), 9, 9),
    "41": ("Suíça", ("UTC+1", "UTC+2"), 9, 9),
    "43": ("Áustria", ("UTC+1", "UTC+2"), 10, 13),
    "46": ("Suécia", ("UTC+1", "UTC+2"), 9, 9),
    "47": ("Noruega", ("UTC+1", "UTC+2"), 8, 8),
    "48": ("Polônia", ("UTC+1", "UTC+2"), 9, 9),
    "90": ("Turquia", ("UTC+3",), 10, 10),
    "972": ("Israel", ("UTC+2", "UTC+3"), 9, 9),
    "966": ("Arábia Saudita", ("UTC+3",), 9, 9),
    "971": ("Emirados Árabes Unidos", ("UTC+4",), 9, 9),
    "353": ("Irlanda", ("UTC+0", "UTC+1"), 9, 9),
    "355": ("Albânia", ("UTC+1", "UTC+2"), 9, 9),
    "380": ("Ucrânia", ("UTC+2", "UTC+3"), 9, 9),
    "48": ("Polônia", ("UTC+1", "UTC+2"), 9, 9),
}

# País (código ISO) -> apps de mensagem mais usados.
_MESSAGING_MATRIX: dict[str, list[str]] = {
    "BR": ["WhatsApp", "Telegram", "Signal", "Messenger"],
    "US": ["iMessage", "WhatsApp", "Messenger", "Telegram", "Signal"],
    "GB": ["WhatsApp", "iMessage", "Messenger", "Telegram"],
    "DE": ["WhatsApp", "Telegram", "Signal", "Threema"],
    "FR": ["WhatsApp", "Messenger", "Telegram", "Signal"],
    "ES": ["WhatsApp", "Telegram", "Signal"],
    "PT": ["WhatsApp", "Messenger", "Telegram"],
    "MX": ["WhatsApp", "Messenger", "Telegram"],
    "AR": ["WhatsApp", "Telegram", "Signal"],
    "IN": ["WhatsApp", "Telegram", "Signal"],
    "JP": ["LINE", "WhatsApp", "Telegram"],
    "KR": ["KakaoTalk", "LINE", "WhatsApp"],
    "CN": ["WeChat", "QQ"],
    "RU": ["Telegram", "WhatsApp", "Viber"],
    "TR": ["WhatsApp", "Telegram", "BiP"],
    "IT": ["WhatsApp", "Telegram", "Messenger"],
    "NL": ["WhatsApp", "Telegram", "Signal"],
    "AU": ["WhatsApp", "Messenger", "iMessage", "Telegram"],
    "CA": ["iMessage", "WhatsApp", "Messenger", "Telegram"],
    "CL": ["WhatsApp", "Telegram", "Messenger"],
    "CO": ["WhatsApp", "Telegram", "Messenger"],
    "PE": ["WhatsApp", "Messenger", "Telegram"],
    "ZA": ["WhatsApp", "Telegram", "Signal"],
    "NG": ["WhatsApp", "Telegram"],
    "EG": ["WhatsApp", "Messenger", "Telegram"],
    "IL": ["WhatsApp", "Telegram", "Signal"],
    "AE": ["WhatsApp", "Telegram", "Botim"],
    "SE": ["WhatsApp", "Messenger", "Telegram", "Signal"],
    "PL": ["WhatsApp", "Messenger", "Telegram", "Signal"],
    "UA": ["Telegram", "Viber", "WhatsApp"],
}

# País (ISO) -> números de emergência (polícia, bombeiros, ambulância).
_EMERGENCY: dict[str, dict[str, str]] = {
    "BR": {"geral": "190", "policia": "190", "bombeiros": "193", "ambulancia": "192"},
    "US": {"geral": "911", "policia": "911", "bombeiros": "911", "ambulancia": "911"},
    "GB": {"geral": "999", "policia": "999", "bombeiros": "999", "ambulancia": "999"},
    "DE": {"geral": "112", "policia": "110", "bombeiros": "112", "ambulancia": "112"},
    "FR": {"geral": "112", "policia": "17", "bombeiros": "18", "ambulancia": "15"},
    "ES": {"geral": "112", "policia": "091", "bombeiros": "080", "ambulancia": "061"},
    "PT": {"geral": "112", "policia": "112", "bombeiros": "112", "ambulancia": "112"},
    "IT": {"geral": "112", "policia": "113", "bombeiros": "115", "ambulancia": "118"},
    "JP": {"geral": "110", "policia": "110", "bombeiros": "119", "ambulancia": "119"},
    "AU": {"geral": "000", "policia": "000", "bombeiros": "000", "ambulancia": "000"},
    "CA": {"geral": "911", "policia": "911", "bombeiros": "911", "ambulancia": "911"},
    "MX": {"geral": "911", "policia": "911", "bombeiros": "911", "ambulancia": "911"},
    "AR": {"geral": "911", "policia": "911", "bombeiros": "100", "ambulancia": "107"},
    "IN": {"geral": "112", "policia": "100", "bombeiros": "101", "ambulancia": "102"},
    "CN": {"geral": "110", "policia": "110", "bombeiros": "119", "ambulancia": "120"},
    "RU": {"geral": "112", "policia": "102", "bombeiros": "101", "ambulancia": "103"},
    "KR": {"geral": "112", "policia": "112", "bombeiros": "119", "ambulancia": "119"},
    "ZA": {"geral": "10111", "policia": "10111", "bombeiros": "10177", "ambulancia": "10177"},
}

# Prefixo nacional (tronco) por país.
_TRUNK_PREFIX: dict[str, str] = {
    "BR": "0", "US": "1", "GB": "0", "DE": "0", "FR": "0", "ES": "0",
    "PT": "0", "IT": "0", "JP": "0", "AU": "0", "MX": "0", "AR": "0",
    "IN": "0", "CN": "0", "RU": "8", "KR": "0", "ZA": "0", "CA": "1",
    "NL": "0", "SE": "0", "PL": "0", "UA": "0", "TR": "0", "IL": "0",
    "AE": "0", "CL": "0", "CO": "0", "PE": "0", "NG": "0", "EG": "0",
}

# MCC/MNC das operadoras brasileiras (MCC 724).
_MCC_MNC: dict[str, tuple[str, str]] = {
    "72402": ("TIM", "Brasil"), "72403": ("TIM", "Brasil"), "72404": ("TIM", "Brasil"),
    "72405": ("Claro", "Brasil"), "72406": ("Vivo", "Brasil"),
    "72410": ("Vivo", "Brasil"), "72411": ("Vivo", "Brasil"),
    "72423": ("Vivo", "Brasil"), "72431": ("Oi", "Brasil"),
    "72432": ("Oi", "Brasil"), "72433": ("Oi", "Brasil"),
    "72434": ("Oi", "Brasil"), "72407": ("CTBC/Algar", "Brasil"),
    "72408": ("TIM", "Brasil"), "72409": ("Vivo", "Brasil"),
    "72415": ("Sercomtel", "Brasil"), "72416": ("Brasil Telecom/Oi", "Brasil"),
    "72424": ("Amazonia Celular/Oi", "Brasil"), "72430": ("Oi", "Brasil"),
    "72454": ("Nextel/Claro", "Brasil"), "72400": ("Nextel/Claro", "Brasil"),
    "72401": ("Vivo", "Brasil"), "72437": ("Unicel/Aeiou", "Brasil"),
    "72438": ("Unicel/Aeiou", "Brasil"), "72439": ("Unicel/Aeiou", "Brasil"),
}

# Código de seleção de operadora (CSP) -> operadora, Brasil.
_CSP: dict[str, str] = {
    "12": "Algar Telecom", "14": "Oi (Brasil Telecom)", "15": "Vivo",
    "21": "Claro/Embratel", "25": "GVT/Vivo", "31": "Oi", "32": "Convergia",
    "41": "TIM", "43": "Sercomtel", "45": "Global Crossing/Claro",
    "49": "Cambridge", "65": "Fale 65", "75": "Vipway", "85": "Telecom 65",
    "91": "IPCorp", "17": "Transit Telecom",
}

# DDD -> região do Brasil.
_DDD_REGION: dict[str, str] = {
    "11": "Sudeste", "12": "Sudeste", "13": "Sudeste", "14": "Sudeste",
    "15": "Sudeste", "16": "Sudeste", "17": "Sudeste", "18": "Sudeste",
    "19": "Sudeste", "21": "Sudeste", "22": "Sudeste", "24": "Sudeste",
    "27": "Sudeste", "28": "Sudeste", "31": "Sudeste", "32": "Sudeste",
    "33": "Sudeste", "34": "Sudeste", "35": "Sudeste", "37": "Sudeste",
    "38": "Sudeste", "41": "Sul", "42": "Sul", "43": "Sul", "44": "Sul",
    "45": "Sul", "46": "Sul", "47": "Sul", "48": "Sul", "49": "Sul",
    "51": "Sul", "53": "Sul", "54": "Sul", "55": "Sul", "61": "Centro-Oeste",
    "62": "Centro-Oeste", "63": "Norte", "64": "Centro-Oeste",
    "65": "Centro-Oeste", "66": "Centro-Oeste", "67": "Centro-Oeste",
    "68": "Norte", "69": "Norte", "71": "Nordeste", "73": "Nordeste",
    "74": "Nordeste", "75": "Nordeste", "77": "Nordeste", "79": "Nordeste",
    "81": "Nordeste", "82": "Nordeste", "83": "Nordeste", "84": "Nordeste",
    "85": "Nordeste", "86": "Nordeste", "87": "Nordeste", "88": "Nordeste",
    "89": "Nordeste", "91": "Norte", "92": "Norte", "93": "Norte",
    "94": "Norte", "95": "Norte", "96": "Norte", "97": "Norte",
    "98": "Nordeste", "99": "Nordeste",
}

# Domínios de gateway SMS (e-mail -> SMS) conhecidos, por operadora.
_SMS_GATEWAYS: dict[str, list[str]] = {
    "claro_br": ["sms.claro.com.br"],
    "vivo_br": ["sms.vivo.com.br"],
    "tim_br": ["sms.tim.com.br"],
    "oi_br": ["sms.oi.com.br"],
    "verizon_us": ["vtext.com"],
    "att_us": ["txt.att.net"],
    "tmobile_us": ["tmomail.net"],
    "sprint_us": ["messaging.sprintpcs.com"],
    "vodafone_uk": ["vodafone.net"],
    "o2_uk": ["o2.co.uk"],
    "orange_fr": ["orange.fr"],
    "movistar_es": ["movistar.com"],
    "telcel_mx": ["itelcel.com"],
}

# Palavras por extenso para dígitos, em PT-BR.
_SPELLED_DIGITS: dict[str, str] = {
    "zero": "0", "um": "1", "dois": "2", "tres": "3", "três": "3",
    "quatro": "4", "cinco": "5", "seis": "6", "sete": "7", "oito": "8",
    "nove": "9", "meia": "6",
}

_PHONE_RE = re.compile(
    r"(?:\+?55[\s.\-()]*)?"
    r"(?:\(?\d{2}\)?[\s.\-]*)?"
    r"(?:9[\s.\-]*)?\d{4}[\s.\-]*\d{4}"
    r"|\+?\d[\d\s.\-()]{7,}\d"
)


def _digits(value: str) -> str:
    """Extrai só os dígitos de uma string."""
    return re.sub(r"\D", "", value or "")


def _validate_number(value: str) -> str:
    """Valida que o valor é uma string não vazia."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("número deve ser uma string não vazia")
    return value.strip()


def _br_parts(digits: str) -> tuple[str, str, str] | None:
    """Separa um número BR em (DDD, prefixo, sufixo); None se não for BR."""
    core = digits
    if core.startswith("55") and len(core) in (12, 13):
        core = core[2:]
    if core.startswith("0") and len(core) in (11, 12):
        core = core[1:]
    if len(core) == 11:
        return core[:2], core[2:7], core[7:]
    if len(core) == 10:
        return core[:2], core[2:6], core[6:]
    return None


def phone_digits_extract(value: str) -> str:
    """Extrai só os dígitos de um número.

    Remove ``+``, espaços, parênteses e traços. Exemplo:
    ``"(21) 98765-4321"`` vira ``"21987654321"``.
    """
    return _digits(_validate_number(value))


def phone_extract_from_text(text: str) -> list[dict[str, Any]]:
    """Extrai telefones de um texto (BR e internacional).

    Reconhece formatos BR com DDD e 9º dígito, fixos, e números
    internacionais com ``+DDI``. Devolve uma lista de
    ``{"raw", "digits", "country_hint"}`` sem duplicatas. Números com
    menos de 8 dígitos são ignorados.
    """
    if not isinstance(text, str):
        raise ValidationError("text deve ser uma string")
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    pattern = re.compile(
        r"\+?\d{1,3}[\s.\-]?\(?\d{2}\)?[\s.\-]?\d{4,5}[\s.\-]?\d{4}"
        r"|\(?\d{2}\)?[\s.\-]?\d{4,5}[\s.\-]?\d{4}"
        r"|\+\d[\d\s.\-()]{7,}\d"
    )
    for match in pattern.finditer(text):
        raw = match.group(0).strip()
        digits = _digits(raw)
        if len(digits) < 8 or len(digits) > 15:
            continue
        if digits in seen:
            continue
        seen.add(digits)
        hint = "BR" if (digits.startswith("55") and len(digits) in (12, 13)) or len(digits) in (10, 11) else "internacional"
        found.append({"raw": raw, "digits": digits, "country_hint": hint})
    return found


def phone_obfuscation_detect(text: str) -> dict[str, Any]:
    """Detecta ofuscação de telefone no texto.

    Sinais: dígitos por extenso (``nove oito...``), dígitos separados por
    espaços, expressões como ``"me chama no"`` e ``"zap"``. Devolve
    ``{"obfuscated", "signals", "deobfuscated"}``; ``deobfuscated`` é o
    texto com os dígitos por extenso convertidos, quando houver.
    """
    if not isinstance(text, str):
        raise ValidationError("text deve ser uma string")
    signals: list[str] = []
    lower = text.lower()
    if any(word in lower.split() for word in _SPELLED_DIGITS):
        signals.append("digitos_por_extenso")
    if re.search(r"\b\d(?:\s+\d){7,}\b", text):
        signals.append("digitos_separados_por_espaco")
    if re.search(r"me chama no|chama no zap|meu zap|chama no pv|chama no whats", lower):
        signals.append("convite_para_mensageiro")
    if re.search(r"\d[\s.\-]*\d[\s.\-]*\d", text) and ("*" in text or "x" in lower):
        signals.append("mascara_parcial")
    deobfuscated = text
    for word, digit in _SPELLED_DIGITS.items():
        deobfuscated = re.sub(rf"\b{word}\b", digit, deobfuscated, flags=re.IGNORECASE)
    return {
        "text": text,
        "obfuscated": bool(signals),
        "signals": signals,
        "deobfuscated": deobfuscated,
    }


def phone_ddd_city_map(ddd: str | int) -> dict[str, Any]:
    """Mapeia DDD para cidade/UF no Brasil (tabela Anatel).

    Aceita DDD com ou sem zero à esquerda. Devolve
    ``{"ddd", "city", "state", "region"}``; DDD desconhecido levanta
    ValidationError.
    """
    if isinstance(ddd, int):
        code = str(ddd)
    elif isinstance(ddd, str):
        code = ddd.strip().lstrip("0")
    else:
        raise ValidationError("ddd deve ser string ou inteiro")
    if code not in DDD_TABLE:
        raise ValidationError(f"DDD desconhecido: {ddd!r}")
    city, state = DDD_TABLE[code]
    return {"ddd": code, "city": city, "state": state, "region": _DDD_REGION.get(code, "desconhecida")}


def phone_number_range_check(number: str) -> dict[str, Any]:
    """Verifica se o número está numa faixa válida da operadora (BR).

    Checa comprimento, DDD conhecido e primeiro dígito do número local:
    móvel começa com 9 (11 dígitos) e fixo com 2–5 (10 dígitos). A
    portabilidade e novas faixas podem tornar o resultado aproximado.
    Devolve ``{"valid", "type", "reason"}``.
    """
    digits = _digits(_validate_number(number))
    parts = _br_parts(digits)
    if parts is None:
        return {"number": number, "valid": False, "type": None, "reason": "comprimento inválido para número BR (10 ou 11 dígitos, com DDI opcional)"}
    ddd, prefix, _suffix = parts
    if ddd not in DDD_TABLE:
        return {"number": number, "valid": False, "type": None, "reason": f"DDD {ddd} desconhecido"}
    if len(prefix) == 5 and prefix.startswith("9"):
        return {"number": number, "valid": True, "type": "movel", "reason": "móvel com 9º dígito e DDD válido"}
    if len(prefix) == 4 and prefix[0] in "2345":
        return {"number": number, "valid": True, "type": "fixo", "reason": "fixo com DDD válido"}
    if len(prefix) == 5 and prefix.startswith("8"):
        return {"number": number, "valid": True, "type": "movel", "reason": "móvel antigo sem 9º dígito (faixa legada)"}
    return {"number": number, "valid": False, "type": None, "reason": f"prefixo {prefix} fora das faixas móvel/fixo"}


def phone_messaging_app_matrix(country: str) -> list[str]:
    """Matriz de apps de mensagem por país (WhatsApp, Telegram...).

    Recebe o código ISO do país (``BR``, ``US``...). País desconhecido
    devolve a lista genérica global. Ordem aproximada de popularidade.
    """
    if not isinstance(country, str) or not country.strip():
        raise ValidationError("country deve ser um código ISO não vazio")
    code = country.strip().upper()
    return list(_MESSAGING_MATRIX.get(code, ["WhatsApp", "Telegram", "Signal", "Messenger"]))


def phone_timezone_from_code(country_code: str | int) -> dict[str, Any]:
    """Estima fuso horário a partir do DDI.

    Recebe o DDI com ou sem ``+`` (``55``, ``+1``...). Devolve
    ``{"country_code", "country", "timezones"}``. DDI desconhecido
    levanta ValidationError.
    """
    if isinstance(country_code, int):
        code = str(country_code)
    elif isinstance(country_code, str):
        code = country_code.strip().lstrip("+")
    else:
        raise ValidationError("country_code deve ser string ou inteiro")
    if code not in COUNTRY_TABLE:
        raise ValidationError(f"DDI desconhecido: {country_code!r}")
    country, zones, _min_len, _max_len = COUNTRY_TABLE[code]
    return {"country_code": code, "country": country, "timezones": list(zones)}


def phone_possible_countries(number: str) -> list[dict[str, Any]]:
    """Lista países possíveis para um número ambíguo (sem DDI).

    Compara o comprimento do número com os planos de numeração da tabela
    ITU embutida. Devolve países ordenados por compatibilidade de
    comprimento; número com DDI explícito devolve só o país do DDI.
    """
    digits = _digits(_validate_number(number))
    if digits.startswith("+"):
        digits = digits[1:]
    results: list[dict[str, Any]] = []
    for code in sorted(COUNTRY_TABLE, key=len, reverse=True):
        if digits.startswith(code):
            country, zones, _min_len, _max_len = COUNTRY_TABLE[code]
            national = digits[len(code):]
            results.append({"country": country, "country_code": code, "national": national, "match": "ddi"})
            return results
    for code, (country, _zones, min_len, max_len) in COUNTRY_TABLE.items():
        if min_len <= len(digits) <= max_len:
            results.append({"country": country, "country_code": code, "national": digits, "match": "comprimento"})
    results.sort(key=lambda entry: entry["country"])
    return results


def phone_format_variants(number: str) -> dict[str, str]:
    """Gera variantes de formatação (nacional, internacional, sem espaços).

    Para números BR devolve nacional ``(21) 98765-4321``, internacional
    ``+55 21 98765-4321``, E.164 ``+5521987654321`` e compacta. Para
    outros, devolve E.164 e compacta a partir dos dígitos.
    """
    digits = _digits(_validate_number(number))
    parts = _br_parts(digits)
    if parts is None:
        e164 = "+" + digits if digits else ""
        return {"e164": e164, "compact": digits, "international": e164, "national": digits}
    ddd, prefix, suffix = parts
    if len(prefix) == 5:
        national = f"({ddd}) {prefix}-{suffix}"
    else:
        national = f"({ddd}) {prefix}-{suffix}"
    return {
        "national": national,
        "international": f"+55 {ddd} {prefix}-{suffix}",
        "e164": f"+55{ddd}{prefix}{suffix}",
        "compact": f"55{ddd}{prefix}{suffix}",
        "no_spaces": national.replace(" ", "").replace("(", "").replace(")", ""),
    }


def phone_similarity(number_a: str, number_b: str) -> dict[str, Any]:
    """Similaridade entre dois números (dígitos em comum, edição).

    Compara os dígitos com distância de Levenshtein e fração de dígitos
    iguais na mesma posição. Devolve ``{"levenshtein", "similarity",
    "same_position_ratio", "common_digits"}``.
    """
    digits_a = _digits(_validate_number(number_a))
    digits_b = _digits(_validate_number(number_b))
    if not digits_a or not digits_b:
        raise ValidationError("os dois números precisam ter ao menos um dígito")
    previous = list(range(len(digits_b) + 1))
    for i, char_a in enumerate(digits_a, 1):
        current = [i]
        for j, char_b in enumerate(digits_b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b)))
        previous = current
    distance = previous[-1]
    max_len = max(len(digits_a), len(digits_b))
    same_position = sum(1 for x, y in zip(digits_a, digits_b) if x == y)
    return {
        "number_a": digits_a,
        "number_b": digits_b,
        "levenshtein": distance,
        "similarity": round(1.0 - distance / max_len, 4),
        "same_position_ratio": round(same_position / min(len(digits_a), len(digits_b)), 4),
        "common_digits": len(set(digits_a) & set(digits_b)),
    }


def phone_sequential_detect(number: str) -> dict[str, Any]:
    """Detecta sequências no número (1111, 1234, 9876).

    Procura repetições do mesmo dígito (3+) e sequências crescentes ou
    decrescentes (3+). Devolve ``{"sequential", "patterns"}``.
    """
    digits = _digits(_validate_number(number))
    patterns: list[str] = []
    for match in re.finditer(r"(\d)\1{2,}", digits):
        patterns.append(f"repeticao:{match.group(0)}")
    for length in (4, 3):
        for i in range(len(digits) - length + 1):
            chunk = digits[i : i + length]
            ascending = all(int(chunk[j + 1]) - int(chunk[j]) == 1 for j in range(length - 1))
            descending = all(int(chunk[j]) - int(chunk[j + 1]) == 1 for j in range(length - 1))
            if ascending:
                patterns.append(f"crescente:{chunk}")
            elif descending:
                patterns.append(f"decrescente:{chunk}")
    return {"number": digits, "sequential": bool(patterns), "patterns": sorted(set(patterns))}


def phone_vanity_detect(number: str) -> dict[str, Any]:
    """Detecta número vaidade (padrão memorável).

    Sinais: palíndromo, repetições, sequências e poucos dígitos distintos.
    Devolve ``{"vanity", "score", "signals"}``; score 0–1.
    """
    digits = _digits(_validate_number(number))
    signals: list[str] = []
    score = 0.0
    if digits and digits == digits[::-1]:
        signals.append("palindromo")
        score += 0.4
    if re.search(r"(\d)\1{2,}", digits):
        signals.append("repeticao")
        score += 0.3
    seq = phone_sequential_detect(number)
    if seq["sequential"]:
        signals.append("sequencia")
        score += 0.2
    if digits and len(set(digits)) <= 3:
        signals.append("poucos_digitos_distintos")
        score += 0.2
    return {"number": digits, "vanity": bool(signals), "score": round(min(1.0, score), 4), "signals": signals}


def phone_spam_score_local(number: str, known_spam: list[str] | None = None) -> dict[str, Any]:
    """Pontua spam do número contra lista local do operador.

    Recebe a lista local de números de spam do operador (``known_spam``);
    sem lista, o score é 0 com aviso. Sinais estruturais (sequência,
    repetição) somam pontos mesmo sem lista. Nunca faz rede.
    """
    digits = _digits(_validate_number(number))
    score = 0.0
    signals: list[str] = []
    if known_spam:
        spam_digits = {_digits(entry) for entry in known_spam if isinstance(entry, str)}
        if digits in spam_digits:
            return {"number": digits, "score": 1.0, "level": "alto", "signals": ["na_lista_local_de_spam"]}
        for entry in spam_digits:
            if entry and (entry in digits or digits in entry):
                signals.append("prefixo_presente_na_lista_local")
                score += 0.5
                break
    if phone_sequential_detect(number)["sequential"]:
        signals.append("padrao_sequencial")
        score += 0.2
    if re.search(r"(\d)\1{3,}", digits):
        signals.append("repeticao_longa")
        score += 0.2
    score = round(min(1.0, score), 4)
    level = "alto" if score >= 0.7 else "medio" if score >= 0.3 else "baixo"
    if not known_spam:
        signals.append("sem_lista_local_para_comparar")
    return {"number": digits, "score": score, "level": level, "signals": signals}


def phone_breach_corpus_check(number: str, corpus: list[str] | None = None) -> dict[str, Any]:
    """Verifica o número em corpus local de vazamentos do operador.

    Compara os dígitos (e o hash SHA-256 deles) com o corpus local
    fornecido pelo operador. Sem corpus, devolve ``found: False`` com
    aviso. Nunca faz rede e nunca consulta base de terceiros.
    """
    import hashlib

    digits = _digits(_validate_number(number))
    if not corpus:
        return {"number": digits, "found": False, "source": "corpus local do operador (não fornecido)", "match": None}
    digest = hashlib.sha256(digits.encode("utf-8")).hexdigest()
    for entry in corpus:
        if not isinstance(entry, str):
            continue
        if _digits(entry) == digits or entry.strip().lower() == digest:
            return {"number": digits, "found": True, "source": "corpus local do operador", "match": "exato"}
    return {"number": digits, "found": False, "source": "corpus local do operador", "match": None}


def phone_search_urls(number: str) -> dict[str, str]:
    """Monta URLs de busca do número em buscadores.

    Google, Bing e DuckDuckGo com o número entre aspas. Não faz rede:
    só monta as URLs. O operador decide se abre cada busca.
    """
    digits = _digits(_validate_number(number))
    quoted = quote(f'"{digits}"', safe="")
    return {
        "google": f"https://www.google.com/search?q={quoted}",
        "bing": f"https://www.bing.com/search?q={quoted}",
        "duckduckgo": f"https://duckduckgo.com/?q={quoted}",
    }


def phone_number_age_hint(number: str) -> dict[str, Any]:
    """Indício de idade do número pela faixa de prefixo.

    No Brasil, móveis com prefixo 9 na faixa 91xx–96xx tendem a ser mais
    antigos (primeiras faixas com 9º dígito, a partir de 2012) e 99xx mais
    recentes. Devolve ``{"hint", "era"}`` — indício fraco, não prova.
    """
    digits = _digits(_validate_number(number))
    parts = _br_parts(digits)
    if parts is None:
        return {"number": digits, "hint": "não é número BR válido", "era": "desconhecida"}
    _ddd, prefix, _suffix = parts
    if len(prefix) == 5 and prefix.startswith("9"):
        second = prefix[1]
        if second in "123":
            era = "antigo (primeiras faixas com 9º dígito)"
        elif second in "4567":
            era = "intermediário"
        else:
            era = "recente"
        return {"number": digits, "hint": f"móvel com 9º dígito, prefixo {prefix}", "era": era}
    if len(prefix) == 4:
        return {"number": digits, "hint": "fixo (sem 9º dígito)", "era": "faixa de fixo"}
    return {"number": digits, "hint": "prefixo fora do padrão móvel/fixo", "era": "desconhecida"}


# ---------------------------------------------------------------------------
# Tabelas do plano de numeração
# ---------------------------------------------------------------------------


def phone_numbering_plan_table(country: str) -> dict[str, Any]:
    """Tabela do plano de numeração de um país (comprimento, prefixos).

    Recebe o código ISO do país (``BR``, ``US``...) ou o DDI (``55``,
    ``1``...). Devolve ``{"country", "country_code", "min_length",
    "max_length", "trunk_prefix", "timezones"}``. País desconhecido
    levanta ValidationError.
    """
    if not isinstance(country, str) or not country.strip():
        raise ValidationError("country deve ser código ISO ou DDI não vazio")
    code = country.strip().upper()
    iso_to_ddi = {
        "BR": "55", "US": "1", "CA": "1", "GB": "44", "FR": "33", "ES": "34",
        "IT": "39", "DE": "49", "PT": "351", "MX": "52", "AR": "54",
        "CL": "56", "CO": "57", "VE": "58", "PE": "51", "UY": "598",
        "PY": "595", "BO": "591", "EC": "593", "JP": "81", "KR": "82",
        "CN": "86", "IN": "91", "RU": "7", "AU": "61", "NZ": "64",
        "ZA": "27", "NG": "234", "EG": "20", "NL": "31", "BE": "32",
        "CH": "41", "AT": "43", "SE": "46", "NO": "47", "PL": "48",
        "TR": "90", "IL": "972", "SA": "966", "AE": "971", "IE": "353",
        "AL": "355", "UA": "380",
    }
    ddi = iso_to_ddi.get(code) or code.lstrip("+")
    if ddi not in COUNTRY_TABLE:
        raise ValidationError(f"país desconhecido: {country!r}")
    name, zones, min_len, max_len = COUNTRY_TABLE[ddi]
    iso = next((key for key, value in iso_to_ddi.items() if value == ddi), ddi)
    return {
        "country": name,
        "country_code": ddi,
        "iso": iso,
        "min_length": min_len,
        "max_length": max_len,
        "trunk_prefix": _TRUNK_PREFIX.get(iso, "0"),
        "timezones": list(zones),
    }


def phone_emergency_numbers(country: str) -> dict[str, str]:
    """Números de emergência por país.

    Recebe o código ISO (``BR``, ``US``...). Devolve ``{"geral",
    "policia", "bombeiros", "ambulancia"}``. País desconhecido levanta
    ValidationError.
    """
    if not isinstance(country, str) or not country.strip():
        raise ValidationError("country deve ser um código ISO não vazio")
    code = country.strip().upper()
    if code not in _EMERGENCY:
        raise ValidationError(f"país desconhecido: {country!r}")
    return dict(_EMERGENCY[code])


def phone_international_format_variants(number: str) -> dict[str, str]:
    """Variantes do formato internacional (``+``, ``00``, sem ``+``).

    Para número BR devolve as três formas com DDI 55; para outros, usa
    os dígitos informados. Devolve ``{"plus", "double_zero", "bare"}``.
    """
    digits = _digits(_validate_number(number))
    if digits.startswith("55") and len(digits) in (12, 13):
        national = digits[2:]
    elif len(digits) in (10, 11) and _br_parts(digits) is not None:
        national = digits
        digits = "55" + digits
    else:
        national = digits
    return {
        "plus": f"+{digits}",
        "double_zero": f"00{digits}",
        "bare": digits,
        "national": national,
    }


def phone_national_prefix_rules(country: str) -> dict[str, Any]:
    """Regras de prefixo nacional por país (``0``, ``8``, ``9``...).

    Recebe o código ISO. Devolve ``{"country", "trunk_prefix",
    "international_prefix", "note"}``; país desconhecido levanta
    ValidationError.
    """
    if not isinstance(country, str) or not country.strip():
        raise ValidationError("country deve ser um código ISO não vazio")
    code = country.strip().upper()
    if code not in _TRUNK_PREFIX:
        raise ValidationError(f"país desconhecido: {country!r}")
    notes = {
        "BR": "disque 0 + CSP para longa distância; 9º dígito em móveis",
        "RU": "tronco 8 para ligações nacionais; 7 é o DDI",
        "US": "tronco 1 é o próprio DDI (NANP)",
        "CA": "tronco 1 é o próprio DDI (NANP)",
    }
    return {
        "country": code,
        "trunk_prefix": _TRUNK_PREFIX[code],
        "international_prefix": "00",
        "note": notes.get(code, "disque o prefixo de tronco antes do número nacional"),
    }


def phone_br_ninth_digit_check(number: str) -> dict[str, Any]:
    """Verifica o 9º dígito em números móveis BR.

    Móvel BR tem 11 dígitos (DDD + 9 + 8 dígitos); fixo tem 10. Devolve
    ``{"has_ninth_digit", "type", "valid"}`` com a classificação.
    """
    digits = _digits(_validate_number(number))
    parts = _br_parts(digits)
    if parts is None:
        return {"number": digits, "has_ninth_digit": False, "type": None, "valid": False}
    _ddd, prefix, _suffix = parts
    if len(prefix) == 5 and prefix.startswith("9"):
        return {"number": digits, "has_ninth_digit": True, "type": "movel", "valid": True}
    if len(prefix) == 4:
        return {"number": digits, "has_ninth_digit": False, "type": "fixo", "valid": True}
    if len(prefix) == 5 and prefix.startswith("8"):
        return {"number": digits, "has_ninth_digit": False, "type": "movel_legado", "valid": True}
    return {"number": digits, "has_ninth_digit": False, "type": None, "valid": False}


# Faixas de acesso compartilhado/VoIP conhecidas no Brasil e fora.
_VOIP_RANGES: tuple[tuple[str, str], ...] = (
    ("4002", "BR acesso compartilhado (frequente em VoIP)"),
    ("4003", "BR acesso compartilhado (frequente em VoIP)"),
    ("3003", "BR acesso compartilhado (frequente em VoIP)"),
    ("4020", "BR acesso compartilhado"),
    ("500", "US faixa de serviços pessoais/VoIP"),
    ("56", "GB faixa VoIP (056)"),
    ("32", "DE faixa VoIP (032)"),
)


def phone_voip_range_check(number: str) -> dict[str, Any]:
    """Verifica se o número está em faixa VoIP conhecida.

    Compara o número nacional com faixas de acesso compartilhado e VoIP
    curadas. Devolve ``{"voip_range", "label"}``; é indício, não prova —
    a faixa pode ser usada por outros serviços.
    """
    digits = _digits(_validate_number(number))
    parts = _br_parts(digits)
    national = "".join(parts[1:]) if parts else digits
    for prefix, label in _VOIP_RANGES:
        if national.startswith(prefix):
            return {"number": digits, "voip_range": True, "label": label}
    return {"number": digits, "voip_range": False, "label": None}


def phone_premium_rate_detect(number: str) -> dict[str, Any]:
    """Detecta número premium BR (0300, 0500, 0900).

    ``0300`` é tarifado, ``0500`` é doação e ``0900`` é premium. Devolve
    ``{"premium", "kind"}``; fora dessas faixas, ``premium`` é False.
    """
    digits = _digits(_validate_number(number))
    kinds = {"0300": "tarifado", "0500": "doacao", "0900": "premium"}
    for prefix, kind in kinds.items():
        if digits.startswith(prefix) or digits.startswith("55" + prefix):
            return {"number": digits, "premium": True, "kind": kind}
    return {"number": digits, "premium": False, "kind": None}


def phone_toll_free_detect(number: str) -> dict[str, Any]:
    """Detecta número gratuito BR (0800).

    ``0800`` é gratuito para quem liga no Brasil. Devolve
    ``{"toll_free", "kind"}``.
    """
    digits = _digits(_validate_number(number))
    if digits.startswith("0800") or digits.startswith("550800"):
        return {"number": digits, "toll_free": True, "kind": "0800"}
    if digits.startswith("1800") or digits.startswith("800"):
        return {"number": digits, "toll_free": True, "kind": "800 internacional"}
    return {"number": digits, "toll_free": False, "kind": None}


def phone_short_code_detect(number: str) -> dict[str, Any]:
    """Detecta short code (4–6 dígitos).

    Números curtos de 4 a 6 dígitos usados por serviços de SMS e voz.
    Devolve ``{"short_code", "length"}``.
    """
    digits = _digits(_validate_number(number))
    is_short = 4 <= len(digits) <= 6
    return {"number": digits, "short_code": is_short, "length": len(digits)}


def phone_calling_codes_table() -> dict[str, str]:
    """Tabela de DDIs por país (código -> país em PT-BR).

    Cópia da tabela ITU embutida no módulo, sem rede.
    """
    return {code: entry[0] for code, entry in sorted(COUNTRY_TABLE.items())}


def phone_sms_gateway_domains(carrier: str) -> list[str]:
    """Domínios de gateway SMS por operadora (e-mail→SMS).

    Recebe a chave da operadora (``claro_br``, ``verizon_us``...).
    Operadora desconhecida devolve lista vazia. Os gateways mudam com
    o tempo; a tabela é pública e pode estar desatualizada.
    """
    if not isinstance(carrier, str) or not carrier.strip():
        raise ValidationError("carrier deve ser uma string não vazia")
    return list(_SMS_GATEWAYS.get(carrier.strip().lower(), []))


def phone_number_in_url_detect(text: str) -> list[dict[str, Any]]:
    """Detecta número em URL (``wa.me``, ``tel:``).

    Procura links ``wa.me/<número>``, ``api.whatsapp.com/send?phone=`` e
    URIs ``tel:`` no texto. Devolve a lista de ``{"kind", "number",
    "url"}``.
    """
    if not isinstance(text, str):
        raise ValidationError("text deve ser uma string")
    found: list[dict[str, Any]] = []
    for match in re.finditer(r"https?://(?:www\.)?wa\.me/(\d{8,15})", text):
        found.append({"kind": "wa.me", "number": match.group(1), "url": match.group(0)})
    for match in re.finditer(r"https?://api\.whatsapp\.com/send\?phone=(\d{8,15})", text):
        found.append({"kind": "whatsapp_api", "number": match.group(1), "url": match.group(0)})
    for match in re.finditer(r"tel:(\+?\d[\d\s.\-()]{5,}\d)", text):
        found.append({"kind": "tel", "number": _digits(match.group(1)), "url": match.group(0)})
    return found


def phone_tel_uri_parse(uri: str) -> dict[str, Any]:
    """Extrai número e parâmetros de URI ``tel:`` (RFC 3966).

    Exemplo: ``tel:+55-21-98765-4321;phone-context=example.com`` devolve
    ``{"number", "digits", "params"}``. URI sem prefixo ``tel:`` levanta
    ValidationError.
    """
    if not isinstance(uri, str) or not uri.strip():
        raise ValidationError("uri deve ser uma string não vazia")
    value = uri.strip()
    if not value.lower().startswith("tel:"):
        raise ValidationError("uri deve começar com 'tel:'")
    body = value[4:]
    number, _, param_part = body.partition(";")
    params: dict[str, str] = {}
    if param_part:
        for piece in param_part.split(";"):
            if not piece:
                continue
            key, _, val = piece.partition("=")
            params[key.strip()] = val.strip()
    return {"uri": value, "number": number, "digits": _digits(number), "params": params}


def phone_carrier_mcc_mnc() -> dict[str, dict[str, str]]:
    """MCC/MNC das operadoras brasileiras (tabela Anatel).

    Devolve ``{mcc_mnc: {"carrier", "country"}}`` para o MCC 724.
    """
    return {
        code: {"carrier": carrier, "country": country}
        for code, (carrier, country) in sorted(_MCC_MNC.items())
    }


def phone_operator_code_br(code: str | int) -> dict[str, Any]:
    """Código de seleção de operadora BR (CSP 21, 15, 41...).

    Recebe o CSP com ou sem zero à esquerda. Devolve
    ``{"code", "carrier"}``; código desconhecido levanta ValidationError.
    """
    if isinstance(code, int):
        value = str(code)
    elif isinstance(code, str):
        value = code.strip().lstrip("0")
    else:
        raise ValidationError("code deve ser string ou inteiro")
    if value not in _CSP:
        raise ValidationError(f"CSP desconhecido: {code!r}")
    return {"code": value, "carrier": _CSP[value]}


def phone_area_code_to_region(ddd: str | int) -> dict[str, Any]:
    """Mapeia DDD para região do Brasil.

    Devolve ``{"ddd", "region", "city", "state"}``; DDD desconhecido
    levanta ValidationError.
    """
    info = phone_ddd_city_map(ddd)
    return {"ddd": info["ddd"], "region": info["region"], "city": info["city"], "state": info["state"]}


def phone_mask_detect(number: str) -> dict[str, Any]:
    """Detecta máscara parcial no número (``****``, ``XX``).

    Procura asteriscos, ``X``/``x`` e ``•`` no meio dos dígitos. Devolve
    ``{"masked", "mask_chars", "visible_digits"}``.
    """
    if not isinstance(number, str) or not number.strip():
        raise ValidationError("número deve ser uma string não vazia")
    value = number.strip()
    mask_chars = sorted(set(re.findall(r"[*xX•]", value)))
    visible = len(re.findall(r"\d", value))
    return {
        "number": value,
        "masked": bool(mask_chars),
        "mask_chars": mask_chars,
        "visible_digits": visible,
    }
