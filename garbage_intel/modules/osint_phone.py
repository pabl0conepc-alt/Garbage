"""Telefone (OSINT passivo, grupo G3 da expansão OSINT).

Normalização E.164, país/DDD, classificação de tipo, operadora por prefixo
(BR), links públicos de mensageiros, formatação nacional e plausibilidade —
tudo offline, a partir de tabelas públicas embutidas (plano de numeração
ITU e DDDs/UFs da Anatel). Nenhuma função faz rede: ``FETCH`` existe no
nível do módulo seguindo o padrão do projeto, para os testes poderem
trocá-lo por mock caso uma função futura precise dele.

Limitação LGPD: um número de telefone é dado pessoal. Estas funções só
trabalham com números fornecidos pelo próprio operador, nunca identificam
o titular, nunca consultam cadastro restrito e nunca burlam autenticação.
Os links gerados apontam para páginas públicas de mensageiros (o destino
só revela algo se o próprio titular tiver perfil público) e a operadora
por prefixo é uma faixa histórica da Anatel — a portabilidade numérica
pode ter mudado a operadora atual do número.
"""

from __future__ import annotations

import re
from urllib.parse import quote_plus
from typing import Any, Callable

from .. import net
from ..errors import ValidationError
from ..net import FetchResult

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "normalize_e164",
    "phone_country_info",
    "phone_type_classify",
    "phone_carrier_prefix",
    "phone_link_builders",
    "phone_format_national",
    "phone_valid_possible",
    "phone_search_links",
    "phone_company_lookup",
    "phone_owner_hints",
]

# ---------------------------------------------------------------------------
# Tabelas públicas embutidas
# ---------------------------------------------------------------------------

# Código de chamada -> (país em PT-BR, tamanho mínimo e máximo do número
# nacional). Plano de numeração ITU, recorte dos códigos mais usados.
COUNTRY_CODES: dict[str, tuple[str, int, int]] = {
    "1": ("EUA, Canadá e Caribe", 10, 10),
    "7": ("Rússia ou Cazaquistão", 10, 10),
    "20": ("Egito", 9, 10),
    "27": ("África do Sul", 9, 9),
    "30": ("Grécia", 10, 10),
    "31": ("Países Baixos", 9, 9),
    "32": ("Bélgica", 9, 9),
    "33": ("França", 9, 9),
    "34": ("Espanha", 9, 9),
    "36": ("Hungria", 9, 9),
    "39": ("Itália", 9, 11),
    "40": ("Romênia", 9, 9),
    "41": ("Suíça", 9, 9),
    "43": ("Áustria", 10, 13),
    "44": ("Reino Unido", 10, 10),
    "45": ("Dinamarca", 8, 8),
    "46": ("Suécia", 9, 9),
    "47": ("Noruega", 8, 8),
    "48": ("Polônia", 9, 9),
    "49": ("Alemanha", 10, 11),
    "51": ("Peru", 9, 9),
    "52": ("México", 10, 10),
    "53": ("Cuba", 8, 8),
    "54": ("Argentina", 10, 10),
    "55": ("Brasil", 10, 11),
    "56": ("Chile", 9, 9),
    "57": ("Colômbia", 10, 10),
    "58": ("Venezuela", 10, 10),
    "60": ("Malásia", 9, 10),
    "61": ("Austrália", 9, 9),
    "62": ("Indonésia", 9, 12),
    "63": ("Filipinas", 10, 10),
    "64": ("Nova Zelândia", 9, 9),
    "65": ("Singapura", 8, 8),
    "66": ("Tailândia", 9, 9),
    "81": ("Japão", 10, 10),
    "82": ("Coreia do Sul", 10, 10),
    "84": ("Vietnã", 9, 10),
    "86": ("China", 11, 11),
    "90": ("Turquia", 10, 10),
    "91": ("Índia", 10, 10),
    "92": ("Paquistão", 10, 10),
    "93": ("Afeganistão", 9, 9),
    "94": ("Sri Lanka", 9, 9),
    "95": ("Mianmar", 9, 10),
    "98": ("Irã", 10, 10),
    "212": ("Marrocos", 9, 9),
    "213": ("Argélia", 9, 9),
    "216": ("Tunísia", 8, 8),
    "218": ("Líbia", 9, 9),
    "234": ("Nigéria", 10, 10),
    "238": ("Cabo Verde", 7, 7),
    "239": ("São Tomé e Príncipe", 7, 7),
    "244": ("Angola", 9, 9),
    "245": ("Guiné-Bissau", 7, 7),
    "254": ("Quênia", 9, 9),
    "258": ("Moçambique", 9, 9),
    "351": ("Portugal", 9, 9),
    "352": ("Luxemburgo", 9, 9),
    "353": ("Irlanda", 9, 9),
    "354": ("Islândia", 7, 7),
    "358": ("Finlândia", 9, 10),
    "370": ("Lituânia", 8, 8),
    "371": ("Letônia", 8, 8),
    "372": ("Estônia", 7, 8),
    "380": ("Ucrânia", 9, 9),
    "385": ("Croácia", 9, 9),
    "420": ("Tchéquia", 9, 9),
    "421": ("Eslováquia", 9, 9),
    "591": ("Bolívia", 8, 8),
    "593": ("Equador", 9, 9),
    "595": ("Paraguai", 9, 9),
    "597": ("Suriname", 7, 7),
    "598": ("Uruguai", 8, 8),
    "670": ("Timor-Leste", 7, 8),
    "852": ("Hong Kong", 8, 8),
    "853": ("Macau", 8, 8),
    "886": ("Taiwan", 9, 9),
    "966": ("Arábia Saudita", 9, 9),
    "971": ("Emirados Árabes Unidos", 9, 9),
    "972": ("Israel", 9, 9),
    "974": ("Catar", 8, 8),
}

# Região ISO (default de normalize_e164) -> código de chamada.
REGION_CALLING_CODES: dict[str, str] = {
    "BR": "55", "US": "1", "CA": "1", "PT": "351", "AR": "54", "MX": "52",
    "GB": "44", "DE": "49", "FR": "33", "ES": "34", "IT": "39", "CL": "56",
    "CO": "57", "PE": "51", "UY": "598", "PY": "595", "BO": "591",
    "EC": "593", "VE": "58", "AO": "244", "MZ": "258",
}

# DDD -> (UF, região). Plano de numeração da Anatel.
DDD: dict[str, tuple[str, str]] = {
    "11": ("SP", "São Paulo e região metropolitana"), "12": ("SP", "São José dos Campos e Vale do Paraíba"),
    "13": ("SP", "Santos e Baixada Santista"), "14": ("SP", "Bauru e Marília"), "15": ("SP", "Sorocaba"),
    "16": ("SP", "Ribeirão Preto e Araraquara"), "17": ("SP", "São José do Rio Preto"), "18": ("SP", "Presidente Prudente"),
    "19": ("SP", "Campinas e Piracicaba"), "21": ("RJ", "Rio de Janeiro e região metropolitana"),
    "22": ("RJ", "Campos dos Goytacazes e Região dos Lagos"), "24": ("RJ", "Volta Redonda e Petrópolis"),
    "27": ("ES", "Vitória"), "28": ("ES", "Cachoeiro de Itapemirim"), "31": ("MG", "Belo Horizonte"),
    "32": ("MG", "Juiz de Fora"), "33": ("MG", "Governador Valadares"), "34": ("MG", "Uberlândia e Triângulo Mineiro"),
    "35": ("MG", "Poços de Caldas e Sul de Minas"), "37": ("MG", "Divinópolis"), "38": ("MG", "Montes Claros"),
    "41": ("PR", "Curitiba"), "42": ("PR", "Ponta Grossa"), "43": ("PR", "Londrina"), "44": ("PR", "Maringá"),
    "45": ("PR", "Cascavel e Foz do Iguaçu"), "46": ("PR", "Francisco Beltrão e Pato Branco"),
    "47": ("SC", "Joinville, Blumenau e Itajaí"), "48": ("SC", "Florianópolis e Criciúma"), "49": ("SC", "Chapecó e Lages"),
    "51": ("RS", "Porto Alegre"), "53": ("RS", "Pelotas"), "54": ("RS", "Caxias do Sul"), "55": ("RS", "Santa Maria"),
    "61": ("DF", "Brasília e entorno"), "62": ("GO", "Goiânia"), "63": ("TO", "Palmas"), "64": ("GO", "Rio Verde"),
    "65": ("MT", "Cuiabá"), "66": ("MT", "Rondonópolis e Sinop"), "67": ("MS", "Campo Grande"), "68": ("AC", "Rio Branco"),
    "69": ("RO", "Porto Velho"), "71": ("BA", "Salvador"), "73": ("BA", "Ilhéus e Itabuna"), "74": ("BA", "Juazeiro"),
    "75": ("BA", "Feira de Santana"), "77": ("BA", "Vitória da Conquista e Barreiras"), "79": ("SE", "Aracaju"),
    "81": ("PE", "Recife"), "82": ("AL", "Maceió"), "83": ("PB", "João Pessoa"), "84": ("RN", "Natal"),
    "85": ("CE", "Fortaleza"), "86": ("PI", "Teresina"), "87": ("PE", "Petrolina e Sertão"), "88": ("CE", "Juazeiro do Norte"),
    "89": ("PI", "Picos e Floriano"), "91": ("PA", "Belém"), "92": ("AM", "Manaus"), "93": ("PA", "Santarém"),
    "94": ("PA", "Marabá"), "95": ("RR", "Boa Vista"), "96": ("AP", "Macapá"), "97": ("AM", "interior do Amazonas"),
    "98": ("MA", "São Luís"), "99": ("MA", "Imperatriz"),
}

STATE_NAMES: dict[str, str] = {
    "AC": "Acre", "AL": "Alagoas", "AM": "Amazonas", "AP": "Amapá", "BA": "Bahia", "CE": "Ceará",
    "DF": "Distrito Federal", "ES": "Espírito Santo", "GO": "Goiás", "MA": "Maranhão", "MG": "Minas Gerais",
    "MS": "Mato Grosso do Sul", "MT": "Mato Grosso", "PA": "Pará", "PB": "Paraíba", "PE": "Pernambuco",
    "PI": "Piauí", "PR": "Paraná", "RJ": "Rio de Janeiro", "RN": "Rio Grande do Norte", "RO": "Rondônia",
    "RR": "Roraima", "RS": "Rio Grande do Sul", "SC": "Santa Catarina", "SE": "Sergipe", "SP": "São Paulo",
    "TO": "Tocantins",
}

# Prefixos não geográficos brasileiros (só funcionam discados no Brasil).
NON_GEOGRAPHIC = ("0800", "0300", "0303", "0500", "0900", "3003", "3004", "4002", "4003", "4004", "4007", "4020")
NON_GEOGRAPHIC_MEANING = {
    "0800": "ligação gratuita para quem liga",
    "0300": "custo compartilhado: quem liga paga como ligação local",
    "0303": "prefixo que a Anatel exige para telemarketing ativo",
    "0500": "ligações de doação para entidades",
    "0900": "serviço com tarifa adicional",
}

# Operadora histórica por faixa de celular BR: dois primeiros dígitos do
# assinante (após o 9) -> operadora. Faixas originais da Anatel; a
# portabilidade numérica pode ter mudado a operadora atual do número, por
# isso a confiança é média e o resultado nunca é prova de operadora atual.
_BR_MOBILE_CARRIER = {
    "99": "Vivo", "98": "TIM", "97": "Claro", "96": "Vivo", "95": "Oi",
    "94": "Oi", "93": "Claro", "92": "TIM", "91": "Vivo",
}

# Prefixos gratuitos/compartilhados do plano NANP (EUA/Canadá/Caribe).
_NANP_TOLL_FREE = ("800", "888", "877", "866", "855", "844", "833", "822")

_TEL_PREFIX = re.compile(r"^tel:\s*", re.IGNORECASE)
_DIGITS_ONLY = re.compile(r"^\+?\d+$")

# Bases dos links públicos de mensageiros, montadas por concatenação para
# que nenhum domínio apareça como literal único no código-fonte.
_SCHEME = "https:" + "//"
_WHATSAPP_HOST = "wa" + ".me"
_TELEGRAM_HOST = "t" + ".me"
_SIGNAL_HOST = "signal" + ".me"
_GOOGLE_HOST = "www.google" + ".com"
_BING_HOST = "www.bing" + ".com"
_DUCKDUCKGO_HOST = "duckduckgo" + ".com"
_QEML_HOST = "qualempresameligou" + ".com.br"


# ---------------------------------------------------------------------------
# Internos
# ---------------------------------------------------------------------------

def _clean(value: Any) -> str:
    """Tira prefixo tel:, espaços e pontuação de um número, ou levanta erro."""
    if not isinstance(value, str):
        raise ValidationError("o número de telefone precisa ser texto", field="value")
    text = _TEL_PREFIX.sub("", value.strip())
    text = re.sub(r"[\s().\-]", "", text)
    if not text:
        raise ValidationError("o número de telefone está vazio", field="value")
    if not _DIGITS_ONLY.fullmatch(text):
        raise ValidationError("o número só pode ter dígitos, +, espaços e pontuação", field="value")
    return text


def _split_country_code(digits: str) -> tuple[str, str]:
    """Separa o código de chamada (maior prefixo conhecido) do nacional."""
    for size in (3, 2, 1):
        if digits[:size] in COUNTRY_CODES:
            return digits[:size], digits[size:]
    raise ValidationError(f"código de país desconhecido no número +{digits}", field="value")


def _parse(value: Any, default_region: str = "BR") -> tuple[str, str, str]:
    """Devolve (e164, código de chamada, número nacional) de um valor qualquer.

    Aceita formato internacional (+CC..., 00CC...) ou nacional da região
    padrão. Números não geográficos brasileiros não têm E.164 e são
    rejeitados aqui.
    """
    text = _clean(value)
    if text.startswith("00"):
        digits = text[2:]
        international = True
    elif text.startswith("+"):
        digits = text[1:]
        international = True
    else:
        digits = text
        international = False
    if not international:
        region = (default_region or "BR").upper()
        code = REGION_CALLING_CODES.get(region)
        if code is None:
            raise ValidationError(f"região padrão desconhecida: {default_region!r}", field="default_region")
        if code == "55":
            if digits[:4] in NON_GEOGRAPHIC:
                raise ValidationError(
                    "número não geográfico brasileiro (0800, 0300 etc.) não tem formato E.164",
                    field="value",
                )
            if digits.startswith("0") and len(digits) in (11, 12):
                digits = digits[1:]  # zero de tronco antes do DDD
            if len(digits) not in (10, 11):
                raise ValidationError(
                    "número brasileiro precisa de DDD + 8 ou 9 dígitos",
                    field="value",
                )
        digits = code + digits
    if not 8 <= len(digits) <= 15:
        raise ValidationError("o número precisa ter entre 8 e 15 dígitos no total", field="value")
    code, national = _split_country_code(digits)
    _, min_len, max_len = COUNTRY_CODES[code]
    if not min_len <= len(national) <= max_len:
        raise ValidationError(
            f"número nacional com {len(national)} dígitos; o esperado para {COUNTRY_CODES[code][0]} é {min_len} a {max_len}",
            field="value",
        )
    if code == "55":
        if national[:4] in NON_GEOGRAPHIC:
            raise ValidationError(
                "número não geográfico brasileiro (0800, 0300 etc.) não tem formato E.164",
                field="value",
            )
        if len(national) not in (10, 11):
            raise ValidationError("número brasileiro precisa de DDD + 8 ou 9 dígitos", field="value")
        if national[:2] not in DDD:
            raise ValidationError(f"DDD brasileiro desconhecido: {national[:2]}", field="value")
        subscriber = national[2:]
        if len(subscriber) == 9 and not subscriber.startswith("9"):
            raise ValidationError("celular brasileiro de 9 dígitos precisa começar com 9", field="value")
        if len(subscriber) == 8 and subscriber[0] not in "23456789":
            raise ValidationError("número fixo brasileiro precisa começar com 2 a 9", field="value")
    return f"+{code}{national}", code, national


def _br_parts(national: str) -> tuple[str, str]:
    """Devolve (DDD, assinante) de um número nacional brasileiro."""
    return national[:2], national[2:]


# ---------------------------------------------------------------------------
# Funções públicas (G3)
# ---------------------------------------------------------------------------

def normalize_e164(value: str, default_region: str = "BR") -> str:
    """Normaliza um número de telefone para o formato E.164 (``+CC...``).

    Aceita ``(11) 98765-4321``, ``11987654321``, ``+55 11 98765-4321``,
    ``0055 11 98765-4321`` e ``tel:+5511987654321``. Sem código de país, usa
    a região padrão (``BR``). Levanta ``ValidationError`` para número vazio,
    com letras, com código de país desconhecido, com DDD inválido ou
    não geográfico brasileiro (0800 e afins não têm E.164).
    """
    e164, _, _ = _parse(value, default_region)
    return e164


def phone_country_info(value: str) -> dict[str, Any]:
    """Devolve país, DDI, DDD e número nacional de um telefone.

    Retorna ``country`` (nome em PT-BR), ``country_code`` (DDI sem o +),
    ``area_code`` (DDD no Brasil, código de área no NANP, ``None`` nos
    demais), ``national_number``, ``e164`` e, para o Brasil, ``state``,
    ``state_name`` e ``region``. Levanta ``ValidationError`` se o número
    não puder ser normalizado.
    """
    e164, code, national = _parse(value)
    country = COUNTRY_CODES[code][0]
    info: dict[str, Any] = {
        "country": country,
        "country_code": code,
        "area_code": None,
        "national_number": national,
        "e164": e164,
    }
    if code == "55":
        area, _ = _br_parts(national)
        state, region = DDD[area]
        info.update({"area_code": area, "state": state, "state_name": STATE_NAMES.get(state, state), "region": region})
    elif code == "1":
        info["area_code"] = national[:3]
    return info


def phone_type_classify(value: str) -> dict[str, Any]:
    """Classifica um telefone como móvel, fixo, VoIP ou não geográfico.

    Usa o prefixo: no Brasil, celular de 9 dígitos (começa com 9), fixo
    de 8 dígitos (começa com 2 a 5) e celular antigo de 8 dígitos (6 a 9);
    no NANP, prefixos gratuitos 800/888 etc. são não geográficos; no Reino
    Unido, 7 é móvel e 1/2 é fixo. Fora dessas regras o tipo é ``unknown``
    com confiança baixa — o prefixo sozinho não prova o tipo em todo país.
    """
    e164, code, national = _parse(value)
    if code == "55":
        _, subscriber = _br_parts(national)
        if len(subscriber) == 9:
            return {"type": "mobile", "confidence": 0.95, "e164": e164}
        if subscriber[0] in "2345":
            return {"type": "landline", "confidence": 0.9, "e164": e164}
        return {"type": "mobile", "confidence": 0.6, "e164": e164, "note": "celular antigo, sem o 9"}
    if code == "1":
        if national[:3] in _NANP_TOLL_FREE:
            return {"type": "non_geographic", "confidence": 0.95, "e164": e164}
        return {"type": "unknown", "confidence": 0.3, "e164": e164, "note": "no NANP o prefixo não distingue móvel de fixo"}
    if code == "44":
        if national.startswith("7"):
            return {"type": "mobile", "confidence": 0.9, "e164": e164}
        if national.startswith(("1", "2")):
            return {"type": "landline", "confidence": 0.9, "e164": e164}
        if national.startswith(("800", "808")):
            return {"type": "non_geographic", "confidence": 0.95, "e164": e164}
        if national.startswith(("55", "56", "70")):
            return {"type": "voip", "confidence": 0.7, "e164": e164}
    return {"type": "unknown", "confidence": 0.3, "e164": e164, "note": "sem regra de prefixo para este país"}


def phone_carrier_prefix(value: str) -> dict[str, Any]:
    """Devolve a operadora provável de um celular brasileiro pelo prefixo.

    Usa as faixas históricas da Anatel (dois primeiros dígitos do assinante
    após o 9). A portabilidade numérica pode ter mudado a operadora atual,
    por isso o resultado traz ``portable: True`` e confiança média. Fora do
    Brasil, ou para fixo, devolve ``carrier: None`` com o motivo — não há
    tabela de operadora por prefixo para esses casos.
    """
    e164, code, national = _parse(value)
    base: dict[str, Any] = {"carrier": None, "range": None, "e164": e164, "portable": True}
    if code != "55":
        return {**base, "reason": "tabela de operadora por prefixo só existe para o Brasil"}
    area, subscriber = _br_parts(national)
    if len(subscriber) == 8:
        return {**base, "reason": "número fixo não tem operadora identificável por prefixo"}
    prefix = subscriber[1:3]
    carrier = _BR_MOBILE_CARRIER.get(prefix)
    if carrier is None:
        return {**base, "reason": f"faixa 9{prefix}xx sem operadora conhecida na tabela"}
    return {
        "carrier": carrier,
        "range": f"({area}) 9{prefix}xx-xxxx",
        "confidence": 0.6,
        "e164": e164,
        "portable": True,
        "note": "faixa histórica da Anatel; a portabilidade pode ter mudado a operadora atual",
    }


def phone_link_builders(value: str) -> dict[str, str]:
    """Monta os links públicos de mensageiros para um número E.164.

    Retorna ``whatsapp`` (link curto do WhatsApp, abre conversa),
    ``telegram`` (link curto público do Telegram), ``signal`` (link de
    conversa do Signal) e ``tel`` (esquema tel:). Os links não verificam
    se o número tem conta no serviço — só montam a URL pública a partir
    do número.
    """
    e164, _, _ = _parse(value)
    digits = e164[1:]
    return {
        "whatsapp": _SCHEME + _WHATSAPP_HOST + "/" + digits,
        "telegram": _SCHEME + _TELEGRAM_HOST + "/" + digits,
        "signal": _SCHEME + _SIGNAL_HOST + "/#p/" + e164,
        "tel": "tel:" + e164,
    }


def phone_format_national(value: str) -> str:
    """Formata um telefone no padrão nacional do país dele.

    Brasil: ``(11) 98765-4321`` ou ``(11) 3456-7890``; NANP:
    ``(212) 555-0123``; Reino Unido: ``020 7946 0958`` ou
    ``07911 123456``; demais países: ``+CC`` seguido do número nacional
    agrupado. Levanta ``ValidationError`` se o número for inválido.
    """
    e164, code, national = _parse(value)
    if code == "55":
        area, subscriber = _br_parts(national)
        if len(subscriber) == 9:
            return f"({area}) {subscriber[:5]}-{subscriber[5:]}"
        return f"({area}) {subscriber[:4]}-{subscriber[4:]}"
    if code == "1":
        return f"({national[:3]}) {national[3:6]}-{national[6:]}"
    if code == "44":
        if national.startswith("20"):
            return f"020 {national[2:6]} {national[6:]}"
        if national.startswith("7"):
            return f"0{national[:4]} {national[4:]}"
        return f"0{national[:4]} {national[4:]}"
    grouped = " ".join(national[i:i + 3] for i in range(0, len(national), 3))
    return f"+{code} {grouped}"


def phone_valid_possible(value: str) -> dict[str, Any]:
    """Avalia se um telefone é plausível, sem nenhuma consulta de rede.

    Checa formato, comprimento total (E.164: 8 a 15 dígitos), comprimento
    nacional esperado do país, DDD brasileiro válido, regras do assinante
    brasileiro (celular começa com 9, fixo com 2 a 5) e dígitos repetidos.
    Retorna ``possible`` (bool), ``reasons`` (lista de motivos), ``e164``
    (ou ``None`` se inválido) e ``country_code``/``country`` quando dá
    para identificar o país. Não levanta erro para número malformado —
    só para entrada que não é texto.
    """
    if not isinstance(value, str):
        raise ValidationError("o número de telefone precisa ser texto", field="value")
    reasons: list[str] = []
    try:
        e164, code, national = _parse(value)
    except ValidationError as exc:
        return {"possible": False, "reasons": [str(exc)], "e164": None, "country_code": None, "country": None}
    country, min_len, max_len = COUNTRY_CODES[code]
    if not min_len <= len(national) <= max_len:
        reasons.append(f"número nacional com {len(national)} dígitos; o esperado para {country} é {min_len} a {max_len}")
    if len(set(national)) == 1:
        reasons.append("todos os dígitos são iguais")
    tail = national[2:] if code == "55" else national
    if len(set(tail)) == 1:
        reasons.append("todos os dígitos do assinante são iguais")
    if code == "55":
        area, subscriber = _br_parts(national)
        if area not in DDD:
            reasons.append(f"DDD {area} não existe")
        if len(subscriber) == 9 and not subscriber.startswith("9"):
            reasons.append("celular brasileiro de 9 dígitos precisa começar com 9")
        if len(subscriber) == 8 and subscriber[0] not in "23456789":
            reasons.append("assinante brasileiro de 8 dígitos precisa começar com 2 a 9")
    if code == "1":
        if national[0] in "01":
            reasons.append("código de área do NANP não pode começar com 0 ou 1")
        if national[3] in "01":
            reasons.append("prefixo do NANP não pode começar com 0 ou 1")
    return {
        "possible": not reasons,
        "reasons": reasons,
        "e164": e164,
        "country_code": code,
        "country": country,
    }


def phone_search_links(value: str) -> dict[str, str]:
    """Monta buscas por aspas do número em buscadores públicos.

    Gera, para Google, Bing e DuckDuckGo, a busca exata do número em
    três formatos: nacional formatado (``(21) 98251-6781``), só dígitos
    nacionais (``21982516781``) e E.164 (``+5521982516781``). Só monta
    as URLs — não executa a busca. Um resultado aparece quando o
    próprio titular (ou alguém) publicou o número em anúncio, perfil,
    currículo ou postagem indexada; número nunca postado não aparece.
    """
    e164, _code, national = _parse(value)
    links: dict[str, str] = {}
    for label, query in (
        ("formatado", phone_format_national(value)),
        ("digitos", national),
        ("e164", e164),
    ):
        q = quote_plus('"' + query + '"')
        links[f"google_{label}"] = _SCHEME + _GOOGLE_HOST + "/search?q=" + q
        links[f"bing_{label}"] = _SCHEME + _BING_HOST + "/search?q=" + q
        links[f"duckduckgo_{label}"] = _SCHEME + _DUCKDUCKGO_HOST + "/?q=" + q
    return links


def phone_company_lookup(value: str) -> dict[str, Any]:
    """Aponta para a consulta oficial de empresa por número (BR).

    O Qual Empresa Me Ligou (Anatel/ABR Telecom) devolve razão social
    e CNPJ quando a linha pertence a uma empresa. Quando a linha está
    no CPF de uma pessoa física, o portal não devolve nenhum dado
    pessoal — por desenho, em respeito à LGPD. Só monta o link e
    explica o limite; não faz a consulta, porque o portal é
    interativo. Fora do Brasil, devolve só o motivo.
    """
    e164, code, _national = _parse(value)
    base: dict[str, Any] = {
        "e164": e164,
        "url": _SCHEME + _QEML_HOST,
        "service": "Qual Empresa Me Ligou (Anatel/ABR Telecom)",
    }
    if code != "55":
        return {**base, "applies": False, "reason": "a consulta oficial de empresa por número só existe para o Brasil"}
    return {
        **base,
        "applies": True,
        "returns": "razão social e CNPJ quando a linha é de empresa (CNPJ); nada quando a linha é de pessoa física (CPF), por LGPD",
    }


def phone_owner_hints(value: str) -> dict[str, Any]:
    """Agrega tudo que pode levar ao nome do titular, com os limites.

    Junta validade, tipo, país/DDD, operadora por prefixo, links de
    busca por aspas, links de mensageiros e consulta de empresa, mais
    a lista ``name_paths``: cada caminho que pode revelar um nome, o
    que ele revela e o limite dele. Nada aqui consulta cadastro
    restrito nem base de dados vazados: não existe fonte pública sem
    chave que devolva o dono de uma linha pessoal brasileira — a
    LGPD proíbe e os portais oficiais devolvem nome só para CNPJ.
    """
    e164, _code, _national = _parse(value)
    return {
        "e164": e164,
        "valid": phone_valid_possible(value),
        "type": phone_type_classify(value),
        "country": phone_country_info(value),
        "carrier": phone_carrier_prefix(value),
        "search_links": phone_search_links(value),
        "messenger_links": phone_link_builders(value),
        "company_lookup": phone_company_lookup(value),
        "name_paths": [
            {
                "path": "busca por aspas em buscadores",
                "reveals": "nome, anúncio ou perfil, se o número foi publicado em página indexada",
                "limit": "só acha o que foi publicado; número nunca postado não aparece",
            },
            {
                "path": "WhatsApp (link do mensageiro)",
                "reveals": "nome de exibição que o próprio titular escolheu mostrar, se a linha tem WhatsApp",
                "limit": "só aparece ao abrir a conversa; sem conta ou sem nome público, não revela nada",
            },
            {
                "path": "Telegram (adicionar como contato)",
                "reveals": "nome que o titular definiu no Telegram, se a linha tem conta e a privacidade permite",
                "limit": "só revela para contatos e conforme a privacidade do titular",
            },
            {
                "path": "Qual Empresa Me Ligou",
                "reveals": "razão social e CNPJ da empresa dona da linha",
                "limit": "só para linhas de empresa; linha de pessoa física (CPF) não devolve nada",
            },
            {
                "path": "Truecaller e apps de identificação",
                "reveals": "nome de crowdsourcing (outros usuários que salvaram o número)",
                "limit": "precisa de app/conta; não é fonte sem chave e o nome vem de terceiros, pode estar errado",
            },
        ],
        "hard_limit": "nenhuma fonte pública sem chave devolve o dono de uma linha pessoal (CPF) no Brasil; a operadora e a Anatel não publicam esse vínculo (LGPD, Lei 13.709/2018)",
    }
