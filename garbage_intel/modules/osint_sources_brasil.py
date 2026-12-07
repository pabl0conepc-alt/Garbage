"""Brasil — dados abertos de governo (OSINT passivo, área 15).

Conectores para fontes oficiais e gratuitas brasileiras: ViaCEP, BrasilAPI,
IBGE Localidades, BACEN SGS, Câmara dos Deputados, PNCP, dados.gov.br
(CKAN), Brasil.IO e o catálogo gov.br Conecta. Todas as consultas são
somente leitura sobre dados já publicados pelo governo.

Limitação LGPD: este módulo só consulta dados abertos de governo — dados
públicos de pessoa jurídica, endereços por CEP, estatísticas, séries
econômicas, proposições legislativas, licitações e catálogos de datasets.
Nada aqui acessa dado pessoal não público, nada burla autenticação e nada
serve para doxxing: o operador é responsável por usar o resultado dentro
da lei (Lei 13.709/2018). A Brasil.IO pode devolver dados de CNPJ (pessoa
jurídica, públicos); nenhum conector aqui consulta CPF ou dado restrito.
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "viacep_cep",
    "brasilapi_cep",
    "brasilapi_cnpj",
    "brasilapi_ddd",
    "brasilapi_feriados",
    "brasilapi_bancos",
    "brasilapi_banco",
    "brasilapi_taxas",
    "brasilapi_fipe_marcas",
    "brasilapi_fipe_preco",
    "ibge_ufs",
    "ibge_municipios",
    "ibge_municipio",
    "ibge_regioes",
    "ibge_distritos",
    "bcb_serie",
    "bcb_ultimo_valor",
    "bcb_serie_conhecida",
    "camara_deputados",
    "camara_deputado",
    "camara_proposicoes",
    "camara_proposicao",
    "camara_votacoes",
    "camara_discursos",
    "pncp_contratacoes",
    "pncp_contratacao",
    "pncp_contratos",
    "dadosgov_buscar_datasets",
    "dadosgov_dataset",
    "dadosgov_grupos",
    "brasilio_listar_datasets",
    "brasilio_consultar_dataset",
    "conecta_catalogo",
    "conecta_consultar_api",
]

# ---------------------------------------------------------------------------
# Catálogo de fontes
# ---------------------------------------------------------------------------

SOURCES: dict[str, dict] = {
    "viacep": {
        "nome": "ViaCEP",
        "url": "https://viacep.com.br",
        "needs_key": False,
        "free_tier": "Gratuito, sem chave.",
        "functions": ["viacep_cep"],
    },
    "brasilapi": {
        "nome": "BrasilAPI",
        "url": "https://brasilapi.com.br",
        "needs_key": False,
        "free_tier": "Gratuito, sem chave.",
        "functions": [
            "brasilapi_cep",
            "brasilapi_cnpj",
            "brasilapi_ddd",
            "brasilapi_feriados",
            "brasilapi_bancos",
            "brasilapi_banco",
            "brasilapi_taxas",
            "brasilapi_fipe_marcas",
            "brasilapi_fipe_preco",
        ],
    },
    "ibge": {
        "nome": "IBGE Localidades",
        "url": "https://servicodados.ibge.gov.br",
        "needs_key": False,
        "free_tier": "Gratuito, sem chave.",
        "functions": [
            "ibge_ufs",
            "ibge_municipios",
            "ibge_municipio",
            "ibge_regioes",
            "ibge_distritos",
        ],
    },
    "bacen-sgs": {
        "nome": "BACEN SGS",
        "url": "https://api.bcb.gov.br",
        "needs_key": False,
        "free_tier": "Gratuito, sem chave.",
        "functions": ["bcb_serie", "bcb_ultimo_valor", "bcb_serie_conhecida"],
    },
    "camara": {
        "nome": "Câmara dos Deputados",
        "url": "https://dadosabertos.camara.leg.br",
        "needs_key": False,
        "free_tier": "Gratuito, sem chave.",
        "functions": [
            "camara_deputados",
            "camara_deputado",
            "camara_proposicoes",
            "camara_proposicao",
            "camara_votacoes",
            "camara_discursos",
        ],
    },
    "pncp": {
        "nome": "PNCP",
        "url": "https://pncp.gov.br",
        "needs_key": False,
        "free_tier": "Gratuito, sem chave.",
        "functions": ["pncp_contratacoes", "pncp_contratacao", "pncp_contratos"],
    },
    "dados-gov-br": {
        "nome": "dados.gov.br (CKAN)",
        "url": "https://dados.gov.br",
        "needs_key": False,
        "free_tier": "Gratuito, sem chave.",
        "functions": [
            "dadosgov_buscar_datasets",
            "dadosgov_dataset",
            "dadosgov_grupos",
        ],
    },
    "brasilio": {
        "nome": "Brasil.IO",
        "url": "https://api.brasil.io",
        "needs_key": True,
        "free_tier": "Token gratuito com cadastro (env BRASILIO_TOKEN).",
        "functions": ["brasilio_listar_datasets", "brasilio_consultar_dataset"],
    },
    "govbr-conecta": {
        "nome": "gov.br Conecta",
        "url": "https://www.gov.br/conecta",
        "needs_key": False,
        "free_tier": "Catálogo local gratuito; cada API tem seus próprios termos.",
        "functions": ["conecta_catalogo", "conecta_consultar_api"],
    },
}

# ---------------------------------------------------------------------------
# Infraestrutura interna
# ---------------------------------------------------------------------------

_CEP_RE = re.compile(r"^\d{8}$")
_DDD_RE = re.compile(r"^\d{2}$")
_CNPJ_RE = re.compile(r"^\d{14}$")
_UF_RE = re.compile(r"^[A-Za-z]{2}$")
_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_ANO_RE = re.compile(r"^\d{4}$")

# Séries conhecidas do SGS (código -> descrição).
BCB_SERIES: dict[str, int] = {
    "selic": 432,
    "selic-diaria": 11,
    "ipca": 433,
    "ipca-12m": 13522,
    "igp-m": 189,
    "cambio-dolar": 1,
    "cambio-dolar-compra": 1,
    "cambio-euro": 21619,
    "poupanca": 195,
    "cdi": 12,
    "inpc": 188,
    "pib-mensal": 4380,
    "desemprego": 24369,
}

_FIPE_TIPOS = ("carros", "motos", "caminhoes")


def _fail(source: str, error: str, **extra: Any) -> dict[str, Any]:
    """Envelope de erro remoto: nunca levanta exceção."""
    out: dict[str, Any] = {"source": source, "ok": False, "error": error}
    out.update(extra)
    return out


def _ok(source: str, **data: Any) -> dict[str, Any]:
    """Envelope de sucesso."""
    out: dict[str, Any] = {"source": source, "ok": True}
    out.update(data)
    return out


def _retry_after(headers: dict[str, str]) -> str | None:
    """Lê o cabeçalho Retry-After sem depender da caixa da chave."""
    for key, value in (headers or {}).items():
        if key.lower() == "retry-after":
            return str(value)
    return None


def _rate_limit(headers: dict[str, str]) -> dict[str, Any]:
    """Extrai os marcadores de limite que a resposta trouxer."""
    info: dict[str, Any] = {"rate_limited": True}
    retry = _retry_after(headers)
    if retry is not None:
        info["retry_after"] = retry
    remaining = None
    for key, value in (headers or {}).items():
        if key.lower() == "x-ratelimit-remaining":
            remaining = str(value)
    if remaining is not None:
        info["rate_limit_remaining"] = remaining
    return info


def _get(
    url: str,
    source: str,
    allowed_hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Uma requisição GET via FETCH; erro remoto vira envelope, não exceção.

    Devolve ``(resultado, None)`` no sucesso ou ``(None, envelope)`` na
    falha (rede, HTTP 4xx/5xx, 429 com Retry-After registrado).
    """
    try:
        result = FETCH(url, headers=headers or {"Accept": "application/json"}, allowed_hosts=allowed_hosts)
    except (NetworkError, ValueError) as exc:
        return None, _fail(source, f"falha de rede ao consultar {source}: {exc}")
    if result.status == 429:
        return None, _fail(
            source,
            f"{source} limitou esta consulta (HTTP 429)",
            **_rate_limit(result.headers),
        )
    if result.status == 404:
        return None, _fail(source, f"recurso não encontrado em {source} (HTTP 404)")
    if result.status >= 400:
        return None, _fail(source, f"{source} respondeu HTTP {result.status}")
    return result, None


def _parse_json(result: FetchResult, source: str) -> tuple[Any, dict[str, Any] | None]:
    """Decodifica o corpo JSON; corpo inválido vira envelope de erro."""
    try:
        return json.loads(result.body.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, _fail(source, f"{source} devolveu JSON inválido: {exc}")


def _fetch_json(
    url: str, source: str, allowed_hosts: tuple[str, ...], headers: dict[str, str] | None = None
) -> tuple[Any, dict[str, Any] | None]:
    """GET + JSON em um passo; devolve ``(dados, None)`` ou ``(None, erro)``."""
    result, error = _get(url, source, allowed_hosts, headers=headers)
    if error is not None:
        return None, error
    assert result is not None
    return _parse_json(result, source)


def _cep_digits(cep: str) -> str:
    """Valida um CEP (8 dígitos, com ou sem hífen)."""
    if not isinstance(cep, str) or not cep.strip():
        raise ValidationError("CEP vazio")
    digits = re.sub(r"\D", "", cep)
    if not _CEP_RE.fullmatch(digits):
        raise ValidationError("CEP inválido: esperado 8 dígitos")
    return digits


def _ddd_digits(ddd: str | int) -> str:
    """Valida um DDD (2 dígitos)."""
    digits = re.sub(r"\D", "", str(ddd))
    if not _DDD_RE.fullmatch(digits):
        raise ValidationError("DDD inválido: esperado 2 dígitos")
    return digits


def _cnpj_digits(cnpj: str) -> str:
    """Valida um CNPJ numérico de 14 dígitos (dígitos verificadores)."""
    if not isinstance(cnpj, str) or not cnpj.strip():
        raise ValidationError("CNPJ vazio")
    digits = re.sub(r"\D", "", cnpj)
    if not _CNPJ_RE.fullmatch(digits) or len(set(digits)) == 1:
        raise ValidationError("CNPJ inválido: esperado 14 dígitos")
    for size, weights in ((12, (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)), (13, (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2))):
        total = sum(int(digits[i]) * weights[i] for i in range(size))
        resto = total % 11
        check = 0 if resto < 2 else 11 - resto
        if check != int(digits[size]):
            raise ValidationError("CNPJ inválido (dígitos verificadores não conferem)")
    return digits


def _uf_sigla(uf: str) -> str:
    """Valida uma sigla de UF (2 letras) e devolve em maiúsculas."""
    if not isinstance(uf, str) or not _UF_RE.fullmatch(uf.strip()):
        raise ValidationError("UF inválida: esperado 2 letras")
    return uf.strip().upper()


def _ano_valido(ano: str | int) -> int:
    """Valida um ano (4 dígitos, entre 1900 e 2100)."""
    texto = str(ano).strip()
    if not _ANO_RE.fullmatch(texto):
        raise ValidationError("ano inválido: esperado 4 dígitos")
    valor = int(texto)
    if not 1900 <= valor <= 2100:
        raise ValidationError("ano inválido: fora do intervalo 1900-2100")
    return valor


def _id_positivo(valor: Any, nome: str) -> int:
    """Valida um identificador numérico positivo."""
    if isinstance(valor, bool) or not isinstance(valor, int):
        try:
            valor = int(str(valor).strip())
        except (TypeError, ValueError):
            raise ValidationError(f"{nome} inválido: esperado número inteiro positivo") from None
    if valor <= 0:
        raise ValidationError(f"{nome} inválido: esperado número inteiro positivo")
    return valor


def _data_br(data: str) -> str:
    """Valida uma data no formato dd/mm/aaaa e a devolve normalizada."""
    if not isinstance(data, str):
        raise ValidationError("data inválida: esperado dd/mm/aaaa")
    try:
        parsed = datetime.strptime(data.strip(), "%d/%m/%Y")
    except ValueError:
        raise ValidationError("data inválida: esperado dd/mm/aaaa") from None
    return parsed.strftime("%d/%m/%Y")


def _data_compacta(data: str) -> str:
    """Valida uma data (dd/mm/aaaa ou aaaammdd) e devolve aaaammdd."""
    if not isinstance(data, str):
        raise ValidationError("data inválida: esperado dd/mm/aaaa ou aaaammdd")
    texto = data.strip()
    if re.fullmatch(r"\d{8}", texto):
        try:
            datetime.strptime(texto, "%Y%m%d")
        except ValueError:
            raise ValidationError("data inválida: esperado aaaammdd válido") from None
        return texto
    return datetime.strptime(_data_br(texto), "%d/%m/%Y").strftime("%Y%m%d")


def _pagina(valor: int, nome: str = "pagina") -> int:
    """Valida um número de página (inteiro >= 1)."""
    if isinstance(valor, bool) or not isinstance(valor, int) or valor < 1:
        raise ValidationError(f"{nome} inválida: esperado inteiro maior ou igual a 1")
    return valor


def _limite(valor: int, maximo: int = 100) -> int:
    """Valida um limite de itens por página (1..máximo)."""
    if isinstance(valor, bool) or not isinstance(valor, int) or not 1 <= valor <= maximo:
        raise ValidationError(f"limite inválido: esperado inteiro entre 1 e {maximo}")
    return valor


def _slug(valor: str, nome: str) -> str:
    """Valida um identificador curto (letras, números, _, - e .)."""
    texto = valor.strip() if isinstance(valor, str) else ""
    if not _SLUG_RE.fullmatch(texto) or ".." in texto or texto.endswith("."):
        raise ValidationError(f"{nome} inválido")
    return texto


def _texto_busca(valor: str, nome: str = "termo") -> str:
    """Valida um termo de busca não vazio (máx. 200 caracteres)."""
    if not isinstance(valor, str) or not valor.strip():
        raise ValidationError(f"{nome} vazio")
    if len(valor.strip()) > 200:
        raise ValidationError(f"{nome} muito longo (máx. 200 caracteres)")
    return valor.strip()


# ---------------------------------------------------------------------------
# ViaCEP
# ---------------------------------------------------------------------------

VIACEP_HOST = "viacep.com.br"


def viacep_cep(cep: str) -> dict[str, Any]:
    """Endereço de um CEP via ViaCEP (sem chave).

    Devolve logradouro, complemento, bairro, cidade, UF, IBGE e DDD.
    Quando o CEP não existe, a ViaCEP devolve ``{"erro": true}`` e a
    função responde ``ok: False`` em vez de levantar erro.
    """
    digits = _cep_digits(cep)
    url = f"https://{VIACEP_HOST}/ws/{digits}/json/"
    data, error = _fetch_json(url, "viacep", (VIACEP_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("viacep", "a ViaCEP devolveu uma resposta inesperada")
    if data.get("erro"):
        return _fail("viacep", "CEP não encontrado na ViaCEP", cep=digits, found=False)
    return _ok(
        "viacep",
        cep=digits,
        logradouro=str(data.get("logradouro") or ""),
        complemento=str(data.get("complemento") or ""),
        bairro=str(data.get("bairro") or ""),
        cidade=str(data.get("localidade") or ""),
        uf=str(data.get("uf") or ""),
        ibge=str(data.get("ibge") or ""),
        ddd=str(data.get("ddd") or ""),
        siafi=str(data.get("siafi") or ""),
    )


# ---------------------------------------------------------------------------
# BrasilAPI
# ---------------------------------------------------------------------------

BRASILAPI_HOST = "brasilapi.com.br"
BRASILAPI_BASE = f"https://{BRASILAPI_HOST}/api"


def brasilapi_cep(cep: str) -> dict[str, Any]:
    """Endereço de um CEP via BrasilAPI (sem chave)."""
    digits = _cep_digits(cep)
    data, error = _fetch_json(f"{BRASILAPI_BASE}/cep/v1/{digits}", "brasilapi", (BRASILAPI_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("brasilapi", "a BrasilAPI devolveu uma resposta inesperada")
    return _ok(
        "brasilapi",
        cep=digits,
        logradouro=str(data.get("street") or ""),
        bairro=str(data.get("neighborhood") or ""),
        cidade=str(data.get("city") or ""),
        uf=str(data.get("state") or ""),
        servico=str(data.get("service") or ""),
    )


def brasilapi_cnpj(cnpj: str) -> dict[str, Any]:
    """Dados públicos de um CNPJ via BrasilAPI (sem chave)."""
    digits = _cnpj_digits(cnpj)
    data, error = _fetch_json(f"{BRASILAPI_BASE}/cnpj/v1/{digits}", "brasilapi", (BRASILAPI_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("brasilapi", "a BrasilAPI devolveu uma resposta inesperada")
    return _ok(
        "brasilapi",
        cnpj=digits,
        razao_social=str(data.get("razao_social") or ""),
        nome_fantasia=str(data.get("nome_fantasia") or ""),
        situacao=str(data.get("descricao_situacao_cadastral") or ""),
        natureza_juridica=str(data.get("natureza_juridica") or ""),
        porte=str(data.get("porte") or ""),
        municipio=str(data.get("municipio") or ""),
        uf=str(data.get("uf") or ""),
        cep=str(data.get("cep") or ""),
        logradouro=str(data.get("logradouro") or ""),
        numero=str(data.get("numero") or ""),
        bairro=str(data.get("bairro") or ""),
        abertura=str(data.get("data_inicio_atividade") or ""),
        cnae_fiscal=str(data.get("cnae_fiscal") or ""),
        cnae_fiscal_descricao=str(data.get("cnae_fiscal_descricao") or ""),
    )


def brasilapi_ddd(ddd: str | int) -> dict[str, Any]:
    """Estado e cidades de um DDD via BrasilAPI (sem chave)."""
    digits = _ddd_digits(ddd)
    data, error = _fetch_json(f"{BRASILAPI_BASE}/ddd/v1/{digits}", "brasilapi", (BRASILAPI_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("brasilapi", "a BrasilAPI devolveu uma resposta inesperada")
    cidades = data.get("cities")
    return _ok(
        "brasilapi",
        ddd=digits,
        estado=str(data.get("state") or ""),
        cidades=[str(c) for c in cidades] if isinstance(cidades, list) else [],
    )


def brasilapi_feriados(ano: str | int) -> dict[str, Any]:
    """Feriados nacionais de um ano via BrasilAPI (sem chave)."""
    valor = _ano_valido(ano)
    data, error = _fetch_json(f"{BRASILAPI_BASE}/feriados/v1/{valor}", "brasilapi", (BRASILAPI_HOST,))
    if error is not None:
        return error
    if not isinstance(data, list):
        return _fail("brasilapi", "a BrasilAPI devolveu uma resposta inesperada")
    feriados = [
        {"data": str(item.get("date") or ""), "nome": str(item.get("name") or ""), "tipo": str(item.get("type") or "")}
        for item in data
        if isinstance(item, dict)
    ]
    return _ok("brasilapi", ano=valor, feriados=feriados, total=len(feriados))


def brasilapi_bancos() -> dict[str, Any]:
    """Lista de bancos (código, nome, ISPB) via BrasilAPI (sem chave)."""
    data, error = _fetch_json(f"{BRASILAPI_BASE}/banks/v1", "brasilapi", (BRASILAPI_HOST,))
    if error is not None:
        return error
    if not isinstance(data, list):
        return _fail("brasilapi", "a BrasilAPI devolveu uma resposta inesperada")
    bancos = [
        {
            "codigo": item.get("code"),
            "nome": str(item.get("name") or ""),
            "nome_completo": str(item.get("fullName") or ""),
            "ispb": str(item.get("ispb") or ""),
        }
        for item in data
        if isinstance(item, dict)
    ]
    return _ok("brasilapi", bancos=bancos, total=len(bancos))


def brasilapi_banco(codigo: str | int) -> dict[str, Any]:
    """Um banco pelo código (ex.: 1 = Banco do Brasil) via BrasilAPI."""
    if isinstance(codigo, bool) or str(codigo).strip() == "":
        raise ValidationError("código do banco vazio")
    texto = str(codigo).strip()
    if not re.fullmatch(r"\d{1,3}", texto):
        raise ValidationError("código do banco inválido: esperado 1 a 3 dígitos")
    data, error = _fetch_json(f"{BRASILAPI_BASE}/banks/v1/{texto}", "brasilapi", (BRASILAPI_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("brasilapi", "a BrasilAPI devolveu uma resposta inesperada")
    return _ok(
        "brasilapi",
        codigo=data.get("code"),
        nome=str(data.get("name") or ""),
        nome_completo=str(data.get("fullName") or ""),
        ispb=str(data.get("ispb") or ""),
    )


def brasilapi_taxas() -> dict[str, Any]:
    """Taxas de juros de referência (Selic, CDI, etc.) via BrasilAPI."""
    data, error = _fetch_json(f"{BRASILAPI_BASE}/taxas/v1", "brasilapi", (BRASILAPI_HOST,))
    if error is not None:
        return error
    if not isinstance(data, list):
        return _fail("brasilapi", "a BrasilAPI devolveu uma resposta inesperada")
    taxas = [
        {"nome": str(item.get("nome") or ""), "valor": item.get("valor")}
        for item in data
        if isinstance(item, dict)
    ]
    return _ok("brasilapi", taxas=taxas, total=len(taxas))


def brasilapi_fipe_marcas(tipo_veiculo: str) -> dict[str, Any]:
    """Marcas de veículos da tabela FIPE via BrasilAPI (sem chave).

    ``tipo_veiculo`` é um de ``carros``, ``motos`` ou ``caminhoes``.
    """
    if not isinstance(tipo_veiculo, str) or tipo_veiculo.strip().lower() not in _FIPE_TIPOS:
        raise ValidationError("tipo_veiculo inválido: use carros, motos ou caminhoes")
    tipo = tipo_veiculo.strip().lower()
    data, error = _fetch_json(f"{BRASILAPI_BASE}/fipe/marcas/v1/{tipo}", "brasilapi", (BRASILAPI_HOST,))
    if error is not None:
        return error
    if not isinstance(data, list):
        return _fail("brasilapi", "a BrasilAPI devolveu uma resposta inesperada")
    marcas = [
        {"codigo": str(item.get("codigo") or ""), "nome": str(item.get("nome") or "")}
        for item in data
        if isinstance(item, dict)
    ]
    return _ok("brasilapi", tipo_veiculo=tipo, marcas=marcas, total=len(marcas))


def brasilapi_fipe_preco(tipo_veiculo: str, codigo_marca: str | int, codigo_modelo: str | int, codigo_ano: str | int) -> dict[str, Any]:
    """Preço FIPE de um veículo via BrasilAPI (sem chave).

    ``tipo_veiculo`` é ``carros``, ``motos`` ou ``caminhoes``; os códigos
    vêm de ``brasilapi_fipe_marcas`` e das rotas de modelos/anos da FIPE.
    """
    if not isinstance(tipo_veiculo, str) or tipo_veiculo.strip().lower() not in _FIPE_TIPOS:
        raise ValidationError("tipo_veiculo inválido: use carros, motos ou caminhoes")
    tipo = tipo_veiculo.strip().lower()
    for nome, valor in (("codigo_marca", codigo_marca), ("codigo_modelo", codigo_modelo), ("codigo_ano", codigo_ano)):
        texto = str(valor).strip()
        if not re.fullmatch(r"[A-Za-z0-9-]+", texto):
            raise ValidationError(f"{nome} inválido")
    marca, modelo, ano = (str(v).strip() for v in (codigo_marca, codigo_modelo, codigo_ano))
    data, error = _fetch_json(
        f"{BRASILAPI_BASE}/fipe/preco/v1/{tipo}/{quote(marca)}/{quote(modelo)}/{quote(ano)}",
        "brasilapi",
        (BRASILAPI_HOST,),
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("brasilapi", "a BrasilAPI devolveu uma resposta inesperada")
    return _ok(
        "brasilapi",
        tipo_veiculo=tipo,
        veiculo=str(data.get("veiculo") or ""),
        marca=str(data.get("marca") or ""),
        modelo=str(data.get("modelo") or ""),
        ano_modelo=data.get("anoModelo"),
        preco=str(data.get("valor") or ""),
        combustivel=str(data.get("combustivel") or ""),
        codigo_fipe=str(data.get("codigoFipe") or ""),
        mes_referencia=str(data.get("mesReferencia") or ""),
    )


# ---------------------------------------------------------------------------
# IBGE Localidades
# ---------------------------------------------------------------------------

IBGE_HOST = "servicodados.ibge.gov.br"
IBGE_BASE = f"https://{IBGE_HOST}/api/v1/localidades"


def _ibge_get(path: str) -> tuple[Any, dict[str, Any] | None]:
    """GET JSON no serviço de localidades do IBGE."""
    return _fetch_json(f"{IBGE_BASE}{path}", "ibge", (IBGE_HOST,))


def ibge_ufs() -> dict[str, Any]:
    """Todas as UFs (sigla, nome e região) via IBGE Localidades."""
    data, error = _ibge_get("/estados?orderBy=nome")
    if error is not None:
        return error
    if not isinstance(data, list):
        return _fail("ibge", "o IBGE devolveu uma resposta inesperada")
    ufs = [
        {
            "id": item.get("id"),
            "sigla": str(item.get("sigla") or ""),
            "nome": str(item.get("nome") or ""),
            "regiao": str((item.get("regiao") or {}).get("nome") or "") if isinstance(item.get("regiao"), dict) else "",
        }
        for item in data
        if isinstance(item, dict)
    ]
    return _ok("ibge", ufs=ufs, total=len(ufs))


def ibge_municipios(uf: str) -> dict[str, Any]:
    """Municípios de uma UF via IBGE Localidades."""
    sigla = _uf_sigla(uf)
    data, error = _ibge_get(f"/estados/{sigla}/municipios?orderBy=nome")
    if error is not None:
        return error
    if not isinstance(data, list):
        return _fail("ibge", "o IBGE devolveu uma resposta inesperada")
    municipios = [
        {"id": item.get("id"), "nome": str(item.get("nome") or "")}
        for item in data
        if isinstance(item, dict)
    ]
    return _ok("ibge", uf=sigla, municipios=municipios, total=len(municipios))


def ibge_municipio(municipio_id: int) -> dict[str, Any]:
    """Um município pelo código IBGE (7 dígitos) via IBGE Localidades."""
    codigo = _id_positivo(municipio_id, "municipio_id")
    data, error = _ibge_get(f"/municipios/{codigo}")
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("ibge", "o IBGE devolveu uma resposta inesperada")
    uf = data.get("microrregiao") or {}
    uf = uf.get("mesorregiao") or {} if isinstance(uf, dict) else {}
    uf = uf.get("UF") or {} if isinstance(uf, dict) else {}
    return _ok(
        "ibge",
        id=data.get("id"),
        nome=str(data.get("nome") or ""),
        uf=str(uf.get("sigla") or "") if isinstance(uf, dict) else "",
    )


def ibge_regioes() -> dict[str, Any]:
    """As cinco regiões do Brasil via IBGE Localidades."""
    data, error = _ibge_get("/regioes")
    if error is not None:
        return error
    if not isinstance(data, list):
        return _fail("ibge", "o IBGE devolveu uma resposta inesperada")
    regioes = [
        {"id": item.get("id"), "sigla": str(item.get("sigla") or ""), "nome": str(item.get("nome") or "")}
        for item in data
        if isinstance(item, dict)
    ]
    return _ok("ibge", regioes=regioes, total=len(regioes))


def ibge_distritos(municipio_id: int) -> dict[str, Any]:
    """Distritos de um município (código IBGE) via IBGE Localidades."""
    codigo = _id_positivo(municipio_id, "municipio_id")
    data, error = _ibge_get(f"/municipios/{codigo}/distritos")
    if error is not None:
        return error
    if not isinstance(data, list):
        return _fail("ibge", "o IBGE devolveu uma resposta inesperada")
    distritos = [
        {"id": item.get("id"), "nome": str(item.get("nome") or "")}
        for item in data
        if isinstance(item, dict)
    ]
    return _ok("ibge", municipio_id=codigo, distritos=distritos, total=len(distritos))


# ---------------------------------------------------------------------------
# BACEN SGS
# ---------------------------------------------------------------------------

BCB_HOST = "api.bcb.gov.br"
BCB_BASE = f"https://{BCB_HOST}/dados/serie/bcdata.sgs"


def _bcb_serie_dados(codigo: int, sufixo: str) -> tuple[Any, dict[str, Any] | None]:
    """GET JSON de uma série do SGS; ``sufixo`` é o caminho após o código."""
    return _fetch_json(f"{BCB_BASE}.{codigo}/dados{sufixo}?formato=json", "bacen-sgs", (BCB_HOST,))


def _bcb_normalizar(data: Any) -> list[dict[str, str]]:
    """Normaliza a lista de pontos de uma série ({data, valor})."""
    pontos = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item.get("data") is not None:
                pontos.append({"data": str(item.get("data") or ""), "valor": str(item.get("valor") or "")})
    return pontos


def bcb_serie(codigo: int, data_inicial: str, data_final: str) -> dict[str, Any]:
    """Série temporal do BACEN SGS entre duas datas (dd/mm/aaaa).

    ``codigo`` é o código da série (ex.: 432 = Selic, 433 = IPCA,
    1 = câmbio dólar). Ver ``bcb_serie_conhecida`` para os nomes comuns.
    """
    numero = _id_positivo(codigo, "codigo")
    inicio = _data_br(data_inicial)
    fim = _data_br(data_final)
    if datetime.strptime(inicio, "%d/%m/%Y") > datetime.strptime(fim, "%d/%m/%Y"):
        raise ValidationError("data_inicial posterior a data_final")
    data, error = _bcb_serie_dados(numero, f"?dataInicial={quote(inicio)}&dataFinal={quote(fim)}")
    if error is not None:
        return error
    pontos = _bcb_normalizar(data)
    if not isinstance(data, list):
        return _fail("bacen-sgs", "o BACEN devolveu uma resposta inesperada")
    return _ok("bacen-sgs", codigo=numero, data_inicial=inicio, data_final=fim, pontos=pontos, total=len(pontos))


def bcb_ultimo_valor(codigo: int) -> dict[str, Any]:
    """Último valor publicado de uma série do BACEN SGS."""
    numero = _id_positivo(codigo, "codigo")
    data, error = _bcb_serie_dados(numero, "/ultimos/1")
    if error is not None:
        return error
    if not isinstance(data, list):
        return _fail("bacen-sgs", "o BACEN devolveu uma resposta inesperada")
    pontos = _bcb_normalizar(data)
    if not pontos:
        return _fail("bacen-sgs", "série sem valores publicados", codigo=numero)
    return _ok("bacen-sgs", codigo=numero, ultimo=pontos[-1], pontos=pontos)


def bcb_serie_conhecida(nome: str) -> dict[str, Any]:
    """Último valor de uma série conhecida pelo nome (sem decorar códigos).

    Nomes aceitos: selic, ipca, igp-m, cambio-dolar, cambio-euro, poupanca,
    cdi, inpc, pib-mensal e desemprego. É só um atalho local sobre
    ``bcb_ultimo_valor`` — a consulta em si vai ao SGS.
    """
    if not isinstance(nome, str) or not nome.strip():
        raise ValidationError("nome da série vazio")
    chave = nome.strip().lower().replace("_", "-")
    if chave not in BCB_SERIES:
        raise ValidationError(f"série desconhecida: {nome} (conhecidas: {', '.join(sorted(BCB_SERIES))})")
    codigo = BCB_SERIES[chave]
    resultado = bcb_ultimo_valor(codigo)
    if resultado.get("ok"):
        resultado["serie"] = chave
    return resultado


# ---------------------------------------------------------------------------
# Câmara dos Deputados
# ---------------------------------------------------------------------------

CAMARA_HOST = "dadosabertos.camara.leg.br"
CAMARA_BASE = f"https://{CAMARA_HOST}/api/v2"


def _camara_get(path: str, params: dict[str, Any] | None = None) -> tuple[Any, dict[str, Any] | None]:
    """GET JSON na API de dados abertos da Câmara."""
    query = urlencode({k: v for k, v in (params or {}).items() if v is not None and v != ""})
    url = f"{CAMARA_BASE}{path}" + (f"?{query}" if query else "")
    return _fetch_json(url, "camara", (CAMARA_HOST,))


def _camara_dados(data: Any) -> list[dict[str, Any]] | dict[str, Any] | None:
    """Extrai o campo ``dados`` do envelope da Câmara, ou None se inválido."""
    if not isinstance(data, dict) or "dados" not in data:
        return None
    return data["dados"]


def camara_deputados(nome: str | None = None, uf: str | None = None, partido: str | None = None, pagina: int = 1) -> dict[str, Any]:
    """Lista deputados em exercício, com filtros opcionais por nome, UF e partido."""
    params: dict[str, Any] = {"pagina": _pagina(pagina), "itens": 100, "ordem": "ASC", "ordenarPor": "nome"}
    if nome is not None:
        params["nome"] = _texto_busca(nome, "nome")
    if uf is not None:
        params["siglaUf"] = _uf_sigla(uf)
    if partido is not None:
        params["siglaPartido"] = _texto_busca(partido, "partido").upper()
    data, error = _camara_get("/deputados", params)
    if error is not None:
        return error
    dados = _camara_dados(data)
    if dados is None or not isinstance(dados, list):
        return _fail("camara", "a Câmara devolveu uma resposta inesperada")
    deputados = [
        {
            "id": item.get("id"),
            "nome": str(item.get("nome") or ""),
            "partido": str(item.get("siglaPartido") or ""),
            "uf": str(item.get("siglaUf") or ""),
            "email": str(item.get("email") or ""),
        }
        for item in dados
        if isinstance(item, dict)
    ]
    return _ok("camara", deputados=deputados, total=len(deputados), pagina=params["pagina"])


def camara_deputado(deputado_id: int) -> dict[str, Any]:
    """Detalhes de um deputado pelo id da Câmara (número inteiro)."""
    codigo = _id_positivo(deputado_id, "deputado_id")
    data, error = _camara_get(f"/deputados/{codigo}")
    if error is not None:
        return error
    dados = _camara_dados(data)
    if dados is None or not isinstance(dados, dict):
        return _fail("camara", "a Câmara devolveu uma resposta inesperada")
    ultimo = dados.get("ultimoStatus") or {}
    if not isinstance(ultimo, dict):
        ultimo = {}
    return _ok(
        "camara",
        id=dados.get("id"),
        nome=str(dados.get("nomeCivil") or dados.get("nome") or ""),
        nome_parlamentar=str(ultimo.get("nome") or ""),
        partido=str(ultimo.get("siglaPartido") or ""),
        uf=str(ultimo.get("siglaUf") or ""),
        email=str(ultimo.get("email") or ""),
        situacao=str(ultimo.get("situacao") or ""),
        condicao_eleitoral=str(ultimo.get("condicaoEleitoral") or ""),
    )


def camara_proposicoes(palavra_chave: str | None = None, ano: str | int | None = None, sigla_tipo: str | None = None, pagina: int = 1) -> dict[str, Any]:
    """Busca proposições (PL, PEC, etc.) com filtros opcionais."""
    params: dict[str, Any] = {"pagina": _pagina(pagina), "itens": 100, "ordem": "DESC", "ordenarPor": "id"}
    if palavra_chave is not None:
        params["palavraChave"] = _texto_busca(palavra_chave, "palavra_chave")
    if ano is not None:
        params["ano"] = _ano_valido(ano)
    if sigla_tipo is not None:
        params["siglaTipo"] = _texto_busca(sigla_tipo, "sigla_tipo").upper()
    data, error = _camara_get("/proposicoes", params)
    if error is not None:
        return error
    dados = _camara_dados(data)
    if dados is None or not isinstance(dados, list):
        return _fail("camara", "a Câmara devolveu uma resposta inesperada")
    proposicoes = [
        {
            "id": item.get("id"),
            "sigla_tipo": str(item.get("siglaTipo") or ""),
            "numero": item.get("numero"),
            "ano": item.get("ano"),
            "ementa": str(item.get("ementa") or ""),
            "uri": str(item.get("uri") or ""),
        }
        for item in dados
        if isinstance(item, dict)
    ]
    return _ok("camara", proposicoes=proposicoes, total=len(proposicoes), pagina=params["pagina"])


def camara_proposicao(proposicao_id: int) -> dict[str, Any]:
    """Detalhes de uma proposição pelo id da Câmara."""
    codigo = _id_positivo(proposicao_id, "proposicao_id")
    data, error = _camara_get(f"/proposicoes/{codigo}")
    if error is not None:
        return error
    dados = _camara_dados(data)
    if dados is None or not isinstance(dados, dict):
        return _fail("camara", "a Câmara devolveu uma resposta inesperada")
    return _ok(
        "camara",
        id=dados.get("id"),
        sigla_tipo=str(dados.get("siglaTipo") or ""),
        numero=dados.get("numero"),
        ano=dados.get("ano"),
        ementa=str(dados.get("ementa") or ""),
        status=str((dados.get("statusProposicao") or {}).get("descricaoSituacao") or "")
        if isinstance(dados.get("statusProposicao"), dict)
        else "",
        uri=str(dados.get("uri") or ""),
    )


def camara_votacoes(proposicao_id: int) -> dict[str, Any]:
    """Votações de uma proposição pelo id da Câmara."""
    codigo = _id_positivo(proposicao_id, "proposicao_id")
    data, error = _camara_get(f"/proposicoes/{codigo}/votacoes")
    if error is not None:
        return error
    dados = _camara_dados(data)
    if dados is None or not isinstance(dados, list):
        return _fail("camara", "a Câmara devolveu uma resposta inesperada")
    votacoes = [
        {
            "id": item.get("id"),
            "data": str(item.get("data") or ""),
            "descricao": str(item.get("descricao") or ""),
            "aprovada": item.get("aprovada"),
        }
        for item in dados
        if isinstance(item, dict)
    ]
    return _ok("camara", proposicao_id=codigo, votacoes=votacoes, total=len(votacoes))


def camara_discursos(deputado_id: int, pagina: int = 1) -> dict[str, Any]:
    """Discursos de um deputado pelo id da Câmara (texto e data)."""
    codigo = _id_positivo(deputado_id, "deputado_id")
    data, error = _camara_get(
        f"/deputados/{codigo}/discursos",
        {"pagina": _pagina(pagina), "itens": 100, "ordem": "DESC", "ordenarPor": "dataHoraInicio"},
    )
    if error is not None:
        return error
    dados = _camara_dados(data)
    if dados is None or not isinstance(dados, list):
        return _fail("camara", "a Câmara devolveu uma resposta inesperada")
    discursos = [
        {
            "data": str(item.get("dataHoraInicio") or ""),
            "tipo": str(item.get("tipoDiscurso") or ""),
            "resumo": str(item.get("transcricao") or "")[:500],
        }
        for item in dados
        if isinstance(item, dict)
    ]
    return _ok("camara", deputado_id=codigo, discursos=discursos, total=len(discursos))


# ---------------------------------------------------------------------------
# PNCP — Portal Nacional de Contratações Públicas
# ---------------------------------------------------------------------------

PNCP_HOST = "pncp.gov.br"
PNCP_BASE = f"https://{PNCP_HOST}/api/consulta/v1"


def pncp_contratacoes(data_inicial: str, data_final: str, pagina: int = 1) -> dict[str, Any]:
    """Contratações publicadas entre duas datas (dd/mm/aaaa) no PNCP."""
    inicio = _data_compacta(data_inicial)
    fim = _data_compacta(data_final)
    if inicio > fim:
        raise ValidationError("data_inicial posterior a data_final")
    data, error = _fetch_json(
        f"{PNCP_BASE}/contratacoes/publicacao?dataInicial={inicio}&dataFinal={fim}&pagina={_pagina(pagina)}",
        "pncp",
        (PNCP_HOST,),
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("pncp", "o PNCP devolveu uma resposta inesperada")
    itens = data.get("data") if isinstance(data.get("data"), list) else []
    contratacoes = [
        {
            "numero_controle": str(item.get("numeroControlePNCP") or ""),
            "objeto": str(item.get("objetoCompra") or ""),
            "modalidade": str(item.get("modalidadeNome") or ""),
            "orgao": str(item.get("orgaoEntidade", {}).get("razaoSocial") or "")
            if isinstance(item.get("orgaoEntidade"), dict)
            else "",
            "valor_total": item.get("valorTotalEstimado"),
            "data_publicacao": str(item.get("dataPublicacaoPncp") or ""),
        }
        for item in itens
        if isinstance(item, dict)
    ]
    return _ok(
        "pncp",
        contratacoes=contratacoes,
        total=len(contratacoes),
        total_registros=data.get("totalRegistros"),
        pagina=_pagina(pagina),
    )


def pncp_contratacao(cnpj_orgao: str, ano: str | int, sequencial: str | int) -> dict[str, Any]:
    """Uma contratação pelo CNPJ do órgão, ano e sequencial, no PNCP."""
    cnpj = _cnpj_digits(cnpj_orgao)
    ano_valor = _ano_valido(ano)
    seq = str(sequencial).strip()
    if not re.fullmatch(r"\d+", seq):
        raise ValidationError("sequencial inválido: esperado número inteiro")
    data, error = _fetch_json(f"{PNCP_BASE}/contratacoes/{cnpj}/{ano_valor}/{seq}", "pncp", (PNCP_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("pncp", "o PNCP devolveu uma resposta inesperada")
    return _ok(
        "pncp",
        numero_controle=str(data.get("numeroControlePNCP") or ""),
        objeto=str(data.get("objetoCompra") or ""),
        modalidade=str(data.get("modalidadeNome") or ""),
        valor_total=data.get("valorTotalEstimado"),
        data_publicacao=str(data.get("dataPublicacaoPncp") or ""),
        orgao=str((data.get("orgaoEntidade") or {}).get("razaoSocial") or "")
        if isinstance(data.get("orgaoEntidade"), dict)
        else "",
    )


def pncp_contratos(data_inicial: str, data_final: str, pagina: int = 1) -> dict[str, Any]:
    """Contratos publicados entre duas datas (dd/mm/aaaa) no PNCP."""
    inicio = _data_compacta(data_inicial)
    fim = _data_compacta(data_final)
    if inicio > fim:
        raise ValidationError("data_inicial posterior a data_final")
    data, error = _fetch_json(
        f"{PNCP_BASE}/contratos?dataInicial={inicio}&dataFinal={fim}&pagina={_pagina(pagina)}",
        "pncp",
        (PNCP_HOST,),
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("pncp", "o PNCP devolveu uma resposta inesperada")
    itens = data.get("data") if isinstance(data.get("data"), list) else []
    contratos = [
        {
            "numero_controle": str(item.get("numeroControlePNCP") or ""),
            "objeto": str(item.get("objetoContrato") or ""),
            "fornecedor": str(item.get("nomeRazaoSocialFornecedor") or ""),
            "valor_global": item.get("valorGlobal"),
            "vigencia_inicio": str(item.get("dataVigenciaInicio") or ""),
            "vigencia_fim": str(item.get("dataVigenciaFim") or ""),
        }
        for item in itens
        if isinstance(item, dict)
    ]
    return _ok(
        "pncp",
        contratos=contratos,
        total=len(contratos),
        total_registros=data.get("totalRegistros"),
        pagina=_pagina(pagina),
    )


# ---------------------------------------------------------------------------
# dados.gov.br (CKAN)
# ---------------------------------------------------------------------------

DADOSGOV_HOST = "dados.gov.br"
DADOSGOV_BASE = f"https://{DADOSGOV_HOST}/api/3/action"


def dadosgov_buscar_datasets(termo: str, linhas: int = 10) -> dict[str, Any]:
    """Busca datasets no catálogo de dados abertos do governo federal."""
    consulta = _texto_busca(termo)
    limite = _limite(linhas)
    data, error = _fetch_json(
        f"{DADOSGOV_BASE}/package_search?{urlencode({'q': consulta, 'rows': limite})}",
        "dados-gov-br",
        (DADOSGOV_HOST,),
    )
    if error is not None:
        return error
    if not isinstance(data, dict) or not data.get("success"):
        return _fail("dados-gov-br", "o dados.gov.br devolveu uma resposta inesperada")
    resultado = data.get("result") or {}
    itens = resultado.get("results") if isinstance(resultado, dict) else None
    datasets = [
        {
            "id": str(item.get("id") or ""),
            "nome": str(item.get("name") or ""),
            "titulo": str(item.get("title") or ""),
            "orgao": str(item.get("organization", {}).get("title") or "")
            if isinstance(item.get("organization"), dict)
            else "",
        }
        for item in (itens or [])
        if isinstance(item, dict)
    ]
    return _ok(
        "dados-gov-br",
        termo=consulta,
        datasets=datasets,
        total=len(datasets),
        total_encontrados=resultado.get("count") if isinstance(resultado, dict) else None,
    )


def dadosgov_dataset(dataset_id: str) -> dict[str, Any]:
    """Metadados e recursos de um dataset do dados.gov.br pelo id ou nome."""
    identificador = _slug(dataset_id, "dataset_id")
    data, error = _fetch_json(
        f"{DADOSGOV_BASE}/package_show?{urlencode({'id': identificador})}",
        "dados-gov-br",
        (DADOSGOV_HOST,),
    )
    if error is not None:
        return error
    if not isinstance(data, dict) or not data.get("success"):
        return _fail("dados-gov-br", "dataset não encontrado no dados.gov.br", dataset=identificador)
    resultado = data.get("result") or {}
    if not isinstance(resultado, dict):
        return _fail("dados-gov-br", "o dados.gov.br devolveu uma resposta inesperada")
    recursos = [
        {"nome": str(r.get("name") or ""), "formato": str(r.get("format") or ""), "url": str(r.get("url") or "")}
        for r in (resultado.get("resources") or [])
        if isinstance(r, dict)
    ]
    return _ok(
        "dados-gov-br",
        id=str(resultado.get("id") or ""),
        nome=str(resultado.get("name") or ""),
        titulo=str(resultado.get("title") or ""),
        descricao=str(resultado.get("notes") or ""),
        orgao=str((resultado.get("organization") or {}).get("title") or "")
        if isinstance(resultado.get("organization"), dict)
        else "",
        recursos=recursos,
    )


def dadosgov_grupos() -> dict[str, Any]:
    """Grupos temáticos do catálogo de dados abertos (saúde, educação...)."""
    data, error = _fetch_json(
        f"{DADOSGOV_BASE}/group_list?{urlencode({'all_fields': 'true'})}",
        "dados-gov-br",
        (DADOSGOV_HOST,),
    )
    if error is not None:
        return error
    if not isinstance(data, dict) or not data.get("success"):
        return _fail("dados-gov-br", "o dados.gov.br devolveu uma resposta inesperada")
    resultado = data.get("result")
    grupos = [
        {"nome": str(item.get("name") or ""), "titulo": str(item.get("title") or ""), "datasets": item.get("package_count")}
        for item in (resultado or [])
        if isinstance(item, dict)
    ]
    return _ok("dados-gov-br", grupos=grupos, total=len(grupos))


# ---------------------------------------------------------------------------
# Brasil.IO
# ---------------------------------------------------------------------------

BRASILIO_HOST = "api.brasil.io"
BRASILIO_BASE = f"https://{BRASILIO_HOST}/api/v1"


def _brasilio_token() -> str | None:
    """Token gratuito da Brasil.IO, só via variável de ambiente."""
    token = os.environ.get("BRASILIO_TOKEN")
    return token.strip() if token and token.strip() else None


def _brasilio_get(path: str, params: dict[str, Any] | None = None) -> tuple[Any, dict[str, Any] | None]:
    """GET autenticado na Brasil.IO; sem token, devolve erro sem rede."""
    token = _brasilio_token()
    if token is None:
        return None, _fail(
            "brasilio",
            "token da Brasil.IO ausente: defina a variável de ambiente BRASILIO_TOKEN (token gratuito com cadastro)",
        )
    query = urlencode({k: v for k, v in (params or {}).items() if v is not None and v != ""})
    url = f"{BRASILIO_BASE}{path}" + (f"?{query}" if query else "")
    return _fetch_json(
        url,
        "brasilio",
        (BRASILIO_HOST,),
        headers={"Accept": "application/json", "Authorization": f"Token {token}"},
    )


def brasilio_listar_datasets() -> dict[str, Any]:
    """Lista os datasets públicos disponíveis na Brasil.IO."""
    data, error = _brasilio_get("/dataset/")
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("brasilio", "a Brasil.IO devolveu uma resposta inesperada")
    resultados = data.get("results") if isinstance(data.get("results"), list) else []
    datasets = [
        {"slug": str(item.get("slug") or ""), "nome": str(item.get("name") or ""), "descricao": str(item.get("description") or "")}
        for item in resultados
        if isinstance(item, dict)
    ]
    return _ok("brasilio", datasets=datasets, total=len(datasets), proxima=str(data.get("next") or ""))


def brasilio_consultar_dataset(dataset: str, tabela: str, filtros: dict[str, str] | None = None, pagina: int = 1) -> dict[str, Any]:
    """Consulta linhas de uma tabela de um dataset da Brasil.IO.

    ``filtros`` são parâmetros de consulta da API (ex.:
    ``{"cnpj": "11222333000181"}``). Só dados públicos de pessoa jurídica
    e registros abertos — nada de CPF ou dado restrito.
    """
    slug_dataset = _slug(dataset, "dataset")
    slug_tabela = _slug(tabela, "tabela")
    params: dict[str, Any] = {"page": _pagina(pagina)}
    if filtros is not None:
        if not isinstance(filtros, dict):
            raise ValidationError("filtros inválidos: esperado dicionário")
        for chave, valor in filtros.items():
            if not isinstance(chave, str) or not _SLUG_RE.fullmatch(chave.strip()):
                raise ValidationError(f"filtro inválido: {chave!r}")
            if not isinstance(valor, str) or not valor.strip() or len(valor) > 200:
                raise ValidationError(f"valor de filtro inválido: {chave!r}")
            params[chave.strip()] = valor.strip()
    data, error = _brasilio_get(f"/dataset/{slug_dataset}/{slug_tabela}/data/", params)
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("brasilio", "a Brasil.IO devolveu uma resposta inesperada")
    resultados = data.get("results") if isinstance(data.get("results"), list) else []
    return _ok(
        "brasilio",
        dataset=slug_dataset,
        tabela=slug_tabela,
        resultados=resultados,
        total=len(resultados),
        total_registros=data.get("count"),
        proxima=str(data.get("next") or ""),
    )


# ---------------------------------------------------------------------------
# gov.br Conecta — catálogo de APIs do governo (sem API única)
# ---------------------------------------------------------------------------

# Não existe uma API única do Conecta: o catálogo abaixo é uma tabela local
# com as APIs públicas mais usadas; cada entrada aponta para a sua própria
# base. A consulta genérica usa a entrada do catálogo para validar o nome e
# montar a URL — nada é consultado fora das bases listadas aqui.
CONECTA_APIS: list[dict[str, Any]] = [
    {
        "nome": "ibge-localidades",
        "descricao": "Municípios, UFs, regiões e distritos (IBGE).",
        "base_url": "https://servicodados.ibge.gov.br/api/v1/localidades",
        "host": "servicodados.ibge.gov.br",
        "exemplo_caminho": "/estados",
        "needs_key": False,
    },
    {
        "nome": "bacen-sgs",
        "descricao": "Séries temporais do Banco Central (Selic, IPCA, câmbio).",
        "base_url": "https://api.bcb.gov.br/dados/serie/bcdata.sgs.432/dados",
        "host": "api.bcb.gov.br",
        "exemplo_caminho": "?formato=json",
        "needs_key": False,
    },
    {
        "nome": "camara-deputados",
        "descricao": "Deputados, proposições, votações e discursos.",
        "base_url": "https://dadosabertos.camara.leg.br/api/v2",
        "host": "dadosabertos.camara.leg.br",
        "exemplo_caminho": "/deputados",
        "needs_key": False,
    },
    {
        "nome": "senado-federal",
        "descricao": "Senadores, matérias e votações do Senado Federal.",
        "base_url": "https://legis.senado.leg.br/dadosabertos",
        "host": "legis.senado.leg.br",
        "exemplo_caminho": "/senador/lista/atual",
        "needs_key": False,
    },
    {
        "nome": "pncp",
        "descricao": "Licitações e contratos públicos (Portal Nacional de Contratações).",
        "base_url": "https://pncp.gov.br/api/consulta/v1",
        "host": "pncp.gov.br",
        "exemplo_caminho": "/contratacoes/publicacao",
        "needs_key": False,
    },
    {
        "nome": "dados-gov-br",
        "descricao": "Catálogo de dados abertos do governo federal (CKAN).",
        "base_url": "https://dados.gov.br/api/3/action",
        "host": "dados.gov.br",
        "exemplo_caminho": "/package_search",
        "needs_key": False,
    },
    {
        "nome": "tse-dados-abertos",
        "descricao": "Candidatos, prestação de contas e resultados eleitorais (TSE).",
        "base_url": "https://dadosabertos.tse.jus.br/api",
        "host": "dadosabertos.tse.jus.br",
        "exemplo_caminho": "/v1",
        "needs_key": False,
    },
    {
        "nome": "inlabs-dou",
        "descricao": "Publicações do Diário Oficial da União (INLABS).",
        "base_url": "https://inlabs.in.gov.br",
        "host": "inlabs.in.gov.br",
        "exemplo_caminho": "/index.php?p=",
        "needs_key": True,
    },
]


def conecta_catalogo() -> dict[str, Any]:
    """Catálogo local das APIs públicas do governo (gov.br Conecta).

    Não faz rede: o Conecta não tem uma API única, então o catálogo é uma
    tabela local com nome, descrição, base e exemplo de caminho por API.
    """
    apis = [dict(entry) for entry in CONECTA_APIS]
    return _ok("govbr-conecta", apis=apis, total=len(apis))


def conecta_consultar_api(nome: str, caminho: str = "", params: dict[str, str] | None = None) -> dict[str, Any]:
    """Consulta genérica a uma API do catálogo do gov.br Conecta, por nome.

    ``nome`` é o nome da API no catálogo (ver ``conecta_catalogo``);
    ``caminho`` é o caminho relativo à base da API (ex.: ``"/estados"``)
    e ``params`` são os parâmetros de consulta. A URL só é montada para
    hosts do catálogo; APIs que exigem cadastro devolvem erro sem rede.
    """
    if not isinstance(nome, str) or not nome.strip():
        raise ValidationError("nome da API vazio")
    chave = nome.strip().lower()
    entrada = next((e for e in CONECTA_APIS if e["nome"] == chave), None)
    if entrada is None:
        raise ValidationError(
            f"API desconhecida no catálogo Conecta: {nome} "
            f"(conhecidas: {', '.join(e['nome'] for e in CONECTA_APIS)})"
        )
    if entrada["needs_key"]:
        return _fail(
            "govbr-conecta",
            f"a API {entrada['nome']} exige cadastro no portal do órgão; sem chave/cadastro não é possível consultar",
            api=entrada["nome"],
        )
    if not isinstance(caminho, str):
        raise ValidationError("caminho inválido")
    caminho_limpo = caminho.strip()
    if caminho_limpo and not caminho_limpo.startswith(("/", "?")):
        raise ValidationError("caminho inválido: deve começar com / ou ?")
    if ".." in caminho_limpo or "://" in caminho_limpo:
        raise ValidationError("caminho inválido")
    query: dict[str, Any] = {}
    if params is not None:
        if not isinstance(params, dict):
            raise ValidationError("params inválidos: esperado dicionário")
        for k, v in params.items():
            if not isinstance(k, str) or not k.strip() or not isinstance(v, str):
                raise ValidationError("params inválidos")
            query[k.strip()] = v
    base = str(entrada["base_url"]).rstrip("/")
    url = base + caminho_limpo
    if query:
        sep = "&" if "?" in url else "?"
        url = url + sep + urlencode(query)
    result, error = _get(url, "govbr-conecta", (str(entrada["host"]),))
    if error is not None:
        return error
    assert result is not None
    data, parse_error = _parse_json(result, "govbr-conecta")
    if parse_error is not None:
        return parse_error
    return _ok("govbr-conecta", api=entrada["nome"], url=url, dados=data)
