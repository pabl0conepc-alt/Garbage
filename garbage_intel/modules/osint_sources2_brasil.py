"""Senado Federal — dados abertos legislativos e administrativos (área 19.17).

Conectores para a API de dados abertos do Senado Federal: senadores,
matérias, votações, discursos, comissões e gastos da CEAP (Cota para o
Exercício da Atividade Parlamentar). Duas bases, ambas gratuitas e sem
chave:

- Legislativa: ``https://legis.senado.leg.br/dadosabertos`` — basta
  acrescentar o sufixo ``.json`` ao caminho para receber JSON em vez do
  XML original.
- Administrativa: ``https://adm.senado.gov.br/adm-dadosabertos`` — CEAP,
  auxílio-moradia e escritórios, em ``/api/v1/...``.

Rotas confirmadas em 2026-12-07 na documentação oficial (Swagger do
Senado) e em referências secundárias que testaram as chamadas ao vivo:
``/senador/lista/atual.json``, ``/senador/{codigo}.json``,
``/senador/{codigo}/mandatos|comissoes|autorias|discursos|votacoes.json``,
``/materia/pesquisa/lista.json``, ``/materia/{sigla}/{numero}/{ano}.json``,
``/materia/{codigo}.json``, ``/materia/situacaoatual|movimentacoes/{codigo}.json``,
``/materia/tramitando.json``, ``/materia/atualizadas.json``,
``/materia/vetos/{ano}.json``, ``/processo``, ``/plenario/lista/votacao``,
``/plenario/votacao/nominal/{ano}.json``,
``/plenario/lista/discursos``, ``/comissao/lista/colegiados.json``,
``/composicao/comissao/{codigo}.json``, ``/comissao/agenda`` e, na API
administrativa, ``/api/v1/senadores/despesas_ceaps/{ano}``,
``/api/v1/senadores/auxilio-moradia`` e ``/api/v1/senadores/escritorios``.

Incerteza anotada: a API legislativa é uma conversão direta de XML, por
isso cada endpoint embrulha a resposta numa raiz de nome próprio, com
chaves em PascalCase, e um único registro colapsa de lista para objeto.
As raízes exatas de alguns endpoints (mandatos, comissões do senador,
autorias, votações do senador, discursos, votações do plenário) não
constam nas fontes consultadas e foram inferidas a partir dos nomes de
embrulho documentados (``MandatoParlamentar``, ``MembroComissaoParlamentar``,
``MateriasAutoriaParlamentar``, ``VotacaoParlamentar``,
``DiscursosParlamentar``). A extração é defensiva: tenta os caminhos
conhecidos e, se nenhum casar, procura a primeira lista de registros
dentro da raiz. Se o Senado mudar a forma, a função devolve erro
``ok: False`` em vez de inventar dado.

Limitação LGPD: este módulo só consulta dados abertos já publicados pelo
Senado — atividade parlamentar, proposições, votações, discursos e
gastos da CEAP. São dados públicos de agentes públicos no exercício do
mandato; nada aqui acessa dado pessoal não público, nada burla
autenticação e nada serve para doxxing: o operador é responsável por
usar o resultado dentro da lei (Lei 13.709/2018).
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "senado_senadores_atuais",
    "senado_senador",
    "senado_senadores_legislatura",
    "senado_senador_mandatos",
    "senado_senador_comissoes",
    "senado_senador_autorias",
    "senado_senador_discursos",
    "senado_senador_votacoes",
    "senado_materias_pesquisa",
    "senado_materia",
    "senado_materia_por_sigla",
    "senado_materia_situacao",
    "senado_materia_movimentacoes",
    "senado_materias_tramitando",
    "senado_materias_atualizadas",
    "senado_vetos",
    "senado_processos",
    "senado_votacoes_plenario",
    "senado_votacao_nominal",
    "senado_discursos_plenario",
    "senado_comissoes",
    "senado_composicao_comissao",
    "senado_comissao_agenda",
    "senado_ceap",
    "senado_auxilio_moradia",
    "senado_escritorios",
]

# ---------------------------------------------------------------------------
# Catálogo de fontes
# ---------------------------------------------------------------------------

SOURCES: dict[str, dict] = {
    "senado": {
        "nome": "Senado Federal (dados abertos legislativos)",
        "url": "https://legis.senado.leg.br/dadosabertos",
        "needs_key": False,
        "free_tier": "Gratuito, sem chave. JSON com sufixo .json.",
        "functions": [
            "senado_senadores_atuais",
            "senado_senador",
            "senado_senadores_legislatura",
            "senado_senador_mandatos",
            "senado_senador_comissoes",
            "senado_senador_autorias",
            "senado_senador_discursos",
            "senado_senador_votacoes",
            "senado_materias_pesquisa",
            "senado_materia",
            "senado_materia_por_sigla",
            "senado_materia_situacao",
            "senado_materia_movimentacoes",
            "senado_materias_tramitando",
            "senado_materias_atualizadas",
            "senado_vetos",
            "senado_processos",
            "senado_votacoes_plenario",
            "senado_votacao_nominal",
            "senado_discursos_plenario",
            "senado_comissoes",
            "senado_composicao_comissao",
            "senado_comissao_agenda",
        ],
    },
    "senado-adm": {
        "nome": "Senado Federal (dados abertos administrativos)",
        "url": "https://adm.senado.gov.br/adm-dadosabertos",
        "needs_key": False,
        "free_tier": "Gratuito, sem chave.",
        "functions": [
            "senado_ceap",
            "senado_auxilio_moradia",
            "senado_escritorios",
        ],
    },
}

NOT_LINKED: dict[str, str] = {
    "e-cidadania": (
        "Portal de participação cidadã do Senado sem API pública de dados "
        "abertos documentada; só páginas web."
    ),
    "votacoes-em-comissao": (
        "A documentação cita votações em comissão na API legislativa, mas a "
        "rota exata não foi confirmada nas fontes consultadas; verificar no "
        "Swagger oficial antes de ligar."
    ),
    "emendas-orcamentarias": (
        "A documentação cita emendas orçamentárias na API, mas a rota exata "
        "não foi confirmada nas fontes consultadas; verificar no Swagger "
        "oficial antes de ligar."
    ),
}

# ---------------------------------------------------------------------------
# Infraestrutura interna
# ---------------------------------------------------------------------------

LEGIS_HOST = "legis.senado.leg.br"
LEGIS_BASE = f"https://{LEGIS_HOST}/dadosabertos"
ADM_HOST = "adm.senado.gov.br"
ADM_BASE = f"https://{ADM_HOST}/adm-dadosabertos/api/v1"

_ANO_RE = re.compile(r"^\d{4}$")
_SIGLA_MATERIA_RE = re.compile(r"^[A-Za-z]{1,10}$")
_TRAMITANDO_RE = re.compile(r"^[SNsn]$")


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
    timeout: float | None = None,
) -> tuple[FetchResult | None, dict[str, Any] | None]:
    """Uma requisição GET via FETCH; erro remoto vira envelope, não exceção.

    Devolve ``(resultado, None)`` no sucesso ou ``(None, envelope)`` na
    falha (rede, HTTP 4xx/5xx, 429 com Retry-After registrado).
    """
    options: dict[str, Any] = {
        "headers": headers or {"Accept": "application/json"},
        "allowed_hosts": allowed_hosts,
    }
    if timeout is not None:
        options["timeout"] = timeout
    try:
        result = FETCH(url, **options)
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
    url: str,
    source: str,
    allowed_hosts: tuple[str, ...],
    headers: dict[str, str] | None = None,
    timeout: float | None = None,
) -> tuple[Any, dict[str, Any] | None]:
    """GET + JSON em um passo; devolve ``(dados, None)`` ou ``(None, erro)``."""
    result, error = _get(url, source, allowed_hosts, headers=headers, timeout=timeout)
    if error is not None:
        return None, error
    assert result is not None
    return _parse_json(result, source)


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


def _ano_valido(ano: str | int) -> int:
    """Valida um ano (4 dígitos, entre 1900 e 2100)."""
    texto = str(ano).strip()
    if not _ANO_RE.fullmatch(texto):
        raise ValidationError("ano inválido: esperado 4 dígitos")
    valor = int(texto)
    if not 1900 <= valor <= 2100:
        raise ValidationError("ano inválido: fora do intervalo 1900-2100")
    return valor


def _legislatura_valida(valor: str | int) -> int:
    """Valida um número de legislatura (1..100)."""
    numero = _id_positivo(valor, "legislatura")
    if numero > 100:
        raise ValidationError("legislatura inválida: esperado número entre 1 e 100")
    return numero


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
    try:
        parsed = datetime.strptime(texto, "%d/%m/%Y")
    except ValueError:
        raise ValidationError("data inválida: esperado dd/mm/aaaa") from None
    return parsed.strftime("%Y%m%d")


def _periodo(data_inicio: str, data_fim: str, maximo_dias: int = 366) -> tuple[str, str]:
    """Valida um período (dd/mm/aaaa) e devolve (início, fim) em aaaammdd.

    O Senado recomenda consultar no máximo um ano civil por vez: faixas
    maiores podem falhar ou estourar o tempo no servidor.
    """
    inicio = _data_compacta(data_inicio)
    fim = _data_compacta(data_fim)
    data_ini = datetime.strptime(inicio, "%Y%m%d")
    data_fim = datetime.strptime(fim, "%Y%m%d")
    if data_ini > data_fim:
        raise ValidationError("data_inicio posterior a data_fim")
    if (data_fim - data_ini).days > maximo_dias:
        raise ValidationError(f"período maior que {maximo_dias} dias; divida em faixas de até um ano")
    return inicio, fim


def _sigla_materia(sigla: str) -> str:
    """Valida uma sigla de matéria (PL, PEC, PLS...) e devolve em maiúsculas."""
    if not isinstance(sigla, str) or not _SIGLA_MATERIA_RE.fullmatch(sigla.strip()):
        raise ValidationError("sigla inválida: esperado 1 a 10 letras (ex.: PL, PEC, PLS)")
    return sigla.strip().upper()


def _texto_busca(valor: str, nome: str = "termo") -> str:
    """Valida um termo de busca não vazio (máx. 200 caracteres)."""
    if not isinstance(valor, str) or not valor.strip():
        raise ValidationError(f"{nome} vazio")
    if len(valor.strip()) > 200:
        raise ValidationError(f"{nome} muito longo (máx. 200 caracteres)")
    return valor.strip()


def _num_dias(valor: int) -> int:
    """Valida um número de dias (1..365)."""
    if isinstance(valor, bool) or not isinstance(valor, int) or not 1 <= valor <= 365:
        raise ValidationError("num_dias inválido: esperado inteiro entre 1 e 365")
    return valor


# ---------------------------------------------------------------------------
# Extração defensiva das respostas XML->JSON do Senado
# ---------------------------------------------------------------------------

def _como_lista(valor: Any) -> list[dict[str, Any]]:
    """Normaliza um valor em lista de dicts (um objeto vira lista de um)."""
    if valor is None:
        return []
    if isinstance(valor, list):
        return [item for item in valor if isinstance(item, dict)]
    if isinstance(valor, dict):
        return [valor]
    return []


def _caminhar(data: Any, caminho: tuple[str, ...]) -> Any:
    """Percorre chaves aninhadas de dicts; None se o caminho não existir."""
    atual = data
    for chave in caminho:
        if not isinstance(atual, dict):
            return None
        atual = atual.get(chave)
        if atual is None:
            return None
    return atual


def _primeira_lista(data: Any, profundidade: int = 0) -> list[dict[str, Any]]:
    """Primeira lista de dicts encontrada dentro de ``data`` (busca rasa).

    Último recurso para raízes cujo nome exato não foi confirmado: a API
    embrulha cada resposta numa raiz de nome próprio, então a lista de
    registros costuma ser o único valor em forma de lista.
    """
    if isinstance(data, list):
        return _como_lista(data)
    if not isinstance(data, dict) or profundidade > 3:
        return []
    for valor in data.values():
        if isinstance(valor, list) and valor and all(isinstance(item, dict) for item in valor):
            return [item for item in valor if isinstance(item, dict)]
    for valor in data.values():
        if isinstance(valor, dict):
            achado = _primeira_lista(valor, profundidade + 1)
            if achado:
                return achado
    return []


def _extrair_lista(data: Any, *caminhos: tuple[str, ...]) -> list[dict[str, Any]]:
    """Extrai a lista de registros tentando cada caminho; senão, busca rasa.

    Cada caminho é uma tupla de chaves a partir da raiz (a raiz de nome
    próprio não precisa ser incluída: se ``data`` for um dict de uma só
    chave, ela é desembrulhada antes de tentar os caminhos).
    """
    if isinstance(data, dict) and len(data) == 1:
        data = next(iter(data.values()))
    for caminho in caminhos:
        valor = _caminhar(data, caminho)
        if valor is not None:
            lista = _como_lista(valor)
            if lista:
                return lista
    return _primeira_lista(data)


def _extrair_dict(data: Any, *caminhos: tuple[str, ...]) -> dict[str, Any] | None:
    """Extrai um registro único tentando cada caminho; None se não achar."""
    if isinstance(data, dict) and len(data) == 1:
        data = next(iter(data.values()))
    for caminho in caminhos:
        valor = _caminhar(data, caminho)
        if isinstance(valor, dict):
            return valor
    if isinstance(data, dict):
        return data
    return None


def _texto(valor: Any) -> str:
    """Converte um valor de campo em texto limpo (sem espaços extras)."""
    if valor is None:
        return ""
    if isinstance(valor, str):
        return valor.strip()
    return str(valor).strip()


def _numero(valor: Any) -> float | None:
    """Converte um valor monetário/numérico (str ou número) em float."""
    if valor is None or isinstance(valor, bool):
        return None
    if isinstance(valor, (int, float)):
        return float(valor)
    if isinstance(valor, str):
        texto = valor.strip()
        if "," in texto:
            # Formato brasileiro: ponto é milhar, vírgula é decimal.
            texto = texto.replace(".", "").replace(",", ".")
        try:
            return float(texto)
        except ValueError:
            return None
    return None


def _identificacao(item: dict[str, Any]) -> dict[str, Any]:
    """Bloco IdentificacaoParlamentar de um senador, normalizado."""
    ident = item.get("IdentificacaoParlamentar")
    if not isinstance(ident, dict):
        ident = item
    return {
        "codigo": _texto(ident.get("CodigoParlamentar")),
        "nome": _texto(ident.get("NomeParlamentar")),
        "nome_completo": _texto(ident.get("NomeCompletoParlamentar")),
        "partido": _texto(ident.get("SiglaPartidoParlamentar")),
        "uf": _texto(ident.get("UfParlamentar")),
        "email": _texto(ident.get("EmailParlamentar")),
        "url_foto": _texto(ident.get("UrlFotoParlamentar")),
        "url_pagina": _texto(ident.get("UrlPaginaParlamentar")),
    }


def _materia_resumo(item: dict[str, Any]) -> dict[str, Any]:
    """Resumo de uma matéria, lendo o bloco IdentificacaoMateria se houver."""
    ident = item.get("IdentificacaoMateria")
    if not isinstance(ident, dict):
        ident = item
    situacao = item.get("SituacaoAtual")
    situacao_texto = ""
    if isinstance(situacao, dict):
        situacao_texto = _texto(situacao.get("DescricaoSituacao")) or _texto(
            (situacao.get("Descricao") if isinstance(situacao.get("Descricao"), str) else "")
        )
    return {
        "codigo": _texto(ident.get("CodigoMateria")) or _texto(item.get("CodigoMateria")),
        "sigla": _texto(ident.get("SiglaSubtipoMateria")),
        "numero": _texto(ident.get("NumeroMateria")),
        "ano": _texto(ident.get("AnoMateria")),
        "descricao": _texto(ident.get("DescricaoIdentificacaoMateria")),
        "ementa": _texto(item.get("EmentaMateria")),
        "situacao": situacao_texto,
    }


# ---------------------------------------------------------------------------
# Senadores
# ---------------------------------------------------------------------------

def senado_senadores_atuais() -> dict[str, Any]:
    """Senadores em exercício (81 cadeiras), com partido, UF e contato.

    Fonte: ``GET /senador/lista/atual.json``. A resposta vem embrulhada
    em ``ListaParlamentarEmExercicio.Parlamentares.Parlamentar``.
    """
    data, error = _fetch_json(f"{LEGIS_BASE}/senador/lista/atual.json", "senado", (LEGIS_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Parlamentares", "Parlamentar"), ("Parlamentar",))
    senadores = [_identificacao(item) for item in registros]
    return _ok("senado", senadores=senadores, total=len(senadores))


def senado_senador(codigo: int) -> dict[str, Any]:
    """Detalhes de um senador pelo CodigoParlamentar (número inteiro).

    Fonte: ``GET /senador/{codigo}.json``. Devolve identificação,
    filiação atual e mandato atual quando presentes.
    """
    codigo_parlamentar = _id_positivo(codigo, "codigo")
    data, error = _fetch_json(f"{LEGIS_BASE}/senador/{codigo_parlamentar}.json", "senado", (LEGIS_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    parlamentar = _extrair_dict(data, ("Parlamentar",))
    if parlamentar is None:
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    ident = _identificacao(parlamentar)
    filiacao = parlamentar.get("FiliacaoAtual")
    filiacao = filiacao if isinstance(filiacao, dict) else {}
    mandato = parlamentar.get("MandatoAtual")
    mandato = mandato if isinstance(mandato, dict) else {}
    primeira = mandato.get("PrimeiraLegislaturaDoMandato")
    segunda = mandato.get("SegundaLegislaturaDoMandato")
    return _ok(
        "senado",
        **ident,
        sexo=_texto(parlamentar.get("SexoParlamentar")),
        partido_filiacao=_texto(filiacao.get("SiglaPartido")),
        primeira_legislatura=_texto(
            primeira.get("NumeroLegislatura") if isinstance(primeira, dict) else ""
        ),
        segunda_legislatura=_texto(
            segunda.get("NumeroLegislatura") if isinstance(segunda, dict) else ""
        ),
    )


def senado_senadores_legislatura(legislatura: str | int) -> dict[str, Any]:
    """Senadores que exerceram o mandato numa legislatura (ex.: 57).

    Fonte: ``GET /senador/lista/legislatura/{n}/{n}.json?exercicio=S``.
    """
    numero = _legislatura_valida(legislatura)
    data, error = _fetch_json(
        f"{LEGIS_BASE}/senador/lista/legislatura/{numero}/{numero}.json?exercicio=S",
        "senado",
        (LEGIS_HOST,),
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Parlamentares", "Parlamentar"), ("Parlamentar",))
    senadores = [_identificacao(item) for item in registros]
    return _ok("senado", legislatura=numero, senadores=senadores, total=len(senadores))


def senado_senador_mandatos(codigo: int) -> dict[str, Any]:
    """Mandatos de um senador pelo CodigoParlamentar.

    Fonte: ``GET /senador/{codigo}/mandatos.json`` (raiz
    ``MandatoParlamentar`` segundo a documentação; o nome exato da raiz
    não foi confirmado nas fontes consultadas).
    """
    codigo_parlamentar = _id_positivo(codigo, "codigo")
    data, error = _fetch_json(
        f"{LEGIS_BASE}/senador/{codigo_parlamentar}/mandatos.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Mandato",), ("Mandatos", "Mandato"))
    mandatos = [
        {
            "codigo": _texto(item.get("CodigoMandato")),
            "primeira_legislatura": _texto(
                (item.get("PrimeiraLegislaturaDoMandato") or {}).get("NumeroLegislatura")
                if isinstance(item.get("PrimeiraLegislaturaDoMandato"), dict)
                else ""
            ),
            "segunda_legislatura": _texto(
                (item.get("SegundaLegislaturaDoMandato") or {}).get("NumeroLegislatura")
                if isinstance(item.get("SegundaLegislaturaDoMandato"), dict)
                else ""
            ),
            "descricao_participacao": _texto(item.get("DescricaoParticipacao")),
        }
        for item in registros
    ]
    return _ok("senado", codigo=codigo_parlamentar, mandatos=mandatos, total=len(mandatos))


def senado_senador_comissoes(codigo: int) -> dict[str, Any]:
    """Comissões de que um senador é membro, pelo CodigoParlamentar.

    Fonte: ``GET /senador/{codigo}/comissoes.json`` (raiz
    ``MembroComissaoParlamentar`` segundo a documentação; o nome exato
    da raiz não foi confirmado nas fontes consultadas).
    """
    codigo_parlamentar = _id_positivo(codigo, "codigo")
    data, error = _fetch_json(
        f"{LEGIS_BASE}/senador/{codigo_parlamentar}/comissoes.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("MembroComissao",), ("MembroComissoes", "MembroComissao"))
    comissoes = [
        {
            "codigo_comissao": _texto(item.get("CodigoComissao")),
            "nome_comissao": _texto(item.get("NomeComissao")) or _texto(item.get("NomeColegiado")),
            "sigla_comissao": _texto(item.get("SiglaComissao")),
            "cargo": _texto(item.get("DescricaoCargo")) or _texto(item.get("Cargo")),
            "data_inicio": _texto(item.get("DataInicio")),
            "data_fim": _texto(item.get("DataFim")),
        }
        for item in registros
    ]
    return _ok("senado", codigo=codigo_parlamentar, comissoes=comissoes, total=len(comissoes))


def senado_senador_autorias(codigo: int) -> dict[str, Any]:
    """Matérias de autoria de um senador, pelo CodigoParlamentar.

    Fonte: ``GET /senador/{codigo}/autorias.json`` (raiz
    ``MateriasAutoriaParlamentar`` segundo a documentação; o nome exato
    da raiz não foi confirmado nas fontes consultadas).
    """
    codigo_parlamentar = _id_positivo(codigo, "codigo")
    data, error = _fetch_json(
        f"{LEGIS_BASE}/senador/{codigo_parlamentar}/autorias.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Materia",), ("Materias", "Materia"))
    materias = [_materia_resumo(item) for item in registros]
    return _ok("senado", codigo=codigo_parlamentar, materias=materias, total=len(materias))


def senado_senador_discursos(codigo: int, data_inicio: str, data_fim: str) -> dict[str, Any]:
    """Discursos de um senador num período (dd/mm/aaaa), até um ano.

    Fonte: ``GET /senador/{codigo}/discursos.json?dataInicio=AAAAMMDD``
    ``&dataFim=AAAAMMDD`` (a documentação de endpoints usa
    ``dataInicio``/``dataFim``; outra referência cita ``dataIni``/
    ``dataFim`` — se o Senado recusar, tente a variante curta).
    """
    codigo_parlamentar = _id_positivo(codigo, "codigo")
    inicio, fim = _periodo(data_inicio, data_fim)
    data, error = _fetch_json(
        f"{LEGIS_BASE}/senador/{codigo_parlamentar}/discursos.json?dataInicio={inicio}&dataFim={fim}",
        "senado",
        (LEGIS_HOST,),
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Discurso",), ("Discursos", "Discurso"))
    discursos = [
        {
            "data": _texto(item.get("DataDiscurso")),
            "tipo": _texto(item.get("TipoDiscurso")),
            "resumo": _texto(item.get("ResumoDiscurso")) or _texto(item.get("TextoDiscurso"))[:500],
        }
        for item in registros
    ]
    return _ok(
        "senado",
        codigo=codigo_parlamentar,
        data_inicio=inicio,
        data_fim=fim,
        discursos=discursos,
        total=len(discursos),
    )


def senado_senador_votacoes(codigo: int) -> dict[str, Any]:
    """Histórico de votações de um senador, pelo CodigoParlamentar.

    Fonte: ``GET /senador/{codigo}/votacoes.json`` (raiz
    ``VotacaoParlamentar`` segundo a documentação; o nome exato da raiz
    não foi confirmado nas fontes consultadas).
    """
    codigo_parlamentar = _id_positivo(codigo, "codigo")
    data, error = _fetch_json(
        f"{LEGIS_BASE}/senador/{codigo_parlamentar}/votacoes.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Votacao",), ("Votacoes", "Votacao"))
    votacoes = [
        {
            "data": _texto(item.get("DataSessao")) or _texto(item.get("DataVotacao")),
            "materia": _materia_resumo(item.get("Materia") or item)
            if isinstance(item.get("Materia"), dict)
            else _materia_resumo(item),
            "voto": _texto(item.get("Voto")) or _texto(item.get("SiglaVoto")) or _texto(item.get("DescricaoVoto")),
            "descricao": _texto(item.get("DescricaoVotacao")),
        }
        for item in registros
    ]
    return _ok("senado", codigo=codigo_parlamentar, votacoes=votacoes, total=len(votacoes))


# ---------------------------------------------------------------------------
# Matérias
# ---------------------------------------------------------------------------

def senado_materias_pesquisa(
    sigla: str | None = None,
    numero: str | int | None = None,
    ano: str | int | None = None,
    assunto: str | None = None,
    tramitando: str | None = None,
) -> dict[str, Any]:
    """Busca matérias (PL, PEC, PLS...) com filtros opcionais.

    Fonte: ``GET /materia/pesquisa/lista.json``. O parâmetro ``autor``
    existe na API, mas a documentação avisa que ele não é confiável —
    para buscar por autor, use ``senado_processos``.
    """
    params: dict[str, Any] = {}
    if sigla is not None:
        params["sigla"] = _sigla_materia(sigla)
    if numero is not None:
        params["numero"] = _id_positivo(numero, "numero")
    if ano is not None:
        params["ano"] = _ano_valido(ano)
    if assunto is not None:
        params["assunto"] = _texto_busca(assunto, "assunto")
    if tramitando is not None:
        if not isinstance(tramitando, str) or not _TRAMITANDO_RE.fullmatch(tramitando.strip()):
            raise ValidationError("tramitando inválido: use S ou N")
        params["tramitando"] = tramitando.strip().upper()
    query = urlencode(params)
    url = f"{LEGIS_BASE}/materia/pesquisa/lista.json" + (f"?{query}" if query else "")
    data, error = _fetch_json(url, "senado", (LEGIS_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Materia",), ("Materias", "Materia"))
    materias = [_materia_resumo(item) for item in registros]
    return _ok("senado", materias=materias, total=len(materias), filtros=params)


def senado_materia(codigo: int) -> dict[str, Any]:
    """Detalhes de uma matéria pelo CodigoMateria (número inteiro).

    Fonte: ``GET /materia/{codigo}.json``.
    """
    codigo_materia = _id_positivo(codigo, "codigo")
    data, error = _fetch_json(f"{LEGIS_BASE}/materia/{codigo_materia}.json", "senado", (LEGIS_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    materia = _extrair_dict(data, ("Materia",))
    if materia is None:
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    resumo = _materia_resumo(materia)
    return _ok("senado", **resumo)


def senado_materia_por_sigla(sigla: str, numero: str | int, ano: str | int) -> dict[str, Any]:
    """Uma matéria por sigla, número e ano (ex.: PL 1234 2024).

    Fonte: ``GET /materia/{sigla}/{numero}/{ano}.json``.
    """
    sigla_valor = _sigla_materia(sigla)
    numero_valor = _id_positivo(numero, "numero")
    ano_valor = _ano_valido(ano)
    data, error = _fetch_json(
        f"{LEGIS_BASE}/materia/{sigla_valor}/{numero_valor}/{ano_valor}.json",
        "senado",
        (LEGIS_HOST,),
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    materia = _extrair_dict(data, ("Materia",))
    if materia is None:
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    return _ok("senado", **_materia_resumo(materia))


def senado_materia_situacao(codigo: int) -> dict[str, Any]:
    """Situação atual de uma matéria pelo CodigoMateria.

    Fonte: ``GET /materia/situacaoatual/{codigo}.json``.
    """
    codigo_materia = _id_positivo(codigo, "codigo")
    data, error = _fetch_json(
        f"{LEGIS_BASE}/materia/situacaoatual/{codigo_materia}.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    situacao = _extrair_dict(data, ("SituacaoAtual",), ("Situacao",))
    if situacao is None:
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    return _ok(
        "senado",
        codigo=codigo_materia,
        situacao=_texto(situacao.get("DescricaoSituacao")) or _texto(situacao.get("Descricao")),
        orgao=_texto(situacao.get("SiglaOrgao")) or _texto(situacao.get("NomeOrgao")),
        data=_texto(situacao.get("DataSituacao")),
    )


def senado_materia_movimentacoes(codigo: int) -> dict[str, Any]:
    """Tramitação (movimentações) de uma matéria pelo CodigoMateria.

    Fonte: ``GET /materia/movimentacoes/{codigo}.json``.
    """
    codigo_materia = _id_positivo(codigo, "codigo")
    data, error = _fetch_json(
        f"{LEGIS_BASE}/materia/movimentacoes/{codigo_materia}.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Movimentacao",), ("Movimentacoes", "Movimentacao"))
    movimentacoes = [
        {
            "data": _texto(item.get("DataMovimentacao")),
            "descricao": _texto(item.get("DescricaoMovimentacao")),
            "orgao": _texto(item.get("SiglaOrgao")) or _texto(item.get("NomeOrgao")),
            "situacao": _texto(item.get("DescricaoSituacao")),
        }
        for item in registros
    ]
    return _ok("senado", codigo=codigo_materia, movimentacoes=movimentacoes, total=len(movimentacoes))


def senado_materias_tramitando() -> dict[str, Any]:
    """Matérias em tramitação no Senado neste momento.

    Fonte: ``GET /materia/tramitando.json``.
    """
    data, error = _fetch_json(f"{LEGIS_BASE}/materia/tramitando.json", "senado", (LEGIS_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Materia",), ("Materias", "Materia"))
    materias = [_materia_resumo(item) for item in registros]
    return _ok("senado", materias=materias, total=len(materias))


def senado_materias_atualizadas(num_dias: int = 7) -> dict[str, Any]:
    """Matérias atualizadas nos últimos ``num_dias`` (1..365).

    Fonte: ``GET /materia/atualizadas.json?numdias={n}``.
    """
    dias = _num_dias(num_dias)
    data, error = _fetch_json(
        f"{LEGIS_BASE}/materia/atualizadas.json?numdias={dias}", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Materia",), ("Materias", "Materia"))
    materias = [_materia_resumo(item) for item in registros]
    return _ok("senado", num_dias=dias, materias=materias, total=len(materias))


def senado_vetos(ano: str | int) -> dict[str, Any]:
    """Vetos presidenciais de um ano.

    Fonte: ``GET /materia/vetos/{ano}.json``.
    """
    ano_valor = _ano_valido(ano)
    data, error = _fetch_json(f"{LEGIS_BASE}/materia/vetos/{ano_valor}.json", "senado", (LEGIS_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Veto",), ("Vetos", "Veto"), ("Materia",))
    vetos = [
        {
            "codigo": _texto(item.get("CodigoMateria")) or _texto(item.get("CodigoVeto")),
            "sigla": _texto(item.get("SiglaSubtipoMateria")),
            "numero": _texto(item.get("NumeroMateria")),
            "ano": _texto(item.get("AnoMateria")),
            "ementa": _texto(item.get("EmentaMateria")),
            "descricao": _texto(item.get("DescricaoVeto")),
        }
        for item in registros
    ]
    return _ok("senado", ano=ano_valor, vetos=vetos, total=len(vetos))


def senado_processos(
    autor: str | None = None,
    codigo_parlamentar_autor: int | None = None,
    tramitando: str | None = None,
) -> dict[str, Any]:
    """Busca processos legislativos por autor ou código do parlamentar.

    Fonte: ``GET /processo`` (sem sufixo ``.json`` — a busca de processos
    é consultada sem ele, e devolve uma lista JSON de nível superior).
    Use esta função para buscar por autor: o parâmetro ``autor`` de
    ``/materia/pesquisa/lista`` não é confiável, segundo a documentação.
    """
    params: dict[str, Any] = {}
    if autor is not None:
        params["autor"] = _texto_busca(autor, "autor")
    if codigo_parlamentar_autor is not None:
        params["codigoParlamentarAutor"] = _id_positivo(codigo_parlamentar_autor, "codigo_parlamentar_autor")
    if tramitando is not None:
        if not isinstance(tramitando, str) or not _TRAMITANDO_RE.fullmatch(tramitando.strip()):
            raise ValidationError("tramitando inválido: use S ou N")
        params["tramitando"] = tramitando.strip().upper()
    query = urlencode(params)
    url = f"{LEGIS_BASE}/processo" + (f"?{query}" if query else "")
    data, error = _fetch_json(url, "senado", (LEGIS_HOST,))
    if error is not None:
        return error
    if not isinstance(data, (dict, list)):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _como_lista(data) if isinstance(data, list) else _extrair_lista(data)
    processos = [
        {
            "identificacao_processo": _texto(item.get("IdentificacaoProcesso")),
            "codigo_materia": _texto(item.get("CodigoMateria")),
            "sigla": _texto(item.get("SiglaSubtipoMateria")),
            "numero": _texto(item.get("NumeroMateria")),
            "ano": _texto(item.get("AnoMateria")),
            "ementa": _texto(item.get("EmentaMateria")),
            "situacao": _texto(
                (item.get("SituacaoAtual") or {}).get("DescricaoSituacao")
                if isinstance(item.get("SituacaoAtual"), dict)
                else ""
            ),
        }
        for item in registros
    ]
    return _ok("senado", processos=processos, total=len(processos), filtros=params)


# ---------------------------------------------------------------------------
# Votações e discursos do plenário
# ---------------------------------------------------------------------------

def senado_votacoes_plenario(data_inicio: str, data_fim: str) -> dict[str, Any]:
    """Votações do plenário num período (dd/mm/aaaa), até um ano.

    Fonte: ``GET /plenario/lista/votacao/{inicio}/{fim}.json`` com as
    datas em AAAAMMDD.
    """
    inicio, fim = _periodo(data_inicio, data_fim)
    data, error = _fetch_json(
        f"{LEGIS_BASE}/plenario/lista/votacao/{inicio}/{fim}.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Votacao",), ("Votacoes", "Votacao"))
    votacoes = [
        {
            "data": _texto(item.get("DataSessao")) or _texto(item.get("DataVotacao")),
            "sessao": _texto(item.get("DescricaoSessao")) or _texto(item.get("CodigoSessao")),
            "materia": _materia_resumo(item.get("Materia") or item)
            if isinstance(item.get("Materia"), dict)
            else _materia_resumo(item),
            "descricao": _texto(item.get("DescricaoVotacao")),
            "resultado": _texto(item.get("Resultado")) or _texto(item.get("DescricaoResultado")),
        }
        for item in registros
    ]
    return _ok(
        "senado",
        data_inicio=inicio,
        data_fim=fim,
        votacoes=votacoes,
        total=len(votacoes),
    )


def senado_votacao_nominal(ano: str | int) -> dict[str, Any]:
    """Votações nominais do plenário de um ano (voto de cada senador).

    Fonte: ``GET /plenario/votacao/nominal/{ano}.json``.
    """
    ano_valor = _ano_valido(ano)
    data, error = _fetch_json(
        f"{LEGIS_BASE}/plenario/votacao/nominal/{ano_valor}.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Votacao",), ("Votacoes", "Votacao"))
    votacoes = [
        {
            "data": _texto(item.get("DataSessao")) or _texto(item.get("DataVotacao")),
            "senador": _texto(item.get("NomeParlamentar"))
            or _texto((item.get("IdentificacaoParlamentar") or {}).get("NomeParlamentar"))
            if isinstance(item.get("IdentificacaoParlamentar"), dict)
            else _texto(item.get("NomeParlamentar")),
            "voto": _texto(item.get("Voto")) or _texto(item.get("SiglaVoto")) or _texto(item.get("DescricaoVoto")),
            "materia": _materia_resumo(item.get("Materia") or item)
            if isinstance(item.get("Materia"), dict)
            else _materia_resumo(item),
        }
        for item in registros
    ]
    return _ok("senado", ano=ano_valor, votacoes=votacoes, total=len(votacoes))


def senado_discursos_plenario(data_inicio: str, data_fim: str) -> dict[str, Any]:
    """Discursos do plenário num período (dd/mm/aaaa), até um ano.

    Fonte: ``GET /plenario/lista/discursos/{inicio}/{fim}.json`` com as
    datas em AAAAMMDD.
    """
    inicio, fim = _periodo(data_inicio, data_fim)
    data, error = _fetch_json(
        f"{LEGIS_BASE}/plenario/lista/discursos/{inicio}/{fim}.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Discurso",), ("Discursos", "Discurso"))
    discursos = [
        {
            "data": _texto(item.get("DataDiscurso")),
            "senador": _texto(item.get("NomeParlamentar"))
            or _texto((item.get("IdentificacaoParlamentar") or {}).get("NomeParlamentar"))
            if isinstance(item.get("IdentificacaoParlamentar"), dict)
            else _texto(item.get("NomeParlamentar")),
            "tipo": _texto(item.get("TipoDiscurso")),
            "resumo": _texto(item.get("ResumoDiscurso")) or _texto(item.get("TextoDiscurso"))[:500],
        }
        for item in registros
    ]
    return _ok(
        "senado",
        data_inicio=inicio,
        data_fim=fim,
        discursos=discursos,
        total=len(discursos),
    )


# ---------------------------------------------------------------------------
# Comissões
# ---------------------------------------------------------------------------

def senado_comissoes() -> dict[str, Any]:
    """Lista de comissões e colegiados do Senado.

    Fonte: ``GET /comissao/lista/colegiados.json``.
    """
    data, error = _fetch_json(f"{LEGIS_BASE}/comissao/lista/colegiados.json", "senado", (LEGIS_HOST,))
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Colegiado",), ("Colegiados", "Colegiado"), ("Comissao",))
    comissoes = [
        {
            "codigo": _texto(item.get("CodigoColegiado")) or _texto(item.get("CodigoComissao")),
            "nome": _texto(item.get("NomeColegiado")) or _texto(item.get("NomeComissao")),
            "sigla": _texto(item.get("SiglaColegiado")) or _texto(item.get("SiglaComissao")),
            "tipo": _texto(item.get("TipoColegiado")) or _texto(item.get("DescricaoTipoColegiado")),
        }
        for item in registros
    ]
    return _ok("senado", comissoes=comissoes, total=len(comissoes))


def senado_composicao_comissao(codigo: int) -> dict[str, Any]:
    """Composição (membros) de uma comissão pelo código do colegiado.

    Fonte: ``GET /composicao/comissao/{codigo}.json``.
    """
    codigo_colegiado = _id_positivo(codigo, "codigo")
    data, error = _fetch_json(
        f"{LEGIS_BASE}/composicao/comissao/{codigo_colegiado}.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Membro",), ("Membros", "Membro"), ("Parlamentar",))
    membros = [
        {
            "nome": _texto(item.get("NomeParlamentar"))
            or _texto((item.get("IdentificacaoParlamentar") or {}).get("NomeParlamentar"))
            if isinstance(item.get("IdentificacaoParlamentar"), dict)
            else _texto(item.get("NomeParlamentar")),
            "codigo": _texto(item.get("CodigoParlamentar"))
            or _texto((item.get("IdentificacaoParlamentar") or {}).get("CodigoParlamentar"))
            if isinstance(item.get("IdentificacaoParlamentar"), dict)
            else _texto(item.get("CodigoParlamentar")),
            "partido": _texto(item.get("SiglaPartidoParlamentar"))
            or _texto((item.get("IdentificacaoParlamentar") or {}).get("SiglaPartidoParlamentar"))
            if isinstance(item.get("IdentificacaoParlamentar"), dict)
            else _texto(item.get("SiglaPartidoParlamentar")),
            "cargo": _texto(item.get("DescricaoCargo")) or _texto(item.get("Cargo")),
            "titular": _texto(item.get("DescricaoParticipacao")),
        }
        for item in registros
    ]
    return _ok("senado", codigo=codigo_colegiado, membros=membros, total=len(membros))


def senado_comissao_agenda(data_inicio: str, data_fim: str) -> dict[str, Any]:
    """Agenda de reuniões das comissões num período (dd/mm/aaaa), até um ano.

    Fonte: ``GET /comissao/agenda/{inicio}/{fim}.json`` com as datas em
    AAAAMMDD.
    """
    inicio, fim = _periodo(data_inicio, data_fim)
    data, error = _fetch_json(
        f"{LEGIS_BASE}/comissao/agenda/{inicio}/{fim}.json", "senado", (LEGIS_HOST,)
    )
    if error is not None:
        return error
    if not isinstance(data, dict):
        return _fail("senado", "o Senado devolveu uma resposta inesperada")
    registros = _extrair_lista(data, ("Reuniao",), ("Reunioes", "Reuniao"), ("Agenda",))
    reunioes = [
        {
            "data": _texto(item.get("DataReuniao")) or _texto(item.get("Data")),
            "comissao": _texto(item.get("NomeColegiado")) or _texto(item.get("NomeComissao")),
            "sigla_comissao": _texto(item.get("SiglaColegiado")) or _texto(item.get("SiglaComissao")),
            "descricao": _texto(item.get("DescricaoReuniao")) or _texto(item.get("TituloReuniao")),
            "local": _texto(item.get("LocalReuniao")),
        }
        for item in registros
    ]
    return _ok(
        "senado",
        data_inicio=inicio,
        data_fim=fim,
        reunioes=reunioes,
        total=len(reunioes),
    )


# ---------------------------------------------------------------------------
# API administrativa — CEAP e transparência
# ---------------------------------------------------------------------------

def _adm_lista(data: Any) -> list[dict[str, Any]] | None:
    """Lista de registros da API administrativa: lista crua ou ``data``.

    A documentação avisa que os endpoints administrativos devolvem uma
    lista crua ou um envelope ``{"data": [...]}``; qualquer outra forma
    de sucesso é erro — nunca vira lista vazia silenciosa.
    """
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict) and isinstance(data.get("data"), list):
        return [item for item in data["data"] if isinstance(item, dict)]
    return None


def senado_ceap(ano: str | int, codigo_senador: int | None = None) -> dict[str, Any]:
    """Gastos da CEAP (Cota para o Exercício da Atividade Parlamentar).

    Fonte: ``GET /api/v1/senadores/despesas_ceaps/{ano}`` na API
    administrativa. O valor reembolsado é ``valorReembolsado`` (não
    ``valor``). Com ``codigo_senador``, filtra localmente pelo
    ``codSenador`` — a API não documenta filtro por senador na URL.
    Devolve as despesas, a soma reembolsada e o total de registros.
    """
    ano_valor = _ano_valido(ano)
    codigo = _id_positivo(codigo_senador, "codigo_senador") if codigo_senador is not None else None
    data, error = _fetch_json(
        f"{ADM_BASE}/senadores/despesas_ceaps/{ano_valor}",
        "senado-adm",
        (ADM_HOST,),
        timeout=60.0,
    )
    if error is not None:
        return error
    registros = _adm_lista(data)
    if registros is None:
        return _fail("senado-adm", "a API administrativa do Senado devolveu uma resposta inesperada")
    despesas = []
    total = 0.0
    for item in registros:
        valor = _numero(item.get("valorReembolsado"))
        codigo_item = _texto(item.get("codSenador"))
        if codigo is not None and codigo_item not in ("", str(codigo)):
            continue
        if valor is not None:
            total += valor
        despesas.append(
            {
                "codigo_senador": codigo_item,
                "senador": _texto(item.get("nomeSenador")),
                "tipo_despesa": _texto(item.get("tipoDespesa")),
                "fornecedor": _texto(item.get("fornecedor")),
                "cnpj_cpf_fornecedor": _texto(item.get("cnpjCpfFornecedor")),
                "data": _texto(item.get("dataEmissao")) or _texto(item.get("data")),
                "valor_reembolsado": valor,
            }
        )
    return _ok(
        "senado-adm",
        ano=ano_valor,
        codigo_senador=codigo,
        despesas=despesas,
        total=len(despesas),
        total_reembolsado=round(total, 2),
    )


def senado_auxilio_moradia() -> dict[str, Any]:
    """Auxílio-moradia pago a senadores (API administrativa).

    Fonte: ``GET /api/v1/senadores/auxilio-moradia``. O formato dos
    registros varia conforme a versão da API; os registros são devolvidos
    como recebidos, com o nome do senador normalizado quando presente.
    """
    data, error = _fetch_json(
        f"{ADM_BASE}/senadores/auxilio-moradia", "senado-adm", (ADM_HOST,), timeout=60.0
    )
    if error is not None:
        return error
    registros = _adm_lista(data)
    if registros is None:
        return _fail("senado-adm", "a API administrativa do Senado devolveu uma resposta inesperada")
    auxilios = [
        {
            "senador": _texto(item.get("nomeSenador")) or _texto(item.get("nome")),
            "valor": _numero(item.get("valorAuxilioMoradia"))
            if item.get("valorAuxilioMoradia") is not None
            else _numero(item.get("valor")),
            "mes": _texto(item.get("mes")),
            "ano": _texto(item.get("ano")),
            "registro": item,
        }
        for item in registros
    ]
    return _ok("senado-adm", auxilios=auxilios, total=len(auxilios))


def senado_escritorios() -> dict[str, Any]:
    """Escritórios de apoio parlamentar dos senadores (API administrativa).

    Fonte: ``GET /api/v1/senadores/escritorios``. O formato dos registros
    varia conforme a versão da API; os registros são devolvidos como
    recebidos, com senador, endereço e UF normalizados quando presentes.
    """
    data, error = _fetch_json(
        f"{ADM_BASE}/senadores/escritorios", "senado-adm", (ADM_HOST,), timeout=60.0
    )
    if error is not None:
        return error
    registros = _adm_lista(data)
    if registros is None:
        return _fail("senado-adm", "a API administrativa do Senado devolveu uma resposta inesperada")
    escritorios = [
        {
            "senador": _texto(item.get("nomeSenador")) or _texto(item.get("nome")),
            "endereco": _texto(item.get("endereco")) or _texto(item.get("logradouro")),
            "cidade": _texto(item.get("cidade")) or _texto(item.get("municipio")),
            "uf": _texto(item.get("uf")),
            "registro": item,
        }
        for item in registros
    ]
    return _ok("senado-adm", escritorios=escritorios, total=len(escritorios))
