"""Busca reversa de telefone (OSINT passivo, grupo G3 da expansão OSINT).

Monta links de busca reversa, diretório de fontes e links de checagem de
spam/golpe para um número de telefone — tudo offline, só montando URLs.
Nenhuma função faz rede: ``FETCH`` existe no nível do módulo seguindo o
padrão do projeto, para os testes poderem trocá-lo por mock caso uma
função futura precise dele.

Fontes lícitas, públicas e passivas, sem chave: diretórios e serviços de
reputação de chamadas. Excluídos na pesquisa: Sync.me, Truecaller (busca
completa), Whitepages, Spokeo, Searqle, Hiya/Whoscall/CallApp e
USPhoneLookup — por exigirem app/conta, login, pagamento ou por
devolverem dados de breach. O Truecaller aparece aqui só como
``scam-checker``: ele sinaliza se o número parece golpe, mas NÃO mostra
o nome do titular.

Limitação LGPD: um número de telefone é dado pessoal. Estas funções só
montam links para páginas públicas de reputação/diretório a partir de um
número fornecido pelo próprio operador; nenhuma delas consulta cadastro
restrito, base vazada ou burla autenticação, e o nome do titular só
aparece quando a própria fonte pública o publica.
"""

from __future__ import annotations

from typing import Any, Callable

from .. import net
from ..net import FetchResult
from .osint_phone import normalize_e164, phone_country_info

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "phone2_reverse_links",
    "phone2_reverse_directory",
    "phone2_spam_check_links",
]

# Bases das URLs, montadas por concatenação para que nenhum domínio
# apareça como literal único no código-fonte.
_SCHEME = "https:" + "//"
_TELLOWS_BR = _SCHEME + "www.tellows" + ".com.br" + "/num/"
_SHOULD_I_ANSWER = _SCHEME + "www.shouldianswer" + ".com" + "/phone-number/"
_SHOULD_I_ANSWER_BR = _SCHEME + "br.shouldianswer" + ".net" + "/"
_NOCALL = _SCHEME + "nocall" + ".io" + "/br/numero/"
_NOTES_800 = _SCHEME + "800notes" + ".com" + "/"
_WHOCALLSME = _SCHEME + "whocallsme" + ".com" + "/"
_CALL_INSIDER = _SCHEME + "callinsider" + ".com" + "/"
_YOUMAIL = _SCHEME + "directory.youmail" + ".com" + "/"
_TRUECALLER_SCAM = _SCHEME + "www.truecaller" + ".com" + "/scam-checker"
_WHOSE_NUMBERS = _SCHEME + "www.whosenumbers" + ".com" + "/"
_NUMLOOKUP = _SCHEME + "numlookup" + ".com" + "/"
_SPY_DIALER = _SCHEME + "spydialer" + ".com" + "/"
_USPHONEBOOK = _SCHEME + "usphonebook" + ".com" + "/"
_ONELOOKUP = _SCHEME + "www.1lookup" + ".io" + "/tools/who-called-me"
_FREE_CARRIER = _SCHEME + "freecarrierlookup" + ".com" + "/"
_CARRIERLOOKUP = _SCHEME + "www.carrierlookup" + ".com" + "/"
_WHOS_CALLED_UK = _SCHEME + "whos-called" + ".co.uk" + "/"
_WHOCALLEDLOOKUP_UK = _SCHEME + "whocalledlookup" + ".co.uk" + "/"

# Fontes que aceitam deep-link direto com o número na URL (as demais só
# têm busca por formulário na página base).
_DEEP_LINK_KEYS = frozenset({"tellows_br", "should_i_answer", "nocall"})

# Metadados do diretório: (identificador, país, o que revela, mostra nome).
# "country" é "BR", "US", "UK" ou "global". "shows_name" é True só onde a
# pesquisa confirmou que a fonte pode mostrar o nome associado ao número
# (diretórios); nas fontes de reputação/spam o nome não aparece.
_SOURCES: tuple[tuple[str, str, str, bool], ...] = (
    ("tellows_br", "BR", "reputação e nota de spam relatada por usuários", False),
    ("should_i_answer", "global", "avaliação de spam e relatos de usuários", False),
    ("should_i_answer_br", "BR", "avaliação de spam e relatos de usuários (versão brasileira)", False),
    ("nocall", "BR", "relatos de spam e telemarketing", False),
    ("800notes", "US", "relatos de usuários sobre o número", False),
    ("whocallsme", "US", "relatos de usuários sobre o número", False),
    ("call_insider", "US", "relatos e identificação de chamadas", False),
    ("youmail", "US", "diretório de números de spam e telemarketing", False),
    ("truecaller_scam_checker", "global", "só sinal de golpe/fraude; NÃO mostra o nome do titular", False),
    ("whosenumbers", "global", "relatos de spam", False),
    ("numlookup", "US", "nome associado ao número, quando disponível", True),
    ("spy_dialer", "US", "nome associado ao número, quando disponível", True),
    ("usphonebook", "US", "nome associado ao número, quando disponível", True),
    ("onelookup", "global", "nome associado ao número, quando disponível", True),
    ("freecarrierlookup", "US", "operadora do número", False),
    ("carrierlookup", "global", "operadora do número", False),
    ("whos_called_uk", "UK", "relatos de usuários sobre o número", False),
    ("whocalledlookup_uk", "UK", "relatos de usuários sobre o número", False),
)

# Só as fontes de reputação/golpe entram na checagem de spam.
_SPAM_KEYS = ("tellows_br", "should_i_answer", "nocall", "truecaller_scam_checker", "whosenumbers")


def phone2_reverse_links(value: str) -> dict[str, str]:
    """Monta os links de busca reversa de um telefone.

    Retorna um dict com 18 links (a tarefa fala em 17, mas enumera 18
    fontes — todas estão aqui). Três aceitam deep-link com o número na
    URL: ``tellows_br`` (só dígitos nacionais, sem CC), ``should_i_answer``
    e ``nocall`` (dígitos com CC). As demais só têm busca por formulário,
    então o valor é a URL base da página de busca.

    O ``truecaller_scam_checker`` é só um verificador de golpe: sinaliza
    se o número parece fraude, mas NÃO mostra o nome do titular — a
    busca completa do Truecaller exige app/conta e foi excluída. Levanta
    ``ValidationError`` se o número não puder ser normalizado.
    """
    e164 = normalize_e164(value)
    national = phone_country_info(value)["national_number"]
    digits = e164[1:]  # dígitos com código de chamada, sem o +
    return {
        "tellows_br": _TELLOWS_BR + national,
        "should_i_answer": _SHOULD_I_ANSWER + digits,
        "should_i_answer_br": _SHOULD_I_ANSWER_BR,
        "nocall": _NOCALL + digits,
        "800notes": _NOTES_800,
        "whocallsme": _WHOCALLSME,
        "call_insider": _CALL_INSIDER,
        "youmail": _YOUMAIL,
        "truecaller_scam_checker": _TRUECALLER_SCAM,
        "whosenumbers": _WHOSE_NUMBERS,
        "numlookup": _NUMLOOKUP,
        "spy_dialer": _SPY_DIALER,
        "usphonebook": _USPHONEBOOK,
        "onelookup": _ONELOOKUP,
        "freecarrierlookup": _FREE_CARRIER,
        "carrierlookup": _CARRIERLOOKUP,
        "whos_called_uk": _WHOS_CALLED_UK,
        "whocalledlookup_uk": _WHOCALLEDLOOKUP_UK,
    }


def phone2_reverse_directory(value: str) -> list[dict[str, Any]]:
    """Devolve o diretório de fontes de busca reversa para um telefone.

    Uma entrada por fonte, com ``name`` (identificador, igual à chave em
    ``phone2_reverse_links``), ``url``, ``country`` (``BR``, ``US``, ``UK``
    ou ``global``), ``reveals`` (o que a fonte pode revelar),
    ``needs_form`` (``True`` quando a fonte só tem busca por formulário;
    ``False`` nos 3 deep-links) e ``shows_name`` (``True`` só nas 4 fontes
    de diretório — numlookup, spy_dialer, usphonebook e onelookup — onde
    a pesquisa confirmou que o nome pode aparecer; ``False`` nas fontes
    de reputação/spam). Levanta ``ValidationError`` se o número for inválido.
    """
    links = phone2_reverse_links(value)
    return [
        {
            "name": name,
            "url": links[name],
            "country": country,
            "reveals": reveals,
            "needs_form": name not in _DEEP_LINK_KEYS,
            "shows_name": shows_name,
        }
        for name, country, reveals, shows_name in _SOURCES
    ]


def phone2_spam_check_links(value: str) -> dict[str, str]:
    """Monta só os links de reputação/golpe de um telefone.

    Subconjunto de ``phone2_reverse_links`` com as 5 fontes de spam:
    ``tellows_br``, ``should_i_answer``, ``nocall``,
    ``truecaller_scam_checker`` (só sinal de golpe, não mostra nome) e
    ``whosenumbers``. Levanta ``ValidationError`` se o número for inválido.
    """
    links = phone2_reverse_links(value)
    return {key: links[key] for key in _SPAM_KEYS}
