"""Agregador de telefone (OSINT passivo, grupo G3 da expansão OSINT).

Junta, 100% offline, tudo o que os 6 módulos ``osint_phone2_*`` e o
``osint_phone`` (``phone_owner_hints``) já sabem fazer com um número de
telefone: variantes, buscas por aspas, dorks, imagens, código-fonte,
arquivos web, busca reversa, spam, mensageiros, cadeia telefone-CNPJ,
redes sociais, DDD/geografia e operadora.

O agregador só chama as funções OFFLINE desses módulos. As 7 funções
de rede (FETCH) NÃO são executadas aqui: elas aparecem apenas listadas
em ``network_sources`` (``phone2_full_hints``), com nome, modelo de URL
e o que devolveriam, para o operador decidir se chama cada uma. O
``FETCH`` existe no nível do módulo seguindo o padrão do projeto, para
os testes poderem trocá-lo por mock.

Limitação LGPD: um número de telefone é dado pessoal. Nenhuma fonte
pública sem chave devolve o dono de uma linha pessoal (CPF) no Brasil
(LGPD, Lei 13.709/2018).
"""

from __future__ import annotations

from typing import Any, Callable

from .. import net
from ..errors import ValidationError
from ..net import FetchResult
from .osint_phone import normalize_e164, phone_owner_hints
from .osint_phone2_carrier import (
    phone2_carrier_links,
    phone2_ddd_geo,
    phone2_mcc_mnc_br,
    phone2_special_range_classify,
)
from .osint_phone2_company import phone2_company_chain
from .osint_phone2_messaging import (
    phone2_messaging_procedures,
    phone2_signal_links,
    phone2_sms_links,
    phone2_telegram_links,
    phone2_viber_links,
    phone2_whatsapp_links,
)
from .osint_phone2_reverse import (
    phone2_reverse_directory,
    phone2_reverse_links,
    phone2_spam_check_links,
)
from .osint_phone2_search import (
    phone2_archive_search_links,
    phone2_code_search_links,
    phone2_image_search_links,
    phone2_number_variants,
    phone2_search_dorks,
    phone2_search_engines,
)
from .osint_phone2_social import (
    phone2_ad_library_link,
    phone2_social_native_links,
    phone2_social_search_links,
)

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "phone2_source_inventory",
    "phone2_full_hints",
]

HARD_LIMIT = (
    "nenhuma fonte pública sem chave devolve o dono de uma linha pessoal "
    "(CPF) no Brasil (LGPD, Lei 13.709/2018)"
)

_SCHEME = "https:" + "//"
_QWANT_API_HOST = "api.qwant" + ".com"
_GREP_APP_HOST = "grep" + ".app"
_TELEGRAM_HOST = "t" + ".me"
_CNPJWS_HOST = "publica.cnpj" + ".ws"
_OPENCNPJ_HOST = "api.opencnpj" + ".org"
_BSKY_API_HOST = "public.api.bsky" + ".app"
_TEMPHONE_HOST = "www.temphonenumber" + ".com"

# ---------------------------------------------------------------------------
# Inventário de fontes
# ---------------------------------------------------------------------------
# Uma entrada por URL/fonte distinta, não uma por função agregadora: cada
# motor de busca, cada diretório reverso, cada mensageiro e cada rede
# social conta como entrada própria. Funções que só reúnem outras
# (phone2_reverse_directory, phone2_spam_check_links, phone2_company_chain
# e este próprio agregador) não geram entradas duplicadas.


def _entry(
    name: str, module: str, kind: str, reveals: str, limit: str
) -> dict[str, Any]:
    """Uma entrada do inventário, com as chaves fixas do contrato."""
    return {
        "name": name,
        "module": module,
        "kind": kind,
        "reveals": reveals,
        "needs_key": False,
        "limit": limit,
    }


_SEARCH_ENGINES = (
    "yandex", "brave", "ecosia", "mojeek", "yahoo", "aol",
    "startpage", "qwant", "swisscows", "baidu", "naver", "searxng",
)
_DORK_LABELS = (
    "linkedin", "facebook", "instagram", "github",
    "pdf", "docs", "inurl", "intitle",
)
_IMAGE_ENGINES = (
    "google_images", "bing_images", "duckduckgo_images",
    "yandex_images", "ecosia_images", "qwant_images",
)
_REVERSE_NAMES = (
    "tellows_br", "should_i_answer", "should_i_answer_br", "nocall",
    "800notes", "whocallsme", "call_insider", "youmail",
    "truecaller_scam_checker", "whosenumbers", "numlookup", "spy_dialer",
    "usphonebook", "onelookup", "freecarrierlookup", "carrierlookup",
    "whos_called_uk", "whocalledlookup_uk",
)
_PROCEDURE_SERVICES = (
    "wechat", "line", "imo", "kakaotalk", "botim", "zalo", "messenger",
)
_SOCIAL_NETWORKS = (
    "facebook", "instagram", "x", "linkedin", "tiktok", "kwai",
    "snapchat", "pinterest", "reddit", "youtube", "github", "threads",
    "bluesky", "mastodon", "vk", "tumblr",
)
_PROFILE_PIVOTS = (
    "instagram", "tiktok", "snapchat", "threads", "bluesky",
    "pinterest", "youtube", "github", "reddit", "x",
)
_CARRIER_LINK_NAMES = (
    "abr_consulta", "trueguard", "phonevalidator", "six_x",
    "smartphonevalidator", "buscafipe", "telelistas", "guia_mais", "sgmu_tup",
)
_SPECIAL_RANGES = (
    ("faixa:0303", "telemarketing", "prefixo 0303, exigido para telemarketing ativo"),
    ("faixa:0300", "shared_cost", "prefixo 0300, custo compartilhado"),
    ("faixa:0500", "donation", "prefixo 0500, ligações de doação"),
    ("faixa:0800", "toll_free", "prefixo 0800, ligação gratuita para quem liga"),
    ("faixa:0900", "premium_rate", "prefixo 0900, serviço com tarifa adicional"),
    ("faixa:100-199", "public_utility", "números 100 a 199, utilidade pública"),
    ("faixa:4000-4009", "local_rate", "números 4000 a 4009, tarifa local"),
)


def _build_inventory() -> list[dict[str, Any]]:
    """Monta a lista completa de fontes (178 entradas, 7 de rede)."""
    inventory: list[dict[str, Any]] = []
    offline = "offline"
    network = "network"
    published = "só acha o que foi publicado; número nunca postado não aparece"
    no_account = "só revela algo se o número tiver conta no serviço e a privacidade permitir"

    # --- osint_phone (base): 17 entradas ---
    for engine in ("google", "bing", "duckduckgo"):
        for label in ("formatado", "digitos", "e164"):
            inventory.append(_entry(
                f"{engine}_{label}", "osint_phone", offline,
                "página indexada que publicou o número exato", published,
            ))
    for name, reveals in (
        ("whatsapp", "conversa do WhatsApp com o número"),
        ("telegram", "perfil do Telegram ligado ao número"),
        ("signal", "conversa do Signal com o número"),
        ("tel", "discagem direta do número"),
    ):
        inventory.append(_entry(
            name, "osint_phone", offline, reveals, no_account,
        ))
    inventory.append(_entry(
        "qual_empresa_me_ligou", "osint_phone", offline,
        "razão social e CNPJ quando a linha é de empresa",
        "linha de pessoa física (CPF) não devolve nada (LGPD)",
    ))
    for name, reveals in (
        ("plano_numeracao_itu_ddd", "país, DDI, DDD, UF e região do número"),
        ("tipo_por_prefixo", "móvel, fixo, VoIP ou não geográfico pelo prefixo"),
        ("operadora_por_prefixo", "operadora histórica da faixa do celular"),
    ):
        inventory.append(_entry(
            name, "osint_phone", offline, reveals,
            "tabela pública; portabilidade pode ter mudado a operadora atual",
        ))

    # --- osint_phone2_search: 45 entradas ---
    inventory.append(_entry(
        "variantes_do_numero", "osint_phone2_search", offline,
        "as 7 formas de escrever o número (E.164, nacional, dígitos, 00, tronco)",
        "só reescreve o número; não revela nada sozinha",
    ))
    for engine in _SEARCH_ENGINES:
        inventory.append(_entry(
            f"buscador:{engine}", "osint_phone2_search", offline,
            "página indexada que publicou o número exato", published,
        ))
    for engine in ("google", "bing"):
        for label in _DORK_LABELS:
            inventory.append(_entry(
                f"dork:{engine}_{label}", "osint_phone2_search", offline,
                "página indexada do número restrita a um site ou tipo de arquivo",
                published,
            ))
    for name in _IMAGE_ENGINES:
        inventory.append(_entry(
            f"imagem:{name}", "osint_phone2_search", offline,
            "imagem indexada com o número (cartão, anúncio, captura)",
            "só acha imagem indexada com o número legível",
        ))
    inventory.append(_entry(
        "grep_app_web", "osint_phone2_search", offline,
        "ocorrências do número em código-fonte público (página web)",
        "só acha o número em repositório público indexado",
    ))
    inventory.append(_entry(
        "grep_app_api", "osint_phone2_search", network,
        "ocorrências do número em código-fonte público (API grep.app)",
        "só acha o número em repositório público indexado",
    ))
    for name in ("publicwww", "searchcode_ai"):
        inventory.append(_entry(
            name, "osint_phone2_search", offline,
            "ocorrências do número em código-fonte de sites ou repositórios",
            "só acha o número em código público indexado",
        ))
    inventory.append(_entry(
        "arquivo_pt", "osint_phone2_search", offline,
        "páginas arquivadas com o número no texto (Arquivo.pt)",
        "só acha o que foi arquivado com o número no texto",
    ))
    for name in ("wayback_calendar", "wayback_cdx", "archive_today", "common_crawl_index"):
        inventory.append(_entry(
            name, "osint_phone2_search", offline,
            "snapshots e índice de arquivo web de uma URL conhecida",
            "precisa de uma URL ou domínio; nenhum é derivável do telefone",
        ))
    inventory.append(_entry(
        "qwant_api", "osint_phone2_search", network,
        "resultados web do Qwant com o número (título, URL, trecho)",
        "só acha o que o Qwant indexou com o número",
    ))

    # --- osint_phone2_reverse: 18 entradas ---
    for name in _REVERSE_NAMES:
        inventory.append(_entry(
            name, "osint_phone2_reverse", offline,
            "reputação, relatos de spam ou nome associado ao número, conforme a fonte",
            "só mostra o que a fonte pública publica; a maioria só tem busca por formulário",
        ))

    # --- osint_phone2_messaging: 19 entradas ---
    for name, reveals in (
        ("whatsapp_api_send", "conversa do WhatsApp (endpoint oficial de envio)"),
        ("whatsapp_wa_text", "conversa do WhatsApp (link curto com texto)"),
        ("whatsapp_wa_catalog", "catálogo da conta Business do WhatsApp"),
    ):
        inventory.append(_entry(
            name, "osint_phone2_messaging", offline, reveals, no_account,
        ))
    inventory.append(_entry(
        "telegram_number_link", "osint_phone2_messaging", offline,
        "perfil do Telegram ligado ao número", no_account,
    ))
    inventory.append(_entry(
        "telegram_public_preview", "osint_phone2_messaging", network,
        "título e descrição públicos do perfil do Telegram (requer username)",
        "precisa descobrir o username antes; o número sozinho não basta",
    ))
    inventory.append(_entry(
        "telegram_resolve", "osint_phone2_messaging", offline,
        "abertura do perfil do Telegram no app (esquema tg://)",
        "precisa descobrir o username antes; o número sozinho não basta",
    ))
    inventory.append(_entry(
        "signal_app_scheme", "osint_phone2_messaging", offline,
        "conversa do Signal com o número (esquema do app)", no_account,
    ))
    inventory.append(_entry(
        "signal_username_template", "osint_phone2_messaging", offline,
        "perfil do Signal por username", "precisa conhecer o username antes",
    ))
    inventory.append(_entry(
        "viber_chat", "osint_phone2_messaging", offline,
        "conversa do Viber com o número (esquema do app)", no_account,
    ))
    for name, reveals in (
        ("sms", "abertura do app de mensagens com o número"),
        ("smsto", "abertura do app de mensagens com o número (variante smsto)"),
        ("facetime", "chamada de vídeo FaceTime com o número"),
    ):
        inventory.append(_entry(
            name, "osint_phone2_messaging", offline, reveals,
            "não revela nome, foto ou qualquer dado do titular antes do envio",
        ))
    for service in _PROCEDURE_SERVICES:
        inventory.append(_entry(
            f"procedimento:{service}", "osint_phone2_messaging", offline,
            f"passo a passo para buscar o número dentro do {service} com a própria conta",
            "exige conta no serviço; só encontra o contato se a privacidade permitir",
        ))

    # --- osint_phone2_company: 10 entradas ---
    inventory.append(_entry(
        "cnpj_validate", "osint_phone2_company", offline,
        "validade formal de um CNPJ (formato e dígitos verificadores)",
        "só valida o formato; não diz se a empresa existe",
    ))
    inventory.append(_entry(
        "abr_consulta_numero", "osint_phone2_company", offline,
        "operadora atual e histórico de portabilidade (ABR Telecom)",
        "site interativo com CAPTCHA; consulta manual, não automatizável",
    ))
    for name, reveals in (
        ("receita_comprovante", "comprovante de inscrição e situação do CNPJ (Receita)"),
        ("redesim", "ficha do CNPJ na Redesim"),
        ("simples_optantes", "opção pelo Simples Nacional"),
        ("sintegra", "inscrição estadual do CNPJ (Sintegra)"),
        ("jucesp", "ficha da empresa na Jucesp"),
        ("casa_dos_dados", "ficha do CNPJ na Casa dos Dados"),
    ):
        inventory.append(_entry(
            name, "osint_phone2_company", offline, reveals,
            "requer o CNPJ obtido via Qual Empresa Me Ligou",
        ))
    inventory.append(_entry(
        "cnpj_ws_api", "osint_phone2_company", network,
        "razão social, fantasia, situação, CNAE, endereço e capital social (CNPJ.ws)",
        "requer o CNPJ obtido via Qual Empresa Me Ligou",
    ))
    inventory.append(_entry(
        "opencnpj_api", "osint_phone2_company", network,
        "razão social, fantasia, situação, CNAE, endereço e sócios (OpenCNPJ)",
        "requer o CNPJ obtido via Qual Empresa Me Ligou",
    ))

    # --- osint_phone2_social: 50 entradas ---
    for engine in ("google", "bing"):
        for network_name in _SOCIAL_NETWORKS:
            inventory.append(_entry(
                f"{engine}_{network_name}", "osint_phone2_social", offline,
                f"página da rede {network_name} que publicou o número",
                published,
            ))
    for name, reveals in (
        ("youtube_search", "vídeos do YouTube com o número"),
        ("tiktok_search", "vídeos do TikTok com o número"),
        ("reddit_search", "posts do Reddit com o número"),
        ("bluesky_search", "posts do Bluesky com o número (busca web)"),
        ("github_users", "usuários do GitHub com o número"),
        ("github_repos", "repositórios do GitHub com o número"),
    ):
        inventory.append(_entry(
            name, "osint_phone2_social", offline, reveals,
            "só devolve conteúdo público que contenha o número exato",
        ))
    inventory.append(_entry(
        "ad_library", "osint_phone2_social", offline,
        "anúncio ativo ou arquivado com o telefone + página anunciante",
        "só anunciantes; número pessoal sem anúncio não aparece",
    ))
    inventory.append(_entry(
        "bluesky_search_posts", "osint_phone2_social", network,
        "posts públicos do Bluesky com o número (API pública, sem chave)",
        "só acha post público com o número exato no texto",
    ))
    for network_name in _PROFILE_PIVOTS:
        inventory.append(_entry(
            f"perfil:{network_name}", "osint_phone2_social", offline,
            f"perfil público de um username no(a) {network_name}",
            "requer username descoberto antes; nenhuma rede busca perfil por telefone",
        ))

    # --- osint_phone2_carrier: 19 entradas ---
    inventory.append(_entry(
        "ddd_table", "osint_phone2_carrier", offline,
        "tabela dos 67 DDDs brasileiros (UF e região)",
        "a geografia é do DDD, não do titular",
    ))
    for name, kind, meaning in _SPECIAL_RANGES:
        inventory.append(_entry(
            name, "osint_phone2_carrier", offline,
            meaning, "faixa especial não tem E.164; só funciona discada no Brasil",
        ))
    for name in _CARRIER_LINK_NAMES:
        inventory.append(_entry(
            name, "osint_phone2_carrier", offline,
            "consulta de operadora ou validação do número",
            "só a ABR Telecom devolve a operadora atual (com CAPTCHA); prefixo não prova a operadora atual",
        ))
    inventory.append(_entry(
        "temphone_carrier_lookup", "osint_phone2_carrier", network,
        "operadora, tipo de linha e país (temphonenumber, não oficial)",
        "fonte não oficial, confiança baixa; validar com a ABR",
    ))
    inventory.append(_entry(
        "mcc_mnc_br", "osint_phone2_carrier", offline,
        "MCC 724 (Brasil) e o que o MCC/MNC prova",
        "a operadora de origem por MCC/MNC não prova a operadora atual após portabilidade",
    ))
    return inventory


_INVENTORY: list[dict[str, Any]] = _build_inventory()

_NETWORK_SOURCES: list[dict[str, str]] = [
    {
        "function": "phone2_qwant_search",
        "url_template": _SCHEME + _QWANT_API_HOST + "/v3/search/web?q=<número formatado>&locale=pt_br&count=10",
        "returns": "resultados web do Qwant (título, URL, trecho)",
    },
    {
        "function": "phone2_grep_app_search",
        "url_template": _SCHEME + _GREP_APP_HOST + "/api/search?q=<dígitos nacionais>",
        "returns": "ocorrências do número em código-fonte público (repositório, caminho, trecho)",
    },
    {
        "function": "phone2_telegram_public_preview",
        "url_template": _SCHEME + _TELEGRAM_HOST + "/s/<username>",
        "returns": "título e descrição públicos do perfil do Telegram (requer username descoberto antes)",
    },
    {
        "function": "phone2_cnpj_ws_lookup",
        "url_template": _SCHEME + _CNPJWS_HOST + "/cnpj/<cnpj>",
        "returns": "razão social, fantasia, situação, CNAE, endereço e capital social (requer CNPJ obtido via Qual Empresa Me Ligou)",
    },
    {
        "function": "phone2_opencnpj_lookup",
        "url_template": _SCHEME + _OPENCNPJ_HOST + "/<cnpj>",
        "returns": "razão social, fantasia, situação, CNAE, endereço e quadro de sócios (requer CNPJ obtido via Qual Empresa Me Ligou)",
    },
    {
        "function": "phone2_bluesky_search",
        "url_template": _SCHEME + _BSKY_API_HOST + "/xrpc/app.bsky.feed.searchPosts?q=<número formatado>&limit=25",
        "returns": "posts públicos do Bluesky contendo o número (autor, texto, data)",
    },
    {
        "function": "phone2_temphone_carrier",
        "url_template": _SCHEME + _TEMPHONE_HOST + "/api/carrier-lookup?number=<e164>",
        "returns": "operadora, tipo de linha e país (fonte não oficial, confiança baixa; validar com a ABR)",
    },
]

_REQUIRES_INPUT: list[dict[str, Any]] = [
    {
        "function": "phone2_cnpj_links",
        "needs": "CNPJ",
        "note": "requer CNPJ obtido via Qual Empresa Me Ligou",
    },
    {
        "function": "phone2_cnpj_ws_lookup",
        "needs": "CNPJ",
        "note": "requer CNPJ obtido via Qual Empresa Me Ligou",
    },
    {
        "function": "phone2_opencnpj_lookup",
        "needs": "CNPJ",
        "note": "requer CNPJ obtido via Qual Empresa Me Ligou",
    },
    {
        "function": "phone2_profile_pivots",
        "needs": "username",
        "note": "requer username descoberto antes; nenhuma rede busca perfil por telefone",
    },
    {
        "function": "phone2_archive_links",
        "needs": "URL",
        "needs_url": True,
        "note": "requer uma URL ou domínio conhecido; nenhum domínio é derivável do telefone",
    },
]


# ---------------------------------------------------------------------------
# Funções públicas (G3, agregador)
# ---------------------------------------------------------------------------

def phone2_source_inventory() -> list[dict[str, Any]]:
    """Devolve o inventário de fontes de telefone (178 entradas).

    Uma entrada por fonte/caminho implementado nos 6 módulos phone2 +
    osint_phone, com ``name``, ``module``, ``kind`` (``offline`` ou
    ``network``), ``reveals``, ``needs_key`` (sempre ``False``) e
    ``limit``. São 171 offline e 7 de rede — as 7 são exatamente as
    funções FETCH dos módulos (Qwant, grep.app, prévia do Telegram,
    CNPJ.ws, OpenCNPJ, Bluesky e temphonenumber). Devolve cópias, para
    o chamador não mutar o inventário interno.
    """
    return [dict(entry) for entry in _INVENTORY]


def phone2_full_hints(value: str) -> dict[str, Any]:
    """Agrega tudo o que é offline sobre um telefone, com os limites.

    Junta ``phone_owner_hints`` (base), variantes, buscas, dorks,
    imagens, código, arquivos, busca reversa, spam, mensageiros,
    cadeia telefone-CNPJ, redes sociais e operadora/DDD — só com as
    funções offline dos 6 módulos phone2. As 7 funções de rede NÃO são
    executadas: aparecem apenas em ``network_sources``, com modelo de
    URL e o que devolveriam. ``phone2_archive_links`` não é executado
    (precisa de URL, não de telefone) e ``phone2_cnpj_links`` /
    ``phone2_profile_pivots`` também não (precisam de CNPJ e username,
    respectivamente) — os três estão em ``requires_input``. Número
    inválido levanta ``ValidationError`` antes de qualquer trabalho.
    """
    e164 = normalize_e164(value)
    inventory = phone2_source_inventory()
    offline_count = sum(1 for entry in inventory if entry["kind"] == "offline")
    return {
        "e164": e164,
        "base": phone_owner_hints(value),
        "variants": phone2_number_variants(value),
        "search": {
            "engines": phone2_search_engines(value),
            "dorks": phone2_search_dorks(value),
            "images": phone2_image_search_links(value),
            "code": phone2_code_search_links(value),
            "archives": {
                "search": phone2_archive_search_links(value),
                "links": {
                    "needs_url": True,
                    "function": "phone2_archive_links",
                    "reason": "phone2_archive_links precisa de uma URL ou domínio conhecido; nenhum domínio é derivável do telefone",
                },
            },
        },
        "reverse": {
            "links": phone2_reverse_links(value),
            "directory": phone2_reverse_directory(value),
            "spam": phone2_spam_check_links(value),
        },
        "messaging": {
            "whatsapp": phone2_whatsapp_links(value),
            "telegram": phone2_telegram_links(value),
            "signal": phone2_signal_links(value),
            "viber": phone2_viber_links(value),
            "sms": phone2_sms_links(value),
            "procedures": phone2_messaging_procedures(value),
        },
        "company": phone2_company_chain(value),
        "social": {
            "search_links": phone2_social_search_links(value),
            "native_links": phone2_social_native_links(value),
            "ad_library": phone2_ad_library_link(value),
        },
        "carrier": {
            "ddd_geo": phone2_ddd_geo(value),
            "special_range": phone2_special_range_classify(value),
            "links": phone2_carrier_links(value),
            "mcc_mnc": phone2_mcc_mnc_br(),
        },
        "network_sources": [dict(entry) for entry in _NETWORK_SOURCES],
        "requires_input": [dict(entry) for entry in _REQUIRES_INPUT],
        "counts": {
            "sources_total": len(inventory),
            "offline_links": offline_count,
            "network_sources": len(_NETWORK_SOURCES),
        },
        "hard_limit": HARD_LIMIT,
    }
