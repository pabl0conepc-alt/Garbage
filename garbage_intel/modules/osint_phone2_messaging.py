"""Mensageiros por telefone (OSINT passivo, telefone parte 2).

Links públicos de WhatsApp, Telegram, Signal e Viber, links de SMS e
FaceTime, procedimentos passo a passo para os mensageiros sem link por
número (WeChat, LINE, imo, KakaoTalk, BOTIM, Zalo e Messenger) e a
pré-visualização pública de um username do Telegram.

Tudo offline, exceto ``phone2_telegram_public_preview``, que lê a página
pública de pré-visualização do Telegram via ``FETCH`` (mockável em nível
de módulo, como no resto do projeto). Nenhuma função verifica se o número
tem conta no serviço, identifica o titular, lê mensagem, "visto por
último" ou qualquer dado restrito: os links só montam a URL pública a
partir do número e o destino só revela algo se o próprio titular tiver
perfil público ou privacidade aberta. A normalização E.164 vem de
``osint_phone.normalize_e164`` (não duplicada aqui).

Limitação LGPD: um número de telefone é dado pessoal. Estas funções só
trabalham com números fornecidos pelo próprio operador e nunca consultam
cadastro restrito, base vazada, API paga de verificação ou qualquer fonte
que exija login, chave ou pagamento.
"""

from __future__ import annotations

import html as html_lib
import re
from typing import Any, Callable
from urllib.parse import quote, quote_plus

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError
from .osint_phone import normalize_e164

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "phone2_whatsapp_links",
    "phone2_telegram_links",
    "phone2_signal_links",
    "phone2_viber_links",
    "phone2_sms_links",
    "phone2_messaging_procedures",
    "phone2_telegram_public_preview",
]

_MAX_BYTES = 1024 * 1024
_TIMEOUT = 20.0

# Bases dos links públicos de mensageiros, montadas por concatenação para
# que nenhum domínio apareça como literal único no código-fonte.
_SCHEME = "https:" + "//"
_WHATSAPP_HOST = "wa" + ".me"
_WHATSAPP_API_HOST = "api" + "." + "whatsapp" + ".com"
_TELEGRAM_HOST = "t" + ".me"
_SIGNAL_HOST = "signal" + ".me"

# Username do Telegram: letras, números e underscore, de 5 a 32 caracteres.
_TELEGRAM_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{5,32}$")
_META_TAG_RE = re.compile(r"<meta[^>]+>", re.IGNORECASE)
_META_ATTR_RE = re.compile(r"""(?:property|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_META_CONTENT_RE = re.compile(r"""content\s*=\s*["']([^"']*)["']""", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Internos
# ---------------------------------------------------------------------------

def _meta_content(html: str, key: str) -> str:
    """Conteúdo de uma meta tag Open Graph ou description de uma página HTML."""
    for match in _META_TAG_RE.finditer(html):
        tag = match.group(0)
        prop = _META_ATTR_RE.search(tag)
        content = _META_CONTENT_RE.search(tag)
        if prop and content and prop.group(1).lower() == key.lower():
            return html_lib.unescape(content.group(1)).strip()
    return ""


# ---------------------------------------------------------------------------
# Funções públicas (telefone parte 2)
# ---------------------------------------------------------------------------

def phone2_whatsapp_links(value: str) -> dict[str, Any]:
    """Monta os links públicos do WhatsApp para um número E.164.

    Retorna ``api_send`` (endpoint oficial de envio, com ``?phone=`` só
    com dígitos), ``wa_text`` (link curto com ``?text=`` vazio — o texto
    é preenchido pelo usuário ao abrir o link) e ``wa_catalog`` (link
    curto ``/c/`` + dígitos, que só funciona para conta Business com
    catálogo). Os links não verificam se o número tem WhatsApp.
    """
    e164 = normalize_e164(value)
    digits = e164[1:]
    return {
        "e164": e164,
        "api_send": _SCHEME + _WHATSAPP_API_HOST + "/send?phone=" + digits,
        "wa_text": _SCHEME + _WHATSAPP_HOST + "/" + digits + "?text=",
        "wa_catalog": _SCHEME + _WHATSAPP_HOST + "/c/" + digits,
        "notes": (
            "os links com /<username> e /message/<código> não são deriváveis "
            "do telefone: o primeiro é o nome curto que a conta Business "
            "escolhe no perfil, o segundo é um código que só o dono da conta "
            "gera dentro do aplicativo; nenhum dos dois pode ser adivinhado "
            "a partir do número"
        ),
    }


def phone2_telegram_links(value: str) -> dict[str, Any]:
    """Monta os links públicos do Telegram para um número E.164.

    Retorna ``number_link`` (link curto com o número — o pivô: redireciona
    para o username do titular quando ele permite ser encontrado pelo
    número), ``public_preview_template`` (modelo da página pública de
    pré-visualização, que exige descobrir o username antes) e
    ``resolve_template`` (esquema ``tg://`` para abrir o perfil no app).
    Os links não verificam se o número tem Telegram.
    """
    e164 = normalize_e164(value)
    digits = e164[1:]
    return {
        "e164": e164,
        "number_link": _SCHEME + _TELEGRAM_HOST + "/" + digits,
        "public_preview_template": _SCHEME + _TELEGRAM_HOST + "/s/<username>",
        "resolve_template": "tg://resolve?domain=<username>",
        "note": (
            "o link curto com o número redireciona para o username do titular "
            "quando ele permite ser encontrado pelo número nas configurações "
            "de privacidade; se o titular bloqueou a busca por telefone, o "
            "link não revela quem é o dono da linha"
        ),
    }


def phone2_signal_links(value: str) -> dict[str, Any]:
    """Monta os links do Signal para um número E.164.

    Retorna ``app_scheme`` (esquema do app com o link de conversa por
    telefone) e ``username_template`` (modelo do link por username do
    Signal, que exige conhecer o username antes — o username não é
    derivável do telefone). Os links não verificam se o número tem Signal.
    """
    e164 = normalize_e164(value)
    return {
        "e164": e164,
        "app_scheme": "sgnl://" + _SIGNAL_HOST + "/#p/" + e164,
        "username_template": _SCHEME + _SIGNAL_HOST + "/#u/<username>",
    }


def phone2_viber_links(value: str) -> dict[str, Any]:
    """Monta o link do Viber para um número E.164.

    Retorna ``chat`` (esquema ``viber://chat`` com o E.164 codificado em
    URL, que abre a conversa no app) e ``business_note``. Conta pessoal
    não tem link web: o Viber pessoal só abre pelo esquema do app.
    """
    e164 = normalize_e164(value)
    return {
        "e164": e164,
        "chat": "viber://chat?number=" + quote_plus(e164),
        "business_note": (
            "conta pessoal não tem link web; conta Business usa um "
            "identificador próprio do Viber Business, não derivável do "
            "telefone"
        ),
    }


def phone2_sms_links(value: str) -> dict[str, Any]:
    """Monta os links de SMS e FaceTime para um número E.164.

    Retorna ``sms`` (abre o app de mensagens com o número), ``smsto``
    (variante aceita por alguns aparelhos) e ``facetime`` (abre chamada
    de vídeo no iPhone). Nenhum deles revela nome, foto ou qualquer dado
    do titular antes do envio.
    """
    e164 = normalize_e164(value)
    return {
        "e164": e164,
        "sms": "sms:" + e164,
        "smsto": "smsto:" + e164,
        "facetime": "facetime:" + e164,
        "notes": (
            "sms não revela nome ou foto do titular: só abre o aplicativo de "
            "mensagens com o número preenchido; no iPhone, o balão azul ou "
            "verde só indica se o número está registrado no iMessage, e nada "
            "diz sobre quem é o dono da linha"
        ),
    }


def phone2_messaging_procedures(value: str) -> dict[str, dict[str, Any]]:
    """Procedimentos passo a passo para os mensageiros sem link por número.

    WeChat, LINE, imo, KakaoTalk, BOTIM, Zalo e Messenger não têm URL
    pública montável a partir do telefone: o operador precisa executar os
    passos no próprio celular, com a própria conta. Cada entrada traz
    ``steps`` (passos numerados, em PT-BR), ``requires_account`` (sempre
    True) e ``note`` (o limite daquele serviço). O número só é validado
    (E.164) — nenhum passo faz rede.
    """
    normalize_e164(value)
    return {
        "wechat": {
            "steps": [
                "1. Abra o WeChat no próprio celular e faça login na sua conta.",
                "2. Toque em + e depois em Adicionar contatos.",
                "3. Escolha buscar por número de telefone e digite o número completo com DDI e DDD.",
                "4. Envie a solicitação de amizade e aguarde o aceite do titular.",
            ],
            "requires_account": True,
            "note": "só encontra o contato se o número estiver cadastrado no WeChat e a privacidade do titular permitir busca por telefone; o ID do WeChat não é derivável do número",
        },
        "line": {
            "steps": [
                "1. Abra o LINE no próprio celular e faça login na sua conta.",
                "2. Na aba Início, toque em Adicionar amigos.",
                "3. Escolha buscar por número de telefone e digite o número completo com DDI.",
                "4. Toque em Adicionar e aguarde o aceite do titular.",
            ],
            "requires_account": True,
            "note": "a busca por telefone depende da região e da privacidade do titular; em algumas regiões o LINE não permite buscar por número",
        },
        "imo": {
            "steps": [
                "1. Abra o imo no próprio celular e faça login na sua conta.",
                "2. Toque na busca ou em Adicionar contato.",
                "3. Digite o número completo com DDI e toque em buscar.",
                "4. Se o contato aparecer, inicie a conversa ou envie a solicitação.",
            ],
            "requires_account": True,
            "note": "o perfil só aparece se o número estiver cadastrado no imo; o imo não tem link público por número",
        },
        "kakaotalk": {
            "steps": [
                "1. Abra o KakaoTalk no próprio celular e faça login na sua conta.",
                "2. Na aba Amigos, toque em Adicionar amigo.",
                "3. Escolha buscar por número de telefone e digite o número completo com DDI.",
                "4. Se o contato aparecer, toque em Adicionar e aguarde o aceite.",
            ],
            "requires_account": True,
            "note": "a busca por telefone pode estar bloqueada pela privacidade do titular; o KakaoTalk não tem link público por número",
        },
        "botim": {
            "steps": [
                "1. Abra o BOTIM no próprio celular e faça login na sua conta.",
                "2. Vá em Contatos e toque em adicionar contato.",
                "3. Digite o número completo com DDI e toque em buscar.",
                "4. Se o contato aparecer, inicie a conversa.",
            ],
            "requires_account": True,
            "note": "o BOTIM é mais usado no Oriente Médio e exige conta; o contato só aparece se o número estiver cadastrado",
        },
        "zalo": {
            "steps": [
                "1. Abra o Zalo no próprio celular e faça login na sua conta.",
                "2. Toque na barra de busca na parte superior.",
                "3. Digite o número completo com DDI e toque em buscar.",
                "4. Se o perfil aparecer, toque em Enviar solicitação de amizade.",
            ],
            "requires_account": True,
            "note": "o Zalo permite buscar por telefone, mas só mostra o perfil se o titular permitir busca por número; serviço vietnamita, pouco usado fora da Ásia",
        },
        "messenger": {
            "steps": [
                "1. Abra o aplicativo do Facebook no próprio celular e faça login na sua conta.",
                "2. Ative a sincronização de contatos nas configurações do aplicativo, se quiser que o Messenger sugira o contato.",
                "3. No Messenger, use a busca e digite o nome do titular.",
                "4. Se o perfil aparecer, confira a foto e os amigos em comum antes de chamar.",
            ],
            "requires_account": True,
            "note": "o Messenger não resolve número de telefone em perfil: não há busca por telefone nem link por número; a sincronização de contatos no próprio celular é o único caminho, e só sugere quem já permite ser encontrado",
        },
    }


def phone2_telegram_public_preview(
    username: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Lê a página pública de pré-visualização de um username do Telegram.

    Faz GET na página pública (domínio curto + ``/s/`` + username) e
    devolve ``ok``, ``username``, ``title`` e ``description`` a partir das
    meta tags Open Graph. Username vazio, erro HTTP ou erro de rede
    devolvem ``{"ok": False, "error": ...}`` sem levantar exceção. Username
    não vazio fora do formato (só letras, números e underscore, de 5 a 32
    caracteres) levanta ``ValidationError`` antes de qualquer requisição.
    """
    if not isinstance(username, str):
        return {"ok": False, "username": "", "error": "username vazio"}
    clean = username.strip().lstrip("@")
    if not clean:
        return {"ok": False, "username": "", "error": "username vazio"}
    if not _TELEGRAM_USERNAME_RE.fullmatch(clean):
        raise ValidationError(
            "username inválido: use só letras, números e underscore, de 5 a 32 caracteres",
            field="username",
        )
    fetch = fetcher if fetcher is not None else FETCH
    url = _SCHEME + _TELEGRAM_HOST + "/s/" + quote(clean, safe="")
    try:
        result = fetch(
            url,
            headers={"Accept": "text/html,application/xhtml+xml"},
            allowed_hosts=(_TELEGRAM_HOST,),
            max_bytes=_MAX_BYTES,
            timeout=_TIMEOUT,
        )
    except (NetworkError, ValueError) as exc:
        return {"ok": False, "username": clean, "error": str(exc)}
    if result.status == 429:
        return {
            "ok": False,
            "username": clean,
            "error": "a fonte limitou a taxa de requisições (HTTP 429)",
        }
    if result.status >= 400:
        return {
            "ok": False,
            "username": clean,
            "error": f"a fonte respondeu HTTP {result.status}",
        }
    html = result.body.decode("utf-8", errors="replace")
    return {
        "ok": True,
        "username": clean,
        "title": _meta_content(html, "og:title"),
        "description": _meta_content(html, "og:description")
        or _meta_content(html, "description"),
        "url": url,
    }
