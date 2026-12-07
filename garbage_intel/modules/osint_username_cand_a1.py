"""Username — análise, variantes e pegada (OSINT passivo, lote A06).

Funções offline de tokenização, segmentação, decodificação leet,
transliteração, variantes de digitação, códigos fonéticos (Soundex,
Metaphone, NYSIIS), similaridade, clustering e agregação de pegada, mais
consultas passivas a fontes públicas (Wayback Machine e APIs públicas do
GitHub/Reddit) para estimar a primeira aparição e o histórico de handles.

Limitação LGPD: tudo aqui trabalha só com o username fornecido pelo
próprio operador e com dados que os titulares tornaram públicos. Nada
revela dado restrito, nada burla autenticação e nada serve para doxxing.
As funções de rede leem apenas páginas e APIs públicas, sem chave.
"""

from __future__ import annotations

import json
import math
import re
import unicodedata
from typing import Any, Callable
from urllib.parse import quote, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "username_tokenize",
    "username_segment_words",
    "username_leet_decode",
    "username_keyboard_shift_variants",
    "username_transliterate",
    "username_diacritic_variants",
    "username_suffix_mutations",
    "username_prefix_mutations",
    "username_year_suffix_detect",
    "username_pronounceability_score",
    "username_language_guess",
    "username_bot_likelihood",
    "username_similarity",
    "username_cluster",
    "username_canonical_form",
    "username_separator_variants",
    "username_abbreviation_expand",
    "username_real_name_split",
    "username_phonetic_code",
    "username_metaphone_code",
    "username_nysiis_code",
    "username_common_word_check",
    "username_banned_word_check",
    "username_brand_collision_check",
    "username_digit_pattern",
    "username_reuse_score",
    "username_platform_footprint",
    "username_first_seen_estimate",
    "username_change_history",
    "username_old_handles",
    "username_search_url_builders",
    "username_mention_search_urls",
    "username_wayback_profile_snapshots",
    "username_archive_search_urls",
    "username_typo_variants",
    "username_platform_rank",
]

_MAX_LEN = 128
_MAX_VARIANTS = 50

# ---------------------------------------------------------------------------
# Validação e utilidades internas
# ---------------------------------------------------------------------------


def _validate_username(username: str) -> str:
    """Valida um username: string não vazia, sem espaços, até 128 caracteres."""
    if not isinstance(username, str):
        raise ValidationError("username deve ser uma string")
    value = username.strip().lstrip("@")
    if not value:
        raise ValidationError("username vazio")
    if len(value) > _MAX_LEN:
        raise ValidationError("username muito longo (máximo de 128 caracteres)")
    if any(char.isspace() or unicodedata.category(char).startswith("C") for char in value):
        raise ValidationError("username não pode conter espaços ou caracteres de controle")
    return value


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _strip_accents(text: str) -> str:
    """Remove acentos e diacríticos (NFKD + descarte de marcas)."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(char for char in decomposed if not unicodedata.combining(char))


def _levenshtein(a: str, b: str) -> int:
    """Distância de Levenshtein entre duas strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def _jaro(a: str, b: str) -> float:
    """Similaridade de Jaro entre duas strings (0 a 1)."""
    if a == b:
        return 1.0
    len_a, len_b = len(a), len(b)
    if not len_a or not len_b:
        return 0.0
    match_distance = max(len_a, len_b) // 2 - 1
    if match_distance < 0:
        match_distance = 0
    a_matches = [False] * len_a
    b_matches = [False] * len_b
    matches = 0
    for i, char_a in enumerate(a):
        start = max(0, i - match_distance)
        end = min(i + match_distance + 1, len_b)
        for j in range(start, end):
            if not b_matches[j] and b[j] == char_a:
                a_matches[i] = True
                b_matches[j] = True
                matches += 1
                break
    if matches == 0:
        return 0.0
    transpositions = 0
    k = 0
    for i in range(len_a):
        if a_matches[i]:
            while not b_matches[k]:
                k += 1
            if a[i] != b[k]:
                transpositions += 1
            k += 1
    transpositions //= 2
    return (matches / len_a + matches / len_b + (matches - transpositions) / matches) / 3.0


def _jaro_winkler(a: str, b: str, prefix_weight: float = 0.1) -> float:
    """Similaridade de Jaro-Winkler entre duas strings (0 a 1)."""
    jaro = _jaro(a, b)
    prefix = 0
    for char_a, char_b in zip(a, b):
        if char_a == char_b and prefix < 4:
            prefix += 1
        else:
            break
    return jaro + prefix * prefix_weight * (1.0 - jaro)


def _request_json(
    url: str,
    *,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
) -> tuple[Any, FetchResult]:
    """Busca JSON por HTTP; devolve ``None`` para 404."""
    result = fetcher(
        url,
        headers={"Accept": "application/json"},
        allowed_hosts=hosts,
        max_bytes=4 * 1024 * 1024,
        timeout=20.0,
    )
    if result.status == 404:
        return None, result
    if result.status == 429:
        raise NetworkError("a fonte limitou a taxa de requisições (HTTP 429)")
    if result.status >= 400:
        raise NetworkError(f"a fonte respondeu HTTP {result.status}")
    try:
        return json.loads(result.body.decode("utf-8")), result
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NetworkError("a fonte devolveu JSON inválido") from exc


# ---------------------------------------------------------------------------
# Tokenização e segmentação
# ---------------------------------------------------------------------------

# Palavras comuns em PT-BR e inglês para segmentar usernames concatenados.
_SEGMENT_WORDS: frozenset[str] = frozenset(
    """
    a o e de do da em um uma os as ao aos se que com por para nao sim eu tu ele ela
    nos vos eles elas meu minha seu sua nosso nossa deste desta isto isso aqui ai la
    bom boa bem mal mais menos muito pouco grande pequeno novo velho alto baixo
    casa carro vida amor paz luz sol lua mar rio terra mundo tempo dia noite hora
    ano mes semana hoje ontem amanha sempre nunca tudo nada alguem ninguem
    ana maria joao pedro lucas gabriel rafael bruno carlos paulo jose luis
    fernando ricardo rodrigo thiago felipe diego andre marcos vinicius gustavo
    julia camila larissa beatriz fernanda patricia mariana amanda bruna leticia
    silva santos oliveira souza rodrigues ferreira alves pereira lima gomes
    costa ribeiro martins carvalho almeida lopes soares fernandes vieira
    barbosa rocha dias nascimento andrade moreira nunes marques machado
    mendes freitas cardoso ramos goncalves santana teixeira araujo pinto
    correia cunha campos moraes reis cavalcanti
    the and for you are with this that from have has not but all can her his
    one two new day night life love star moon sun fire water earth wind
    dark light black white red blue green king queen lord master pro gamer
    play games game code dev hack tech net web app oficial real brasil brazil
    """.split()
)

_LEET_MAP: dict[str, str] = {
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "@": "a", "$": "s", "!": "i", "|": "l", "+": "t", "2": "z", "6": "g", "9": "g",
}

# Teclas vizinhas no teclado QWERTY (linhas principais).
_KEYBOARD_NEIGHBORS: dict[str, str] = {
    "q": "wa", "w": "qeas", "e": "wrds", "r": "etdf", "t": "ryfg", "y": "tugh",
    "u": "yijh", "i": "uojk", "o": "ipkl", "p": "ol", "a": "qwsz", "s": "awedxz",
    "d": "serfcx", "f": "drtgvc", "g": "ftyhvb", "h": "gyujnb", "j": "huikmn",
    "k": "jiolm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb",
    "b": "vghn", "n": "bhjm", "m": "njk",
}

# Cirílico e grego -> latino (transliteração aproximada, letra a letra).
_CYRILLIC_MAP: dict[str, str] = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}
_GREEK_MAP: dict[str, str] = {
    "α": "a", "β": "b", "γ": "g", "δ": "d", "ε": "e", "ζ": "z", "η": "i",
    "θ": "th", "ι": "i", "κ": "k", "λ": "l", "μ": "m", "ν": "n", "ξ": "x",
    "ο": "o", "π": "p", "ρ": "r", "σ": "s", "ς": "s", "τ": "t", "υ": "y",
    "φ": "ph", "χ": "ch", "ψ": "ps", "ω": "o",
}

_SUFFIXES: tuple[str, ...] = (
    "_oficial", ".br", "123", "_x", "_br", "_real", "_official", "_1", "_01",
    "_02", "_2024", "_2025", "_tt", "_ig", "_yt", ".oficial", "_ofc", "br",
    "_brasil", "_", ".", "-", "007", "99", "10",
)
_PREFIXES: tuple[str, ...] = (
    "real_", "o_", "sr_", "the_", "mr_", "its_", "x_", "dr_", "eu_", "sou_",
    "im_", "iam_", "callme_", "oficial_", "br_",
)

_ABBREVIATIONS: dict[str, str] = {
    "adm": "administrador", "dr": "doutor", "dra": "doutora", "sr": "senhor",
    "sra": "senhora", "dev": "desenvolvedor", "br": "brasil", "ofc": "oficial",
    "ofcl": "oficial", "tt": "twitter", "ig": "instagram", "yt": "youtube",
    "fc": "futebol clube", "jr": "junior", "jr.": "junior", "eng": "engenheiro",
    "tec": "tecnico", "prof": "professor", "adv": "advogado", "arq": "arquiteto",
    "gg": "good game", "xoxo": "beijos e abracos", "lol": "laughing out loud",
    "omg": "oh my god", "btw": "by the way", "aka": "also known as",
    "mr": "mister", "ms": "miss", "st": "saint", "no": "numero",
}

_COMMON_WORDS: frozenset[str] = frozenset(
    "amor vida paz luz sol lua estrela rei rainha lobo tigre dragao fada anjo "
    "gamer pro player ninja shadow dark ghost fire ice storm thunder shadow "
    "wolf fox eagle cobra snake king queen master lord sexy linda lindo top "
    "brasil brazil oficial real".split()
)

_BANNED_WORDS: frozenset[str] = frozenset(
    "porra caralho merda bosta cu cuzao pica pinto puta vadia safado otario "
    "idiota imbecil retardado escroto babaca fdp vsf tnc krl cacete bicha "
    "viado bixa corno desgraca diabo demonio fuck shit bitch whore dick "
    "pussy asshole bastard damn hell".split()
)

_BRANDS: frozenset[str] = frozenset(
    "google apple microsoft amazon meta facebook instagram netflix nike "
    "adidas samsung coca pepsi mcdonalds disney pixar spotify youtube "
    "twitter xiaomi huawei sony lg intel amd nvidia tesla ford toyota "
    "bradesco itau santander nubank caixa petrobras vale embraer globo "
    "uol terra r7 sbt record band vivo claro tim oi".split()
)

# Plataforma -> URL pública de perfil e host (para Wayback e redirects).
_PROFILE_URLS: dict[str, tuple[str, str]] = {
    "github": ("https://github.com/{user}", "github.com"),
    "gitlab": ("https://gitlab.com/{user}", "gitlab.com"),
    "reddit": ("https://www.reddit.com/user/{user}/", "www.reddit.com"),
    "x": ("https://x.com/{user}", "x.com"),
    "instagram": ("https://www.instagram.com/{user}/", "www.instagram.com"),
    "tiktok": ("https://www.tiktok.com/@{user}", "www.tiktok.com"),
    "twitch": ("https://www.twitch.tv/{user}", "www.twitch.tv"),
    "youtube": ("https://www.youtube.com/@{user}", "www.youtube.com"),
    "stackoverflow": ("https://stackoverflow.com/users?tab=users&filter={user}", "stackoverflow.com"),
    "keybase": ("https://keybase.io/{user}", "keybase.io"),
}


def username_tokenize(username: str) -> list[str]:
    """Divide o username em tokens por separadores, camelCase e dígitos.

    Exemplo: ``"JoaoSilva99_oficial"`` vira
    ``["Joao", "Silva", "99", "oficial"]``. Tokens vazios são descartados.
    """
    user = _validate_username(username)
    parts = re.split(r"[._\-]+", user)
    tokens: list[str] = []
    for part in parts:
        if not part:
            continue
        # Quebra camelCase: "JoaoSilva" -> "Joao", "Silva".
        sub = re.sub(r"(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", " ", part)
        for chunk in sub.split(" "):
            if not chunk:
                continue
            # Separa letras de dígitos: "Silva99" -> "Silva", "99".
            for piece in re.findall(r"[A-Za-zÀ-ÿ]+|\d+", chunk):
                tokens.append(piece)
    return tokens


def _segment_dp(word: str) -> list[str]:
    """Segmenta uma palavra concatenada com DP (menor nº de palavras)."""
    lower = word.lower()
    n = len(lower)
    best: list[list[str] | None] = [None] * (n + 1)
    best[0] = []
    for end in range(1, n + 1):
        for start in range(end):
            if best[start] is None:
                continue
            piece = lower[start:end]
            if piece in _SEGMENT_WORDS and len(piece) >= 2:
                candidate = best[start] + [piece]
                if best[end] is None or len(candidate) < len(best[end]):
                    best[end] = candidate
    if best[n]:
        return best[n]
    return [lower]


def username_segment_words(username: str) -> list[str]:
    """Segmenta um username concatenado em palavras com dicionário embutido.

    Usa programação dinâmica para achar a segmentação com menos palavras.
    Tokens que não estão no dicionário voltam inteiros. Exemplo:
    ``"joaosilva"`` vira ``["joao", "silva"]``.
    """
    user = _validate_username(username)
    words: list[str] = []
    for token in username_tokenize(user):
        if token.isdigit():
            words.append(token)
        else:
            words.extend(_segment_dp(token))
    return words


def username_leet_decode(username: str) -> str:
    """Decodifica leet speak no username (``h4x0r`` vira ``haxor``).

    Mapeia dígitos e símbolos para as letras que eles imitam: 0->o, 1->i,
    3->e, 4->a, 5->s, 7->t, 8->b, @->a, $->s. Letras passam intactas.
    """
    user = _validate_username(username)
    return "".join(_LEET_MAP.get(char, char) for char in user)


def username_keyboard_shift_variants(username: str, max_variants: int = 50) -> list[str]:
    """Gera variantes por teclas vizinhas no teclado QWERTY.

    Troca uma letra por vez por cada tecla vizinha (erro de digitação
    típico), limitada a ``max_variants`` variantes. Dígitos e separadores
    não são trocados.
    """
    user = _validate_username(username)
    if max_variants <= 0:
        raise ValidationError("max_variants deve ser maior que zero")
    variants: list[str] = []
    for index, char in enumerate(user):
        neighbors = _KEYBOARD_NEIGHBORS.get(char.lower(), "")
        for neighbor in neighbors:
            replacement = neighbor.upper() if char.isupper() else neighbor
            variants.append(user[:index] + replacement + user[index + 1 :])
            if len(variants) >= max_variants:
                return variants
    return variants


def username_transliterate(username: str) -> str:
    """Translitera cirílico, grego e acentos para ASCII.

    Letras cirílicas e gregas viram o equivalente latino (ex.: ``п`` vira
    ``p``, ``α`` vira ``a``) e acentos são removidos por decomposição NFKD.
    Caracteres sem equivalente são mantidos.
    """
    user = _validate_username(username)
    out: list[str] = []
    for char in user:
        lower = char.lower()
        if lower in _CYRILLIC_MAP:
            replacement = _CYRILLIC_MAP[lower]
            out.append(replacement.upper() if char.isupper() and replacement else replacement)
        elif lower in _GREEK_MAP:
            replacement = _GREEK_MAP[lower]
            out.append(replacement.upper() if char.isupper() and replacement else replacement)
        else:
            out.append(char)
    return _strip_accents("".join(out))


def username_diacritic_variants(username: str, max_variants: int = 50) -> list[str]:
    """Gera variantes com e sem acentos e diacríticos.

    Devolve a forma sem acentos e, para cada vogal acentuável, variantes
    com o acento aplicado, limitada a ``max_variants`` variantes.
    """
    user = _validate_username(username)
    if max_variants <= 0:
        raise ValidationError("max_variants deve ser maior que zero")
    plain = _strip_accents(user)
    variants: list[str] = []
    if plain != user:
        variants.append(plain)
    accents: dict[str, str] = {"a": "á", "e": "é", "i": "í", "o": "ó", "u": "ú", "c": "ç"}
    for index, char in enumerate(plain):
        replacement = accents.get(char.lower())
        if replacement:
            if char.isupper():
                replacement = replacement.upper()
            candidate = plain[:index] + replacement + plain[index + 1 :]
            if candidate != user and candidate not in variants:
                variants.append(candidate)
            if len(variants) >= max_variants:
                break
    return variants[:max_variants]


def username_suffix_mutations(username: str) -> list[str]:
    """Gera mutações com sufixos comuns (``_oficial``, ``.br``, ``123``, ``_x``).

    Aplica a lista curada de sufixos ao username, sem duplicar o próprio
    username.
    """
    user = _validate_username(username)
    return [user + suffix for suffix in _SUFFIXES if user + suffix != user]


def username_prefix_mutations(username: str) -> list[str]:
    """Gera mutações com prefixos comuns (``real_``, ``o_``, ``sr_``).

    Aplica a lista curada de prefixos ao username.
    """
    user = _validate_username(username)
    return [prefix + user for prefix in _PREFIXES]


def username_year_suffix_detect(username: str) -> dict[str, Any]:
    """Detecta ano embutido no username e estima a época provável da conta.

    Procura um ano de 4 dígitos (1950–2026) ou de 2 dígitos no fim do
    username. Devolve ``{"year", "era", "confidence", "position"}``; sem
    ano, ``year`` é None e ``era`` é ``"desconhecida"``. A época é uma
    estimativa heurística: o ano pode ser nascimento, não criação da conta.
    """
    user = _validate_username(username)
    match = re.search(r"(19[5-9]\d|20[0-2]\d)\b", user)
    if match:
        year = int(match.group(1))
    else:
        short = re.search(r"(\d{2})$", user)
        if short:
            two = int(short.group(1))
            year = 2000 + two if two <= 26 else 1900 + two
        else:
            return {"username": user, "year": None, "era": "desconhecida", "confidence": 0.0, "position": None}
    if year < 2000:
        era = "anos 90 ou antes"
    elif year < 2010:
        era = "anos 2000"
    elif year < 2020:
        era = "anos 2010"
    else:
        era = "anos 2020"
    return {
        "username": user,
        "year": year,
        "era": era,
        "confidence": 0.6 if match else 0.3,
        "position": "sufixo" if user.rstrip("0123456789") != user and str(year) in user[-6:] else "meio",
    }


def username_pronounceability_score(username: str) -> dict[str, Any]:
    """Pontua quão pronunciável é o username (padrão vogal/consoante).

    Combina proporção de vogais, alternância vogal/consoante e penalidade
    por aglomerados de consoantes. Devolve ``{"score", "level", "details"}``
    com score de 0 a 1; nomes reais ficam perto de 1, sequências aleatórias
    perto de 0.
    """
    user = _validate_username(username)
    letters = [char.lower() for char in user if char.isalpha()]
    if not letters:
        return {"username": user, "score": 0.0, "level": "impronunciavel", "details": {"vowel_ratio": 0.0}}
    vowels = sum(1 for char in letters if char in "aeiou")
    vowel_ratio = vowels / len(letters)
    alternations = sum(
        1
        for prev, cur in zip(letters, letters[1:])
        if (prev in "aeiou") != (cur in "aeiou")
    )
    alternation_ratio = alternations / max(1, len(letters) - 1)
    max_cluster = 1
    cluster = 1
    for prev, cur in zip(letters, letters[1:]):
        if prev not in "aeiou" and cur not in "aeiou":
            cluster += 1
            max_cluster = max(max_cluster, cluster)
        else:
            cluster = 1
    cluster_penalty = 0.0 if max_cluster <= 2 else min(0.5, (max_cluster - 2) * 0.15)
    vowel_score = 1.0 - abs(vowel_ratio - 0.45) / 0.45
    score = round(max(0.0, min(1.0, 0.4 * vowel_score + 0.4 * alternation_ratio + 0.2 * (1.0 - cluster_penalty))), 4)
    level = "pronunciavel" if score >= 0.7 else "medio" if score >= 0.4 else "impronunciavel"
    return {
        "username": user,
        "score": score,
        "level": level,
        "details": {
            "vowel_ratio": round(vowel_ratio, 4),
            "alternation_ratio": round(alternation_ratio, 4),
            "max_consonant_cluster": max_cluster,
        },
    }


# N-gramas característicos por idioma (sequências de letras, em minúsculas).
_LANGUAGE_NGRAMS: dict[str, tuple[str, ...]] = {
    "pt": ("ao", "lh", "nh", "cao", "que", "ent", "ara", "ada", "oso", "inh", "ão", "çã", "ss", "rr", "ei"),
    "en": ("th", "ing", "ion", "er", "ed", "ly", "sh", "ch", "oo", "ee", "ou", "an", "al"),
    "es": ("ll", "ñ", "cio", "ado", "ez", "ue", "os", "ar", "er", "qu", "ió", "án"),
    "de": ("sch", "ei", "ch", "en", "er", "ung", "ich", "au", "eu", "tz", "ck"),
    "fr": ("eau", "oi", "ou", "ai", "eu", "ez", "ent", "on", "an", "ch", "au"),
}


def username_language_guess(username: str) -> dict[str, Any]:
    """Estima o idioma provável do username por n-gramas de letras.

    Compara as sequências de letras do username com perfis de n-gramas de
    PT, EN, ES, DE e FR. Devolve ``{"language", "scores", "confidence"}``;
    ``"desconhecido"`` quando nenhum n-grama casa. É uma heurística fraca
    para usernames curtos — o resultado é indicativo, não definitivo.
    """
    user = _validate_username(username)
    letters = re.sub(r"[^a-zà-ÿñ]", "", user.lower())
    scores: dict[str, int] = {lang: 0 for lang in _LANGUAGE_NGRAMS}
    for lang, ngrams in _LANGUAGE_NGRAMS.items():
        for ngram in ngrams:
            if ngram in letters:
                scores[lang] += len(ngram)
    best = max(scores, key=lambda lang: scores[lang])
    total = sum(scores.values())
    if total == 0:
        return {"username": user, "language": "desconhecido", "scores": scores, "confidence": 0.0}
    return {
        "username": user,
        "language": best,
        "scores": scores,
        "confidence": round(scores[best] / total, 4),
    }


def username_bot_likelihood(username: str) -> dict[str, Any]:
    """Estima a probabilidade de o username ser gerado por bot.

    Combina entropia de Shannon, proporção de dígitos, sequências
    aleatórias de consoantes e comprimento. Devolve ``{"score", "level",
    "signals"}``; score 0–1, nível baixo/médio/alto. É heurística: nomes
    reais curtos com dígitos podem pontuar alto por engano.
    """
    user = _validate_username(username)
    length = len(user)
    signals: list[str] = []
    counts: dict[str, int] = {}
    for char in user:
        counts[char] = counts.get(char, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    digit_ratio = sum(1 for char in user if char.isdigit()) / length
    score = 0.0
    if entropy >= 3.5:
        score += 0.35
        signals.append("entropia alta")
    elif entropy >= 3.0:
        score += 0.15
    if digit_ratio >= 0.5:
        score += 0.3
        signals.append("muitos dígitos")
    elif digit_ratio >= 0.3:
        score += 0.15
        signals.append("vários dígitos")
    letters = [c for c in user.lower() if c.isalpha()]
    consonant_runs = re.findall(r"[^aeiou]{4,}", "".join(letters))
    if consonant_runs:
        score += 0.2
        signals.append("aglomerado de consoantes")
    if re.search(r"(.)\1{2,}", user):
        score += 0.1
        signals.append("caractere repetido 3+ vezes")
    if length >= 12 and re.fullmatch(r"[a-z0-9]+", user.lower()) and digit_ratio > 0:
        score += 0.1
    score = round(min(1.0, score), 4)
    level = "alta" if score >= 0.6 else "media" if score >= 0.3 else "baixa"
    return {"username": user, "score": score, "level": level, "signals": signals}


def username_similarity(username_a: str, username_b: str) -> dict[str, Any]:
    """Similaridade entre dois usernames (Jaro-Winkler e Levenshtein).

    Devolve ``{"jaro_winkler", "levenshtein", "levenshtein_similarity",
    "ratio"}``; ``ratio`` é o SequenceMatcher do difflib como referência
    cruzada. Valores de similaridade vão de 0 a 1.
    """
    import difflib

    a = _validate_username(username_a)
    b = _validate_username(username_b)
    distance = _levenshtein(a.lower(), b.lower())
    max_len = max(len(a), len(b))
    lev_similarity = round(1.0 - distance / max_len, 4) if max_len else 1.0
    return {
        "username_a": a,
        "username_b": b,
        "jaro_winkler": round(_jaro_winkler(a.lower(), b.lower()), 4),
        "levenshtein": distance,
        "levenshtein_similarity": lev_similarity,
        "ratio": round(difflib.SequenceMatcher(None, a.lower(), b.lower()).ratio(), 4),
    }


def username_cluster(usernames: list[str], threshold: float = 0.8) -> list[list[str]]:
    """Agrupa usernames similares em clusters.

    Usa Jaro-Winkler com ``threshold`` (padrão 0,8) e união de pares
    similares. Devolve uma lista de clusters (cada um é uma lista de
    usernames). Usernames inválidos levantam ValidationError.
    """
    if not isinstance(usernames, (list, tuple)) or not usernames:
        raise ValidationError("usernames deve ser uma lista não vazia")
    if not 0.0 < threshold <= 1.0:
        raise ValidationError("threshold deve estar entre 0 (exclusivo) e 1")
    cleaned = [_validate_username(name) for name in usernames]
    parent = list(range(len(cleaned)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(len(cleaned)):
        for j in range(i + 1, len(cleaned)):
            if _jaro_winkler(cleaned[i].lower(), cleaned[j].lower()) >= threshold:
                parent[find(i)] = find(j)
    groups: dict[int, list[str]] = {}
    for index, name in enumerate(cleaned):
        groups.setdefault(find(index), []).append(name)
    return list(groups.values())


def username_canonical_form(username: str) -> str:
    """Forma canônica do username para comparação.

    Minúsculas, sem acentos, sem separadores (``.``, ``_``, ``-``) e sem
    espaços. ``"Joao.Silva_99"`` e ``"joaosilva99"`` viram a mesma forma.
    """
    user = _validate_username(username)
    plain = _strip_accents(user).lower()
    return re.sub(r"[._\- ]+", "", plain)


def username_separator_variants(username: str) -> list[str]:
    """Gera variantes trocando separadores (``.``, ``_``, ``-``).

    Para cada separador presente, gera variantes com os outros separadores
    e sem separador. Sem separador, devolve só o username original.
    """
    user = _validate_username(username)
    separators = [char for char in user if char in "._-"]
    if not separators:
        return [user]
    variants: list[str] = []
    for replacement in (".", "_", "-", ""):
        candidate = "".join(replacement if char in "._-" else char for char in user)
        if candidate and candidate not in variants:
            variants.append(candidate)
    return variants


def username_abbreviation_expand(username: str) -> dict[str, Any]:
    """Expande abreviações comuns no username.

    Quebra o username em tokens e expande os que estão no dicionário
    (``adm`` -> ``administrador``, ``dev`` -> ``desenvolvedor``...).
    Devolve ``{"username", "expanded", "expansions"}``; sem abreviação
    conhecida, ``expanded`` é o próprio username.
    """
    user = _validate_username(username)
    tokens = username_tokenize(user)
    expansions: dict[str, str] = {}
    expanded_tokens: list[str] = []
    for token in tokens:
        lower = token.lower()
        if lower in _ABBREVIATIONS:
            expansions[token] = _ABBREVIATIONS[lower]
            expanded_tokens.append(_ABBREVIATIONS[lower])
        else:
            expanded_tokens.append(token)
    return {
        "username": user,
        "expanded": " ".join(expanded_tokens),
        "expansions": expansions,
    }


def username_real_name_split(username: str) -> dict[str, Any]:
    """Separa nome e sobrenome prováveis a partir do username.

    Segmenta o username em palavras; a primeira é o nome, o resto forma
    o sobrenome. Devolve ``{"first_name", "last_name", "parts"}``; com
    uma só palavra, ``last_name`` fica vazio. É heurística, não prova de
    identidade.
    """
    user = _validate_username(username)
    words = [word for word in username_segment_words(user) if not word.isdigit()]
    if not words:
        return {"username": user, "first_name": "", "last_name": "", "parts": []}
    return {
        "username": user,
        "first_name": words[0],
        "last_name": " ".join(words[1:]),
        "parts": words,
    }


# ---------------------------------------------------------------------------
# Códigos fonéticos
# ---------------------------------------------------------------------------

_SOUNDEX_MAP: dict[str, str] = {
    **dict.fromkeys("bfpv", "1"),
    **dict.fromkeys("cgjkqsxz", "2"),
    **dict.fromkeys("dt", "3"),
    "l": "4",
    **dict.fromkeys("mn", "5"),
    "r": "6",
}


def username_phonetic_code(username: str) -> str:
    """Código fonético Soundex do username.

    Mantém a primeira letra e codifica o resto em 3 dígitos (b/f/p/v=1,
    c/g/j/k/q/s/x/z=2, d/t=3, l=4, m/n=5, r=6). Nomes com som parecido
    recebem o mesmo código. Devolve 4 caracteres (letra + 3 dígitos).
    """
    user = _validate_username(username)
    letters = [char.lower() for char in user if char.isalpha()]
    if not letters:
        raise ValidationError("username precisa de ao menos uma letra para o Soundex")
    first = letters[0].upper()
    codes: list[str] = []
    previous = _SOUNDEX_MAP.get(first.lower(), "")
    for char in letters[1:]:
        code = _SOUNDEX_MAP.get(char, "")
        if code and code != previous:
            codes.append(code)
        previous = code
    return (first + "".join(codes) + "000")[:4]


def username_metaphone_code(username: str) -> str:
    """Código fonético Metaphone do username (variante simplificada).

    Regras principais: PH->F, CK->K, C suave antes de E/I/Y vira S,
    G suave antes de E/I/Y vira J, Q->K, X->KS, V->F, Z->S, TCH->X,
    vogais iniciais mantidas, demais vogais descartadas. Heurística
    para o inglês; para nomes em PT o resultado é aproximado.
    """
    user = _validate_username(username)
    letters = [char.lower() for char in user if char.isalpha()]
    if not letters:
        raise ValidationError("username precisa de ao menos uma letra para o Metaphone")
    word = "".join(letters)
    if word.startswith("kn") or word.startswith("gn") or word.startswith("pn") or word.startswith("wr"):
        word = word[1:]
    elif word.startswith("wh"):
        word = "w" + word[2:]
    elif word.startswith("x"):
        word = "s" + word[1:]
    result: list[str] = []
    i = 0
    while i < len(word):
        char = word[i]
        nxt = word[i + 1] if i + 1 < len(word) else ""
        nxt2 = word[i + 2] if i + 2 < len(word) else ""
        if char == "c" and nxt == "h":
            result.append("X")
            i += 2
        elif char == "c" and nxt in "iey":
            result.append("S")
            i += 1
        elif char == "c" and nxt == "k":
            result.append("K")
            i += 2
        elif char in "ckq":
            result.append("K")
            i += 1
        elif char == "g" and nxt in "iey":
            result.append("J")
            i += 1
        elif char == "g" and nxt == "h":
            i += 2
        elif char == "p" and nxt == "h":
            result.append("F")
            i += 2
        elif char == "s" and nxt == "h":
            result.append("X")
            i += 2
        elif char == "t" and nxt == "h":
            result.append("0")
            i += 2
        elif char == "t" and nxt == "c" and nxt2 == "h":
            result.append("X")
            i += 3
        elif char == "t" and nxt in "ia":
            result.append("X")
            i += 2
        elif char == "x":
            result.append("KS")
            i += 1
        elif char == "v":
            result.append("F")
            i += 1
        elif char == "z":
            result.append("S")
            i += 1
        elif char == "d" and nxt == "g" and nxt2 in "iey":
            result.append("J")
            i += 3
        elif char in "aeiou":
            if i == 0:
                result.append(char.upper())
            i += 1
        elif char == "y":
            if i == 0 or (result and result[-1] not in "AEIOU"):
                result.append("Y")
            i += 1
        elif char == "w":
            if i == 0:
                result.append("W")
            i += 1
        else:
            if not result or result[-1] != char.upper():
                result.append(char.upper())
            i += 1
    return "".join(result)


_NYSIIS_TRANSLATE: tuple[tuple[str, str], ...] = (
    ("ph", "f"), ("pf", "f"), ("sch", "s"), ("ch", "c"), ("sh", "s"),
)


def username_nysiis_code(username: str) -> str:
    """Código fonético NYSIIS do username (variante simplificada).

    Normaliza prefixos (MAC->MC, KN/GN/PN/WR->N, PH/PF->F), troca
    terminações (EE/IE->Y, DT/RT/NT/ND->D) e mapeia vogais para A.
    Heurística para o inglês; nomes em PT têm resultado aproximado.
    """
    user = _validate_username(username)
    letters = [char.upper() for char in user if char.isalpha()]
    if not letters:
        raise ValidationError("username precisa de ao menos uma letra para o NYSIIS")
    word = "".join(letters)
    if word.startswith("MAC"):
        word = "MC" + word[3:]
    elif word.startswith(("KN", "GN", "PN", "WR")):
        word = word[1:]
    elif word.startswith("PH") or word.startswith("PF"):
        word = "F" + word[2:]
    elif word.startswith("SCH"):
        word = "S" + word[3:]
    for old, new in (("EE", "Y"), ("IE", "Y"), ("DT", "D"), ("RT", "D"), ("NT", "D"), ("ND", "D")):
        if word.endswith(old):
            word = word[: -len(old)] + new
            break
    key = word[0]
    prev = ""
    for char in word[1:]:
        if char in "AEIOU":
            code = "A"
        elif char in "BFP":
            code = "B"
        elif char in "CGJKQSXZ":
            code = "C"
        elif char in "DT":
            code = "D"
        elif char == "L":
            code = "L"
        elif char in "MN":
            code = "M"
        elif char == "R":
            code = "R"
        elif char in "ST":
            code = "S"
        elif char == "H":
            code = "H"
        elif char in "VW":
            code = "V"
        else:
            code = char
        if code != prev:
            key += code
        prev = code
    return key


# ---------------------------------------------------------------------------
# Verificações contra listas curadas
# ---------------------------------------------------------------------------


def username_common_word_check(username: str) -> dict[str, Any]:
    """Verifica se o username contém palavra comum de lista curada.

    Procura as palavras da lista nos tokens do username. Devolve
    ``{"contains", "words", "username"}``.
    """
    user = _validate_username(username)
    tokens = [token.lower() for token in username_tokenize(user)]
    found = sorted({token for token in tokens if token in _COMMON_WORDS})
    return {"username": user, "contains": bool(found), "words": found}


def username_banned_word_check(username: str) -> dict[str, Any]:
    """Verifica palavras ofensivas ou banidas no username.

    Procura palavrões e termos banidos (PT/EN) nos tokens e também como
    substring do username normalizado. Devolve ``{"contains", "words"}``.
    A lista é curada e curta; não cobre todas as variações.
    """
    user = _validate_username(username)
    plain = _strip_accents(user).lower()
    tokens = [token.lower() for token in username_tokenize(user)]
    found = sorted({word for word in _BANNED_WORDS if word in tokens or word in plain})
    return {"username": user, "contains": bool(found), "words": found}


def username_brand_collision_check(username: str) -> dict[str, Any]:
    """Verifica colisão do username com marca conhecida.

    Compara a forma canônica do username com marcas conhecidas (exata ou
    como substring). Devolve ``{"collision", "brands", "username"}``.
    """
    user = _validate_username(username)
    canonical = username_canonical_form(user)
    found = sorted({brand for brand in _BRANDS if brand == canonical or brand in canonical})
    return {"username": user, "collision": bool(found), "brands": found}


def username_digit_pattern(username: str) -> dict[str, Any]:
    """Classifica o padrão dos dígitos no username.

    Padrões: ``sem_digitos``, ``ano`` (4 dígitos 1950–2026), ``ano_curto``
    (2 dígitos), ``sequencia`` (123, 9876), ``repeticao`` (111, 0000),
    ``aleatorio``. Devolve ``{"pattern", "digits", "username"}``.
    """
    user = _validate_username(username)
    digits = "".join(char for char in user if char.isdigit())
    if not digits:
        return {"username": user, "pattern": "sem_digitos", "digits": ""}
    if re.fullmatch(r"(19[5-9]\d|20[0-2]\d)", digits):
        pattern = "ano"
    elif re.fullmatch(r"\d{2}", digits):
        pattern = "ano_curto"
    elif digits in ("123", "1234", "12345", "123456", "9876", "987", "4321", "0123", "0123456789"):
        pattern = "sequencia"
    elif len(set(digits)) == 1:
        pattern = "repeticao"
    elif re.search(r"(012|123|234|345|456|567|678|789|987|876|765|654|543|432|321|210)", digits):
        pattern = "sequencia"
    else:
        pattern = "aleatorio"
    return {"username": user, "pattern": pattern, "digits": digits}


# ---------------------------------------------------------------------------
# Agregação de pegada
# ---------------------------------------------------------------------------


def username_reuse_score(username: str, platform_results: dict[str, bool]) -> dict[str, Any]:
    """Pontua o reuso do username entre plataformas a partir das existências.

    Recebe ``{plataforma: existe}`` (resultado de verificações de perfil)
    e devolve ``{"score", "level", "found", "checked"}``; score é a fração
    de plataformas onde o username existe. Sem plataformas verificadas,
    levanta ValidationError.
    """
    user = _validate_username(username)
    if not isinstance(platform_results, dict) or not platform_results:
        raise ValidationError("platform_results deve ser um dicionário não vazio {plataforma: existe}")
    checked = len(platform_results)
    found = sum(1 for value in platform_results.values() if value is True)
    score = round(found / checked, 4)
    level = "alto" if score >= 0.7 else "medio" if score >= 0.3 else "baixo"
    return {"username": user, "score": score, "level": level, "found": found, "checked": checked}


def username_platform_footprint(username: str, platform_results: list[dict[str, Any]]) -> dict[str, Any]:
    """Resume a pegada do username (nº de plataformas, mais antiga e recente).

    Recebe uma lista de ``{"platform", "exists", "created_at"}`` (data
    ISO ``AAAA-MM-DD`` quando conhecida) e devolve o resumo: plataformas
    onde existe, a mais antiga e a mais recente por data de criação.
    """
    user = _validate_username(username)
    if not isinstance(platform_results, (list, tuple)) or not platform_results:
        raise ValidationError("platform_results deve ser uma lista não vazia")
    found = [entry for entry in platform_results if isinstance(entry, dict) and entry.get("exists") is True]
    dated = [entry for entry in found if isinstance(entry.get("created_at"), str) and entry["created_at"][:4].isdigit()]
    dated.sort(key=lambda entry: entry["created_at"])
    return {
        "username": user,
        "platforms_found": len(found),
        "platforms_checked": len(platform_results),
        "platforms": sorted(str(entry.get("platform", "")) for entry in found),
        "oldest": dated[0]["created_at"] if dated else None,
        "oldest_platform": dated[0].get("platform") if dated else None,
        "newest": dated[-1]["created_at"] if dated else None,
        "newest_platform": dated[-1].get("platform") if dated else None,
    }


# ---------------------------------------------------------------------------
# Consultas passivas a fontes públicas (rede via FETCH injetável)
# ---------------------------------------------------------------------------


def username_first_seen_estimate(
    username: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Estima a primeira aparição do username em fontes públicas.

    Consulta o índice CDX da Wayback Machine pelo perfil do GitHub
    (``github.com/<user>``) e devolve o snapshot mais antigo. Sem
    snapshot, ``first_seen`` é None. É estimativa: a Wayback só vê o
    que foi arquivado.
    """
    user = _validate_username(username)
    query = urlencode({
        "url": f"github.com/{user}",
        "output": "json",
        "limit": "1",
        "filter": "statuscode:200",
        "collapse": "digest",
    })
    data, result = _request_json(
        f"https://web.archive.org/cdx/search/cdx?{query}",
        hosts=("web.archive.org",),
        fetcher=_resolve_fetcher(fetcher),
    )
    if not isinstance(data, list) or len(data) < 2:
        return {"username": user, "first_seen": None, "source": "wayback", "url": result.final_url}
    row = data[1]
    timestamp = row[1] if isinstance(row, list) and len(row) > 1 else None
    return {
        "username": user,
        "first_seen": timestamp,
        "source": "wayback",
        "snapshot_url": f"https://web.archive.org/web/{timestamp}/https://github.com/{quote(user, safe='')}" if timestamp else None,
        "url": result.final_url,
    }


def username_change_history(
    username: str,
    fetcher: Callable[..., FetchResult] | None = None,
) -> dict[str, Any]:
    """Histórico de trocas de username a partir de eventos públicos.

    Lê os eventos públicos do GitHub do usuário e agrupa os logins por
    ID de ator: logins diferentes para o mesmo ID indicam renomeação.
    Devolve ``{"current", "previous_logins", "events_seen"}``. A API do
    GitHub não expõe histórico de nomes; isto é evidência indireta.
    """
    user = _validate_username(username)
    data, result = _request_json(
        f"https://api.github.com/users/{quote(user, safe='')}/events/public?per_page=100",
        hosts=("api.github.com",),
        fetcher=_resolve_fetcher(fetcher),
    )
    if data is None:
        return {"username": user, "current": user, "previous_logins": [], "events_seen": 0, "url": result.final_url}
    if not isinstance(data, list):
        raise NetworkError("o GitHub devolveu eventos em formato inesperado")
    logins: dict[Any, set[str]] = {}
    for event in data:
        if not isinstance(event, dict):
            continue
        actor = event.get("actor") or {}
        actor_id = actor.get("id")
        login = actor.get("login")
        if actor_id is not None and isinstance(login, str):
            logins.setdefault(actor_id, set()).add(login)
    previous: list[str] = []
    for actor_logins in logins.values():
        for login in actor_logins:
            if login != user and login not in previous:
                previous.append(login)
    return {
        "username": user,
        "current": user,
        "previous_logins": sorted(previous),
        "events_seen": len(data),
        "url": result.final_url,
    }


def username_old_handles(
    username: str,
    platforms: list[str] | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> list[dict[str, Any]]:
    """Handles antigos descobertos via redirecionamentos de perfil.

    Busca as URLs de perfil (GitHub, GitLab, Reddit por padrão) e compara
    a URL final com a pedida: se o destino mudou o caminho do usuário, o
    handle antigo estava na URL original. Devolve a lista de achados.
    """
    user = _validate_username(username)
    wanted = platforms or ["github", "gitlab", "reddit"]
    fetch = _resolve_fetcher(fetcher)
    found: list[dict[str, Any]] = []
    for platform in wanted:
        key = str(platform).strip().lower()
        if key not in _PROFILE_URLS:
            raise ValidationError(f"plataforma desconhecida: {platform!r}")
        template, host = _PROFILE_URLS[key]
        url = template.format(user=quote(user, safe=""))
        try:
            result = fetch(url, allowed_hosts=(host,), max_bytes=256 * 1024, timeout=20.0)
        except (NetworkError, ValueError):
            continue
        final_path = result.final_url.split("://", 1)[-1].split("/", 1)[-1] if "://" in result.final_url else result.final_url
        final_user = final_path.strip("/").split("/")[0].lstrip("@")
        if result.status == 200 and final_user and final_user.lower() != user.lower():
            found.append({"platform": key, "old_handle": user, "current_handle": final_user, "url": result.final_url})
    return found


def username_search_url_builders(username: str) -> dict[str, str]:
    """Monta URLs de busca do username em buscadores.

    Google, Bing, DuckDuckGo e Yandex, com o username entre aspas para
    busca exata. Não faz rede: só monta as URLs.
    """
    user = _validate_username(username)
    quoted = quote(f'"{user}"', safe="")
    return {
        "google": f"https://www.google.com/search?q={quoted}",
        "bing": f"https://www.bing.com/search?q={quoted}",
        "duckduckgo": f"https://duckduckgo.com/?q={quoted}",
        "yandex": f"https://yandex.com/search/?text={quoted}",
    }


def username_mention_search_urls(username: str) -> dict[str, str]:
    """Monta URLs de busca de menções ao username em redes.

    Buscas públicas do X, Reddit, GitHub e YouTube pelo username. Não
    faz rede: só monta as URLs.
    """
    user = _validate_username(username)
    encoded = quote(user, safe="")
    return {
        "x": f"https://x.com/search?q={encoded}",
        "reddit": f"https://www.reddit.com/search/?q={encoded}",
        "github": f"https://github.com/search?q={encoded}&type=users",
        "youtube": f"https://www.youtube.com/results?search_query={encoded}",
    }


def username_wayback_profile_snapshots(
    username: str,
    platforms: list[str] | None = None,
    fetcher: Callable[..., FetchResult] | None = None,
) -> list[dict[str, Any]]:
    """Lista snapshots da Wayback de URLs de perfil do username.

    Consulta o índice CDX para cada plataforma pedida (padrão: GitHub e
    GitLab) e devolve ``{"platform", "timestamp", "url", "statuscode"}``
    por snapshot, até 50 por plataforma.
    """
    user = _validate_username(username)
    wanted = platforms or ["github", "gitlab"]
    fetch = _resolve_fetcher(fetcher)
    snapshots: list[dict[str, Any]] = []
    for platform in wanted:
        key = str(platform).strip().lower()
        if key not in _PROFILE_URLS:
            raise ValidationError(f"plataforma desconhecida: {platform!r}")
        template, host = _PROFILE_URLS[key]
        profile_url = template.format(user=quote(user, safe=""))
        query = urlencode({
            "url": profile_url,
            "output": "json",
            "limit": "50",
            "filter": "statuscode:200",
        })
        data, _result = _request_json(
            f"https://web.archive.org/cdx/search/cdx?{query}",
            hosts=("web.archive.org",),
            fetcher=fetch,
        )
        if not isinstance(data, list):
            continue
        for row in data[1:]:
            if isinstance(row, list) and len(row) >= 5:
                snapshots.append({
                    "platform": key,
                    "timestamp": row[1],
                    "original": row[2],
                    "statuscode": row[4],
                    "url": f"https://web.archive.org/web/{row[1]}/{row[2]}",
                })
    return snapshots


def username_archive_search_urls(username: str) -> dict[str, str]:
    """Monta URLs de busca do username em arquivos públicos.

    Índice do Common Crawl e busca CDX da Wayback para o perfil do
    GitHub. Não faz rede: só monta as URLs.
    """
    user = _validate_username(username)
    encoded = quote(user, safe="")
    return {
        "common_crawl": f"https://index.commoncrawl.org/collinfo.json?url=github.com/{encoded}",
        "wayback_cdx": "https://web.archive.org/cdx/search/cdx?" + urlencode({
            "url": f"github.com/{user}",
            "output": "json",
            "filter": "statuscode:200",
        }),
        "wayback_search": f"https://web.archive.org/web/*/github.com/{encoded}",
    }


def username_typo_variants(username: str, max_variants: int = 50) -> list[str]:
    """Gera variantes por erros de digitação (deleção, transposição, duplicação).

    Para cada posição, gera a variante sem o caractere, com dois
    caracteres trocados e com o caractere duplicado. Limitada a
    ``max_variants`` variantes, sem duplicatas e sem o original.
    """
    user = _validate_username(username)
    if max_variants <= 0:
        raise ValidationError("max_variants deve ser maior que zero")
    variants: list[str] = []
    seen: set[str] = set()

    def add(candidate: str) -> bool:
        if candidate and candidate != user and candidate not in seen:
            seen.add(candidate)
            variants.append(candidate)
        return len(variants) >= max_variants

    for index in range(len(user)):
        if add(user[:index] + user[index + 1 :]):
            return variants
        if index + 1 < len(user):
            if add(user[:index] + user[index + 1] + user[index] + user[index + 2 :]):
                return variants
        if add(user[:index] + user[index] + user[index:]):
            return variants
    return variants


# Probabilidade base (prior do operador) de o username existir por plataforma.
_PLATFORM_BASE_RATES: dict[str, float] = {
    "github": 0.35, "gitlab": 0.12, "reddit": 0.45, "x": 0.55, "instagram": 0.7,
    "tiktok": 0.6, "youtube": 0.4, "twitch": 0.25, "stackoverflow": 0.2,
    "keybase": 0.05, "linkedin": 0.5, "medium": 0.15, "devto": 0.18,
    "mastodon": 0.1, "bluesky": 0.2, "threads": 0.35, "facebook": 0.6,
    "steam": 0.3, "discord": 0.4, "telegram": 0.3, "pinterest": 0.25,
}


def username_platform_rank(
    username: str,
    base_rates: dict[str, float] | None = None,
) -> list[dict[str, Any]]:
    """Ranqueia plataformas por probabilidade de o username existir nelas.

    Usa as taxas base do operador (ou as passadas em ``base_rates``) e
    ajusta por sinais do username: com dígitos de ano, plataformas de
    jogos e fóruns sobem; com ponto (nome.sobrenome), LinkedIn e GitHub
    sobem. Devolve a lista ordenada por probabilidade decrescente.
    """
    user = _validate_username(username)
    rates = dict(_PLATFORM_BASE_RATES)
    if base_rates:
        for platform, rate in base_rates.items():
            if not isinstance(rate, (int, float)) or not 0.0 <= rate <= 1.0:
                raise ValidationError(f"taxa inválida para {platform!r}: use número entre 0 e 1")
            rates[str(platform).strip().lower()] = float(rate)
    has_year = username_year_suffix_detect(user)["year"] is not None
    dotted = "." in user
    ranked: list[dict[str, Any]] = []
    for platform, rate in rates.items():
        probability = rate
        if has_year and platform in ("steam", "reddit", "twitch"):
            probability = min(1.0, probability + 0.1)
        if dotted and platform in ("linkedin", "github", "gitlab"):
            probability = min(1.0, probability + 0.1)
        if "_" in user and platform in ("instagram", "tiktok"):
            probability = min(1.0, probability + 0.05)
        ranked.append({"platform": platform, "probability": round(probability, 4)})
    ranked.sort(key=lambda entry: entry["probability"], reverse=True)
    return ranked
