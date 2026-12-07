"""Identidade e pessoas (OSINT passivo, grupo A04).

Análise de nomes brasileiros (parse, normalização, variantes, fonética,
similaridade), geração de candidatos de username/handle, ligação e
deduplicação de registros, perfil de atividade pública (horários, idioma,
estilo, indícios de localização/emprego/formação) e montagem de URLs de
busca pública (buscadores, notícias, tribunais, registros públicos,
acadêmico, Lattes, ORCID). Consulta ainda a frequência de nomes no Censo
IBGE e perfis públicos no ORCID — sempre sem chave e sem autenticação.

Limitação LGPD: este módulo só trabalha com nomes e dados que a própria
pessoa tornou públicos (ou com estatísticas agregadas do IBGE). Nada aqui
acessa dado restrito, nada burla autenticação e nada serve para doxxing:
o operador é responsável por usar o resultado dentro da lei.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections import Counter
from datetime import datetime
from difflib import SequenceMatcher
from typing import Any, Callable
from urllib.parse import quote, quote_plus, urlencode

from .. import net
from ..errors import ValidationError
from ..net import FetchResult, NetworkError

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "person_name_parse",
    "person_name_normalize",
    "person_name_variants",
    "person_name_nickname_candidates",
    "person_name_phonetic_soundex",
    "person_name_phonetic_metaphone",
    "person_name_similarity",
    "person_name_match_score",
    "person_name_census_frequency",
    "person_name_popularity_trend",
    "person_name_compound_detect",
    "person_name_suffix_detect",
    "person_name_particle_normalize",
    "person_name_transliterate",
    "person_name_search_urls",
    "person_name_quoted_search_urls",
    "person_name_username_candidates",
    "person_name_social_handle_candidates",
    "person_record_link",
    "person_record_conflict_detect",
    "person_record_dedupe",
    "person_alias_evidence",
    "person_identity_score",
    "person_timeline_build",
    "person_activity_hours",
    "person_timezone_infer",
    "person_language_profile",
    "person_writing_style_fingerprint",
    "person_location_hints",
    "person_location_consistency",
    "person_employment_hints",
    "person_education_hints",
    "person_relationship_graph_local",
    "person_public_records_search_urls",
    "person_court_search_urls",
    "person_news_search_urls",
    "person_academic_search_urls",
    "person_lattes_search_url",
    "person_orcid_public",
    "person_orcid_search",
    "person_google_scholar_url",
    "person_researchgate_search_url",
    "person_linkedin_search_url",
]

_MAX_NAME_LEN = 200
_MAX_TEXTS = 500
_MAX_RECORDS = 500
_MAX_EVENTS = 500

_PARTICLES = {"de", "da", "do", "das", "dos", "e"}
_SUFFIXES = {"filho", "neto", "bisneto", "sobrinho", "junior", "júnior", "segundo", "ii", "iii", "iv"}
_SUFFIX_DISPLAY = {"junior": "Júnior", "júnior": "Júnior"}

# Pares de prenome composto frequentes no Brasil.
_COMPOUND_PAIRS = {
    "maria josé", "maria eduarda", "maria clara", "maria luiza", "maria fernanda",
    "maria helena", "maria vitória", "maria antônia", "maria alice", "maria cecília",
    "ana maria", "ana clara", "ana paula", "ana beatriz", "ana júlia", "ana luiza",
    "ana carolina", "joão pedro", "joão paulo", "joão gabriel", "joão victor",
    "joão lucas", "joão miguel", "pedro henrique", "luiz felipe", "luiz fernando",
    "luís fernando", "josé carlos", "carlos eduardo", "carlos henrique",
    "paulo henrique", "paulo ricardo", "marcos paulo", "marcos vinícius",
    "vitor hugo", "enrico santos",
}

# Prenomes comuns (para detecção genérica de nome composto).
_COMMON_FIRST_NAMES = {
    "maria", "ana", "joão", "josé", "pedro", "lucas", "gabriel", "rafael",
    "carlos", "luiz", "luís", "paulo", "marcos", "fernanda", "juliana",
    "camila", "beatriz", "larissa", "bruno", "diego", "thiago", "felipe",
    "henrique", "eduardo", "antônio", "francisco", "miguel", "davi",
    "arthur", "heitor", "enzo", "theo", "caio", "igor", "vitor", "vinícius",
    "matheus", "leonardo", "guilherme", "rodrigo", "andré", "daniel",
    "marcelo", "renato", "ricardo", "sérgio", "alberto", "roberto",
    "clara", "luiza", "júlia", "helena", "alice", "cecília", "vitória",
    "antônia", "carolina", "paula", "eduarda", "isabela", "manuela",
    "sofia", "laura", "valentina", "heloísa", "lorena", "mariana",
}

# Apelidos e diminutivos curados (prenome sem acento -> apelidos).
_NICKNAMES: dict[str, tuple[str, ...]] = {
    "maria": ("mari", "má", "mary", "maricota"),
    "jose": ("zé", "zezinho", "jô", "zeca"),
    "joao": ("jão", "joãozinho", "joca"),
    "ana": ("aninha", "anita", "naná"),
    "pedro": ("pedrinho", "pepe", "peu"),
    "lucas": ("luquinhas", "luke", "lucão"),
    "gabriel": ("gabi", "biel", "gab"),
    "rafael": ("rafa", "rafinha", "fá"),
    "fernanda": ("fê", "nanda", "fer"),
    "carlos": ("carlinhos", "cadu", "carlão"),
    "luiz": ("luizinho", "lu"),
    "paulo": ("paulinho", "paulão"),
    "marcos": ("marquinhos", "marcão"),
    "juliana": ("ju", "juju"),
    "camila": ("cá", "mila", "cami"),
    "beatriz": ("bia", "bê"),
    "larissa": ("lari",),
    "bruno": ("bruninho", "bru"),
    "diego": ("di", "diegão"),
    "thiago": ("thi", "thiaguinho"),
    "felipe": ("lipe", "felipinho"),
    "henrique": ("rick", "henriquinho"),
    "eduardo": ("dudu", "du"),
    "antonio": ("toninho", "tõe", "tom"),
    "francisco": ("chico", "kiko", "cisquinho"),
    "miguel": ("miguelzinho", "mig"),
    "arthur": ("tutú", "thu"),
    "matheus": ("math", "theus"),
    "leonardo": ("léo", "leozinho"),
    "guilherme": ("gui", "guigui"),
    "rodrigo": ("digão", "rodriguinho"),
    "daniel": ("dani", "dan"),
    "marcelo": ("celo", "marcelinho"),
    "ricardo": ("ricardinho", "cadu"),
    "roberto": ("beto", "robertinho"),
    "clara": ("clarinha",),
    "luiza": ("lu", "luluzinha"),
    "julia": ("ju", "juju", "julinha"),
    "helena": ("lena", "heleninha"),
    "alice": ("licinha",),
    "isabela": ("bela", "isa", "belinha"),
    "manuela": ("manu", "manuzinha"),
    "sofia": ("sofi",),
    "laura": ("laurinha", "lau"),
    "valentina": ("valen", "tina"),
    "mariana": ("mari", "naná"),
    "amanda": ("mandinha",),
    "patricia": ("paty", "patrícia"),
    "aline": ("lí", "alinha"),
    "vanessa": ("vâ", "van"),
    "tatiana": ("tati",),
    "adriana": ("dri", "adrinha"),
    "cristina": ("cris",),
    "renata": ("rê", "renatinha"),
    "gabriela": ("gabi", "bia"),
    "leticia": ("lê", "let"),
    "natalia": ("naty", "ná"),
    "carolina": ("carol", "cá"),
    "priscila": ("pri",),
    "andre": ("dê", "andrezinho"),
    "sergio": ("serginho",),
    "alberto": ("beto", "albertinho"),
    "igor": ("iguinho",),
    "vitor": ("vitinho", "vitão"),
    "vinicius": ("vini", "vinny"),
    "caio": ("caiozinho",),
    "enzo": ("enzinho",),
    "davi": ("davizinho",),
    "heitor": ("heitorzinho",),
    "theo": ("theozinho",),
    "samuel": ("sam", "samuca"),
    "nicolas": ("nico", "nick"),
    "gustavo": ("guga", "gu"),
    "otavio": ("tavinho",),
    "joaquim": ("quim",),
    "benjamin": ("ben", "benja"),
    "emanuel": ("manu",),
    "bernardo": ("berna", "ber"),
    "davi luiz": ("davi",),
}

_JOB_TITLES = (
    "engenheiro", "engenheira", "desenvolvedor", "desenvolvedora", "analista",
    "gerente", "diretor", "diretora", "professor", "professora", "médico",
    "médica", "advogado", "advogada", "designer", "arquiteto", "arquiteta",
    "contador", "contadora", "enfermeiro", "enfermeira", "psicólogo",
    "psicóloga", "jornalista", "programador", "programadora", "cientista",
    "pesquisador", "pesquisadora", "consultor", "consultora", "vendedor",
    "vendedora", "coordenador", "coordenadora", "supervisor", "supervisora",
    "técnico", "técnica", "estagiário", "estagiária", "freelancer",
    "empreendedor", "empreendedora", "ceo", "cto", "founder", "devops",
    "product owner", "scrum master", "ux designer", "ui designer",
)

_EDU_KEYWORDS = (
    "graduação", "graduado", "graduada", "bacharel", "licenciatura",
    "mestrado", "mestre", "doutorado", "doutor", "doutora", "phd",
    "pós-graduação", "pos-graduacao", "mba", "especialização", "tcc",
    "universidade", "faculdade", "curso", "formado", "formada", "aluno",
    "aluna", "estudante", "bolsista", "pesquisa", "tese", "dissertação",
    "lattes", "cap es", "cnpq", "iniciação científica",
)

_BR_PLACES = (
    "acre", "alagoas", "amapá", "amazonas", "bahia", "ceará", "espírito santo",
    "goiás", "maranhão", "mato grosso", "mato grosso do sul", "minas gerais",
    "pará", "paraíba", "paraná", "pernambuco", "piauí", "rio de janeiro",
    "rio grande do norte", "rio grande do sul", "rondônia", "roraima",
    "santa catarina", "são paulo", "sergipe", "tocantins", "distrito federal",
    "são gonçalo", "niterói", "belém", "fortaleza", "recife", "salvador",
    "belo horizonte", "curitiba", "porto alegre", "goiânia", "manaus",
    "florianópolis", "vitória", "natal", "joão pessoa", "maceió", "teresina",
    "cuiabá", "campo grande", "aracaju", "palmas", "macapá", "rio branco",
    "boa vista", "porto velho", "são luís", "brasil", "brasil", "portugal", "lisboa", "porto",
)

_STOPWORDS = {
    "pt": {"o", "a", "de", "que", "e", "em", "um", "para", "com", "não", "os",
           "as", "do", "da", "se", "por", "mais", "como", "ao", "dos", "das",
           "é", "foi", "eu", "meu", "minha", "seu", "sua", "isso", "isto",
           "um", "uma", "no", "na", "nos", "nas", "pelo", "pela", "ser",
           "tem", "já", "só", "muito", "quando", "onde", "você", "ele", "ela"},
    "en": {"the", "of", "and", "to", "in", "is", "you", "that", "it", "for",
           "on", "with", "as", "are", "this", "be", "at", "by", "from", "or",
           "i", "my", "me", "we", "our", "your", "have", "has", "was", "were",
           "not", "but", "they", "he", "she", "his", "her", "an", "a", "so"},
    "es": {"el", "la", "de", "que", "y", "en", "un", "los", "las", "por",
           "con", "no", "una", "su", "para", "es", "al", "se", "del", "lo",
           "yo", "mi", "tu", "como", "más", "pero", "sus", "este", "ya",
           "en", "un", "una", "son", "fue", "han", "sobre", "también"},
}

_FREE_EMAIL_DOMAINS = {
    "gmail.com", "hotmail.com", "outlook.com", "yahoo.com", "yahoo.com.br",
    "icloud.com", "proton.me", "protonmail.com", "bol.com.br", "uol.com.br",
    "terra.com.br", "live.com", "msn.com", "aol.com", "mail.com",
}

_PERIODS = (
    (0, 5, "madrugada"),
    (6, 11, "manhã"),
    (12, 17, "tarde"),
    (18, 23, "noite"),
)

_ORCID_RE = re.compile(r"^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$")
_NAME_TOKEN_RE = re.compile(r"^[A-Za-zÀ-ÖØ-öø-ÿ'’.-]+$")
_DATE_RE = re.compile(r"^\d{4}(-\d{2}(-\d{2})?)?$")
_SOUNDEX_MAP = {
    **dict.fromkeys("bfpv", "1"),
    **dict.fromkeys("cgjkqsxzç", "2"),
    **dict.fromkeys("dt", "3"),
    "l": "4",
    **dict.fromkeys("mn", "5"),
    "r": "6",
}


def _validate_name(name: Any, *, field: str = "name") -> str:
    """Valida um nome de pessoa; devolve o nome com espaços normalizados."""
    if not isinstance(name, str):
        raise ValidationError(f"{field} deve ser uma string")
    value = " ".join(name.split())
    if not value:
        raise ValidationError(f"{field} vazio")
    if len(value) > _MAX_NAME_LEN:
        raise ValidationError(f"{field} excede {_MAX_NAME_LEN} caracteres")
    for token in value.replace(".", " ").replace("-", " ").replace("'", " ").split():
        if not _NAME_TOKEN_RE.match(token):
            raise ValidationError(f"{field} contém caractere inválido: {token!r}")
    return value


def _strip_accents(text: str) -> str:
    """Remove acentos (NFKD + descarte de marcas combinantes)."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def _title_token(token: str) -> str:
    """Capitaliza um token preservando apóstrofos e hífens internos."""
    parts = re.split(r"([-'])", token)
    return "".join(part.capitalize() if part not in ("-", "'") else part for part in parts)


def _resolve_fetcher(fetcher: Callable[..., FetchResult] | None) -> Callable[..., FetchResult]:
    """Resolve o fetcher: o passado pelo chamador ou o FETCH do módulo."""
    return fetcher if fetcher is not None else FETCH


def _request_json(
    url: str,
    *,
    hosts: tuple[str, ...],
    fetcher: Callable[..., FetchResult],
    headers: dict[str, str] | None = None,
) -> tuple[Any, FetchResult]:
    """Busca JSON por HTTP; devolve ``None`` para 404."""
    result = fetcher(
        url,
        headers={"Accept": "application/json", **(headers or {})},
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


def _text(value: Any, limit: int = 300) -> str:
    """Converte para texto curto, sem None."""
    return str(value)[:limit] if value not in (None, "") else ""


def _record_text(record: dict[str, Any], *keys: str) -> str:
    """Concatena os campos de texto de um registro (para busca de indícios)."""
    parts = []
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            parts.append(value)
        elif isinstance(value, (list, tuple)):
            parts.extend(str(item) for item in value if isinstance(item, str))
    return " ".join(parts)


def _tokens(text: str) -> list[str]:
    """Divide um texto em tokens alfabéticos minúsculos sem acento."""
    return re.findall(r"[a-z]+", _strip_accents(text.lower()))


# ---------------------------------------------------------------------------
# Nomes: parse, normalização, variantes, fonética


def person_name_parse(name: str) -> dict[str, Any]:
    """Separa um nome completo brasileiro em prenome, partículas e sobrenomes.

    Detecta nome composto (ex.: "Maria José"), partículas ("de", "da",
    "dos", "e") e sufixo ("Filho", "Neto", "Júnior", "Sobrinho").
    Devolve ``full``, ``first_name``, ``surnames``, ``last_name``,
    ``particles``, ``suffix``, ``tokens`` e ``compound``.
    """
    value = _validate_name(name)
    tokens = value.split()
    suffix = ""
    if tokens and tokens[-1].lower().strip(".,") in _SUFFIXES:
        raw = tokens.pop()
        suffix = _SUFFIX_DISPLAY.get(raw.lower().strip(".,"), _title_token(raw.strip(".,").lower()))
    particles = [tok.lower() for tok in tokens if tok.lower() in _PARTICLES]
    core = [tok for tok in tokens if tok.lower() not in _PARTICLES]
    if not core:
        raise ValidationError("nome sem prenome ou sobrenome")
    compound = person_name_compound_detect(" ".join(core[:2]))["compound"] if len(core) >= 2 else False
    if compound:
        first_name = " ".join(core[:2])
        surnames = core[2:]
    else:
        first_name = core[0]
        surnames = core[1:]
    return {
        "full": person_name_normalize(value),
        "first_name": _title_token(first_name) if " " not in first_name else " ".join(_title_token(t) for t in first_name.split()),
        "surnames": [_title_token(tok) for tok in surnames],
        "last_name": _title_token(surnames[-1]) if surnames else "",
        "particles": particles,
        "suffix": suffix,
        "tokens": tokens,
        "compound": compound,
    }


def person_name_normalize(name: str) -> str:
    """Normaliza um nome: acentos mantidos, caixa correta, partículas minúsculas.

    Colapsa espaços, capitaliza cada token e deixa as partículas
    ("de", "da", "do", "das", "dos", "e") em minúsculo; "junior" vira
    "Júnior". Devolve o nome normalizado.
    """
    value = _validate_name(name)
    out: list[str] = []
    for token in value.split():
        lowered = token.lower().strip(".,")
        if lowered in _PARTICLES:
            out.append(lowered)
        elif lowered in _SUFFIX_DISPLAY:
            out.append(_SUFFIX_DISPLAY[lowered])
        else:
            out.append(_title_token(token))
    return " ".join(out)


def person_name_variants(name: str) -> list[str]:
    """Gera variações de um nome: ordem, abreviação e sem acento.

    Inclui o nome completo, a versão sem acento, "sobrenome, prenome",
    "prenome sobrenome", iniciais ("P. Silva", "Pablo S.") e a forma com o
    nome do meio abreviado. Sem duplicatas, no máximo 20 variações.
    """
    parsed = person_name_parse(name)
    first = parsed["first_name"]
    surnames = parsed["surnames"]
    last = parsed["last_name"]
    full = parsed["full"]
    variants: list[str] = []
    for candidate in (
        full,
        person_name_transliterate(full),
        f"{first} {last}" if last else first,
        f"{last}, {first}" if last else first,
        f"{first[0]}. {last}" if last else first,
        f"{first} {last[0]}." if last else first,
        f"{first[0]}. {last[0]}." if last else first,
        f"{first[0]}{last}" if last else first,
        f"{first} {last}".lower() if last else "",
        f"{last} {first}" if last else first,
    ):
        if candidate and candidate not in variants:
            variants.append(candidate)
    if len(surnames) > 1:
        middle_initial = f"{first} {surnames[0][0]}. {last}"
        if middle_initial not in variants:
            variants.append(middle_initial)
        abbreviated = f"{first} {' '.join(s[0] + '.' for s in surnames[:-1])} {last}"
        if abbreviated not in variants:
            variants.append(abbreviated)
    if parsed["suffix"]:
        variants.append(f"{full} {parsed['suffix']}")
    return variants[:20]


def person_name_nickname_candidates(name: str) -> list[str]:
    """Gera apelidos e diminutivos brasileiros a partir do prenome.

    Usa uma lista curada de apelidos comuns (ex.: José -> "Zé", Gabriel ->
    "Biel") e regras genéricas ("-inho"/"-inha", truncamento). Devolve os
    apelidos sem duplicatas, no máximo 15.
    """
    parsed = person_name_parse(name)
    first = parsed["first_name"].split()[0]
    key = _strip_accents(first.lower())
    found: list[str] = list(_NICKNAMES.get(key, ()))
    if first.lower().endswith("a"):
        diminutive = first[:-1] + "inha"
    else:
        diminutive = first + "inho"
    generic: list[str] = [first[:4], first[:3], first.lower()]
    if not first.lower().endswith(("é", "ê", "ó", "ô", "ã", "õ", "í", "ú")):
        generic.insert(0, diminutive)
    lowered_found = {item.lower() for item in found}
    for candidate in generic:
        if candidate and candidate.lower() not in lowered_found:
            found.append(candidate)
            lowered_found.add(candidate.lower())
    if len(parsed["first_name"].split()) > 1:
        second = parsed["first_name"].split()[1]
        for candidate in list(_NICKNAMES.get(_strip_accents(second.lower()), ())):
            if candidate.lower() not in lowered_found:
                found.append(candidate)
                lowered_found.add(candidate.lower())
    return found[:15]


def person_name_phonetic_soundex(name: str) -> str:
    """Calcula o código Soundex adaptado ao português para um nome.

    Mantém a primeira letra e codifica as consoantes seguintes
    (b/f/p/v=1, c/g/j/k/q/s/x/z=2, d/t=3, l=4, m/n=5, r=6); vogais e
    "h" são ignoradas. Devolve 1 letra + 3 dígitos (ex.: Silva -> S410).
    """
    value = _validate_name(name)
    ascii_name = _strip_accents(value).upper()
    letters = [ch for ch in ascii_name if ch.isalpha()]
    if not letters:
        raise ValidationError("nome sem letras")
    first = letters[0]
    codes: list[str] = []
    previous = _SOUNDEX_MAP.get(first.lower(), "")
    for char in letters[1:]:
        code = _SOUNDEX_MAP.get(char.lower(), "")
        if code and code != previous:
            codes.append(code)
        previous = code
    return (first + "".join(codes) + "000")[:4]


def person_name_phonetic_metaphone(name: str) -> str:
    """Calcula o código Metaphone adaptado ao português para um nome.

    Aplica regras do português ("lh"->"l", "nh"->"n", "ch"->"x",
    "ç"->"s", "qu"->"k", "c" antes de "e"/"i" ->"s") e remove vogais
    após a primeira letra. Devolve o código fonético em maiúsculas.
    """
    value = _validate_name(name)
    text = _strip_accents(value).lower()
    text = re.sub(r"[^a-z ]", "", text)
    codes: list[str] = []
    for token in text.split():
        token = token.replace("lh", "l").replace("nh", "n").replace("ch", "x")
        token = token.replace("sh", "x").replace("ph", "f").replace("ç", "s")
        token = token.replace("qu", "k").replace("ss", "s").replace("rr", "r")
        token = re.sub(r"c(?=[ei])", "s", token)
        token = token.replace("c", "k")
        token = re.sub(r"g(?=[ei])", "j", token)
        token = token.replace("x", "x").replace("z", "s")
        if not token:
            continue
        kept = token[0] + "".join(ch for ch in token[1:] if ch not in "aeiou")
        deduped = "".join(ch for i, ch in enumerate(kept) if i == 0 or ch != kept[i - 1])
        codes.append(deduped.upper())
    if not codes:
        raise ValidationError("nome sem letras")
    return "".join(codes)


def person_name_similarity(name_a: str, name_b: str) -> dict[str, Any]:
    """Mede a similaridade entre dois nomes (tokens + fonética).

    Combina Jaccard de tokens (peso 0,5), razão de sequência do difflib
    (peso 0,3) e igualdade fonética Soundex/Metaphone (peso 0,2).
    Devolve ``score`` de 0 a 1, os componentes e os tokens em comum.
    """
    a = _validate_name(name_a, field="name_a")
    b = _validate_name(name_b, field="name_b")
    tokens_a = set(_tokens(a))
    tokens_b = set(_tokens(b))
    union = tokens_a | tokens_b
    jaccard = len(tokens_a & tokens_b) / len(union) if union else 0.0
    ratio = SequenceMatcher(None, _strip_accents(a.lower()), _strip_accents(b.lower())).ratio()
    phonetic = (
        person_name_phonetic_soundex(a) == person_name_phonetic_soundex(b)
        or person_name_phonetic_metaphone(a) == person_name_phonetic_metaphone(b)
    )
    score = round(0.5 * jaccard + 0.3 * ratio + 0.2 * (1.0 if phonetic else 0.0), 4)
    return {
        "score": score,
        "token_jaccard": round(jaccard, 4),
        "sequence_ratio": round(ratio, 4),
        "phonetic_match": phonetic,
        "shared_tokens": sorted(tokens_a & tokens_b),
    }


def _record_name(record: dict[str, Any]) -> str:
    """Extrai o nome de um registro (aceita ``name`` ou ``nome``)."""
    value = record.get("name", record.get("nome", ""))
    if not isinstance(value, str):
        raise ValidationError("registro sem nome válido")
    return value


def person_name_match_score(record_a: dict[str, Any], record_b: dict[str, Any]) -> dict[str, Any]:
    """Calcula o score de match entre dois registros de pessoa.

    Agrega similaridade de nome, igualdade de e-mail e de username,
    ano de nascimento e sobreposição de localização, com pesos
    renormalizados pelos campos presentes nos dois registros. Devolve
    ``score`` de 0 a 1, as ``evidence`` e o ``verdict`` ("match",
    "provavel", "fraco" ou "sem_match").
    """
    if not isinstance(record_a, dict) or not isinstance(record_b, dict):
        raise ValidationError("registros devem ser dicionários")
    name_sim = person_name_similarity(_record_name(record_a), _record_name(record_b))
    evidence: list[str] = [f"nome similar: {name_sim['score']}"]
    weighted = name_sim["score"] * 0.5
    weight_sum = 0.5
    email_a = _text(record_a.get("email")).lower()
    email_b = _text(record_b.get("email")).lower()
    if email_a and email_b:
        weight_sum += 0.2
        if email_a == email_b:
            weighted += 0.2
            evidence.append("mesmo e-mail")
        elif email_a.split("@")[0] == email_b.split("@")[0]:
            weighted += 0.1
            evidence.append("mesma parte local do e-mail")
    user_a = _text(record_a.get("username")).lower().lstrip("@")
    user_b = _text(record_b.get("username")).lower().lstrip("@")
    if user_a and user_b:
        weight_sum += 0.15
        if user_a == user_b:
            weighted += 0.15
            evidence.append("mesmo username")
    year_a = record_a.get("birth_year", record_a.get("ano_nascimento"))
    year_b = record_b.get("birth_year", record_b.get("ano_nascimento"))
    if year_a is not None and year_b is not None:
        weight_sum += 0.1
        if year_a == year_b:
            weighted += 0.1
            evidence.append("mesmo ano de nascimento")
    loc_a = set(_tokens(_record_text(record_a, "location", "localizacao")))
    loc_b = set(_tokens(_record_text(record_b, "location", "localizacao")))
    if loc_a and loc_b:
        weight_sum += 0.05
        overlap = len(loc_a & loc_b) / len(loc_a | loc_b)
        weighted += 0.05 * overlap
        if overlap:
            evidence.append("localização em comum")
    score = round(weighted / weight_sum, 4) if weight_sum else 0.0
    if score >= 0.8:
        verdict = "match"
    elif score >= 0.6:
        verdict = "provavel"
    elif score >= 0.4:
        verdict = "fraco"
    else:
        verdict = "sem_match"
    return {"score": score, "verdict": verdict, "evidence": evidence, "name_similarity": name_sim}


# ---------------------------------------------------------------------------
# IBGE (Censo): frequência e tendência de nomes


def _ibge_name_data(name: str, fetcher: Callable[..., FetchResult]) -> list[dict[str, Any]]:
    """Busca os dados brutos de um nome na API pública do IBGE."""
    first = person_name_parse(name)["first_name"].split()[0]
    url = "https://servicodados.ibge.gov.br/api/v2/censos/nomes/" + quote(_strip_accents(first), safe="")
    data, _result = _request_json(url, hosts=("servicodados.ibge.gov.br",), fetcher=fetcher)
    if data is None:
        return []
    if not isinstance(data, list):
        raise NetworkError("o IBGE devolveu dados de nome em formato inesperado")
    return [item for item in data if isinstance(item, dict)]


def _ibge_periods(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Agrega as frequências por período vindas do IBGE."""
    totals: Counter[str] = Counter()
    for item in items:
        for entry in item.get("res") or []:
            if isinstance(entry, dict) and isinstance(entry.get("periodo"), str):
                totals[entry["periodo"]] += int(entry.get("frequencia") or 0)
    periods = []
    for periodo, frequencia in sorted(totals.items()):
        match = re.match(r"(\d{4})", periodo)
        decade = int(match.group(1)) if match else None
        periods.append({"periodo": periodo, "decade": decade, "frequencia": frequencia})
    return periods


def person_name_census_frequency(name: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta a frequência de um nome no Censo IBGE (API pública).

    Usa o prenome (a API do IBGE é por primeiro nome) e soma as
    frequências de todos os períodos e sexos. Devolve ``found``,
    ``total_frequency``, ``by_sex`` e os períodos com frequência.
    """
    items = _ibge_name_data(name, _resolve_fetcher(fetcher))
    by_sex: dict[str, int] = {}
    for item in items:
        total = sum(int(entry.get("frequencia") or 0) for entry in item.get("res") or [] if isinstance(entry, dict))
        by_sex[_text(item.get("sexo"), 5) or "?"] = total
    periods = _ibge_periods(items)
    return {
        "name": person_name_parse(name)["first_name"].split()[0],
        "found": bool(items),
        "total_frequency": sum(by_sex.values()),
        "by_sex": by_sex,
        "periods": periods,
        "url": "https://servicodados.ibge.gov.br/api/v2/censos/nomes/"
        + quote(_strip_accents(person_name_parse(name)["first_name"].split()[0]), safe=""),
    }


def person_name_popularity_trend(name: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Calcula a tendência de um nome por década no Censo IBGE.

    Devolve a série por década, a década de pico e o crescimento entre a
    primeira e a última década com dados (None se não houver base).
    """
    items = _ibge_name_data(name, _resolve_fetcher(fetcher))
    periods = _ibge_periods(items)
    trend = [
        {"decade": entry["decade"], "frequency": entry["frequencia"]}
        for entry in periods
        if entry["decade"] is not None
    ]
    trend.sort(key=lambda item: item["decade"])
    peak = max(trend, key=lambda item: item["frequency"]) if trend else None
    growth = None
    if len(trend) >= 2 and trend[0]["frequency"] > 0:
        growth = round((trend[-1]["frequency"] - trend[0]["frequency"]) / trend[0]["frequency"], 4)
    return {
        "name": person_name_parse(name)["first_name"].split()[0],
        "found": bool(items),
        "trend": trend,
        "peak_decade": peak["decade"] if peak else None,
        "peak_frequency": peak["frequency"] if peak else 0,
        "growth": growth,
    }


# ---------------------------------------------------------------------------
# Detecção, partículas e transliteração


def person_name_compound_detect(name: str) -> dict[str, Any]:
    """Detecta se o prenome é composto (ex.: "Maria José", "João Pedro").

    Consulta uma lista curada de pares frequentes e, como fallback, aceita
    dois prenomes comuns seguidos. Devolve ``compound``, ``first_name`` e
    a ``confidence`` ("alta" para par curado, "media" para genérico).
    """
    value = _validate_name(name)
    tokens = _strip_accents(value.lower()).split()
    if len(tokens) < 2:
        return {"compound": False, "first_name": _title_token(tokens[0]) if tokens else "", "confidence": "alta"}
    pair = " ".join(tokens[:2])
    stripped_pairs = {_strip_accents(entry) for entry in _COMPOUND_PAIRS}
    if pair in stripped_pairs:
        first = " ".join(_title_token(tok) for tok in value.split()[:2])
        return {"compound": True, "first_name": first, "confidence": "alta"}
    if tokens[0] in _COMMON_FIRST_NAMES and tokens[1] in _COMMON_FIRST_NAMES:
        first = " ".join(_title_token(tok) for tok in value.split()[:2])
        return {"compound": True, "first_name": first, "confidence": "media"}
    return {"compound": False, "first_name": _title_token(value.split()[0]), "confidence": "alta"}


def person_name_suffix_detect(name: str) -> dict[str, Any]:
    """Detecta sufixos de nome (Filho, Neto, Júnior, Sobrinho, Segundo).

    Devolve ``suffix`` ("" quando não há), o ``base_name`` sem o sufixo e
    ``has_suffix``. Aceita também numerais romanos (II, III, IV).
    """
    value = _validate_name(name)
    tokens = value.split()
    last = tokens[-1].lower().strip(".,") if tokens else ""
    if last in _SUFFIXES:
        suffix = _SUFFIX_DISPLAY.get(last, _title_token(last))
        base = " ".join(tokens[:-1])
        return {"suffix": suffix, "base_name": person_name_normalize(base) if base else "", "has_suffix": True}
    return {"suffix": "", "base_name": person_name_normalize(value), "has_suffix": False}


def person_name_particle_normalize(name: str) -> dict[str, Any]:
    """Normaliza as partículas de um nome ("de", "da", "dos", "e").

    Devolve o ``name`` normalizado (partículas em minúsculo, resto em
    caixa de título) e a lista de ``particles`` encontradas, na ordem.
    """
    value = _validate_name(name)
    normalized = person_name_normalize(value)
    particles = [tok.lower() for tok in value.split() if tok.lower() in _PARTICLES]
    return {"name": normalized, "particles": particles}


def person_name_transliterate(name: str) -> str:
    """Translitera um nome para ASCII (remove acentos e cedilha).

    Usa decomposição NFKD e descarta marcas combinantes; "ç" vira "c",
    "ñ" vira "n". Devolve o nome em ASCII puro.
    """
    value = _validate_name(name)
    ascii_name = _strip_accents(value)
    ascii_name = ascii_name.replace("ß", "ss").replace("ø", "o").replace("Ø", "O")
    if not ascii_name.isascii():
        ascii_name = ascii_name.encode("ascii", errors="ignore").decode("ascii")
    return ascii_name


# ---------------------------------------------------------------------------
# URLs de busca


def person_name_search_urls(name: str) -> dict[str, str]:
    """Monta URLs de busca do nome nos principais buscadores públicos.

    Google, Bing, DuckDuckGo, Brave e Yandex. Só monta URLs — nenhuma
    requisição é feita aqui.
    """
    value = _validate_name(name)
    query = quote_plus(person_name_normalize(value))
    return {
        "google": f"https://www.google.com/search?q={query}",
        "bing": f"https://www.bing.com/search?q={query}",
        "duckduckgo": f"https://duckduckgo.com/?q={query}",
        "brave": f"https://search.brave.com/search?q={query}",
        "yandex": f"https://yandex.com/search/?text={query}",
    }


def person_name_quoted_search_urls(name: str, extra_terms: list[str] | None = None) -> dict[str, str]:
    """Monta buscas exatas do nome entre aspas, com operadores.

    Gera a busca exata no Google, a busca exata restrita ao LinkedIn, a
    busca exata em arquivos PDF e, quando ``extra_terms`` é informado, a
    busca exata combinada com os termos extras.
    """
    value = _validate_name(name)
    normalized = person_name_normalize(value)
    quoted = quote_plus(f'"{normalized}"')
    urls = {
        "google_exact": f"https://www.google.com/search?q={quoted}",
        "google_linkedin": f"https://www.google.com/search?q={quoted}+site%3Alinkedin.com",
        "google_pdf": f"https://www.google.com/search?q={quoted}+filetype%3Apdf",
        "bing_exact": f"https://www.bing.com/search?q={quoted}",
    }
    if extra_terms:
        if not isinstance(extra_terms, (list, tuple)) or not all(isinstance(t, str) and t.strip() for t in extra_terms):
            raise ValidationError("extra_terms deve ser uma lista de strings não vazias")
        combined = quote_plus(f'"{normalized}" ' + " ".join(term.strip() for term in extra_terms))
        urls["google_exact_terms"] = f"https://www.google.com/search?q={combined}"
    return urls


def person_name_username_candidates(name: str) -> list[str]:
    """Gera usernames prováveis a partir de um nome completo.

    Combina prenome e sobrenome com ponto, sublinhado, hífen ou nada,
    com iniciais ("p.silva", "psilva", "pablo.s"). Tudo em minúsculo e
    ASCII. Sem duplicatas, no máximo 30.
    """
    parsed = person_name_parse(name)
    first = _strip_accents(parsed["first_name"].split()[0].lower())
    surnames = [_strip_accents(tok.lower()) for tok in parsed["surnames"]]
    if not surnames:
        return [first]
    last = surnames[-1]
    middle = surnames[0] if len(surnames) > 1 else ""
    candidates: list[str] = []
    for candidate in (
        f"{first}.{last}",
        f"{first}_{last}",
        f"{first}-{last}",
        f"{first}{last}",
        f"{first[0]}.{last}",
        f"{first[0]}{last}",
        f"{first}.{last[0]}",
        f"{first}{last[0]}",
        f"{last}.{first}",
        f"{last}_{first}",
        f"{first}.{middle}.{last}" if middle else "",
        f"{first}.{middle[0]}.{last}" if middle else "",
        f"{first}{middle[0]}{last}" if middle else "",
    ):
        if candidate and candidate not in candidates:
            candidates.append(candidate)
    return candidates[:30]


def person_name_social_handle_candidates(name: str) -> dict[str, list[str]]:
    """Gera handles prováveis por plataforma a partir de um nome.

    Devolve, para cada plataforma (instagram, x, github, linkedin,
    tiktok, telegram, threads, bluesky), até 3 handles derivados dos
    usernames prováveis. Só monta candidatos — não verifica existência.
    """
    usernames = person_name_username_candidates(name)
    platforms = ("instagram", "x", "github", "linkedin", "tiktok", "telegram", "threads", "bluesky")
    return {platform: usernames[:3] for platform in platforms}


# ---------------------------------------------------------------------------
# Registros: ligação, conflitos, dedupe, alias, identidade


def person_record_link(record_a: dict[str, Any], record_b: dict[str, Any]) -> dict[str, Any]:
    """Liga dois registros da mesma pessoa, com evidências e conflitos.

    Usa o score de match: score >= 0,6 liga os registros. Devolve
    ``linked``, ``score``, ``verdict``, ``evidence`` e os ``conflicts``
    detectados entre os dois registros.
    """
    match = person_name_match_score(record_a, record_b)
    conflicts = person_record_conflict_detect(record_a, record_b)
    linked = match["score"] >= 0.6 and not conflicts["has_conflict"]
    if conflicts["has_conflict"] and match["score"] >= 0.8:
        linked = True
    return {
        "linked": linked,
        "score": match["score"],
        "verdict": match["verdict"],
        "evidence": match["evidence"],
        "conflicts": conflicts["conflicts"],
    }


def person_record_conflict_detect(record_a: dict[str, Any], record_b: dict[str, Any]) -> dict[str, Any]:
    """Detecta conflitos entre dois registros da mesma pessoa.

    Compara nome (similaridade baixa), e-mail, username, ano de
    nascimento e localização. Cada conflito traz ``field``, os valores
    ``a`` e ``b`` e a ``severity`` ("alta" para e-mail e ano, "media"
    para nome e localização, "baixa" para username).
    """
    if not isinstance(record_a, dict) or not isinstance(record_b, dict):
        raise ValidationError("registros devem ser dicionários")
    conflicts: list[dict[str, Any]] = []
    name_sim = person_name_similarity(_record_name(record_a), _record_name(record_b))
    if name_sim["score"] < 0.5:
        conflicts.append({
            "field": "name",
            "a": _record_name(record_a),
            "b": _record_name(record_b),
            "severity": "media",
            "detail": f"similaridade de nome baixa: {name_sim['score']}",
        })
    email_a = _text(record_a.get("email")).lower()
    email_b = _text(record_b.get("email")).lower()
    if email_a and email_b and email_a != email_b:
        conflicts.append({"field": "email", "a": email_a, "b": email_b, "severity": "alta", "detail": "e-mails diferentes"})
    user_a = _text(record_a.get("username")).lower().lstrip("@")
    user_b = _text(record_b.get("username")).lower().lstrip("@")
    if user_a and user_b and user_a != user_b:
        conflicts.append({"field": "username", "a": user_a, "b": user_b, "severity": "baixa", "detail": "usernames diferentes"})
    year_a = record_a.get("birth_year", record_a.get("ano_nascimento"))
    year_b = record_b.get("birth_year", record_b.get("ano_nascimento"))
    if year_a is not None and year_b is not None and year_a != year_b:
        conflicts.append({"field": "birth_year", "a": year_a, "b": year_b, "severity": "alta", "detail": "anos de nascimento diferentes"})
    loc_a = set(_tokens(_record_text(record_a, "location", "localizacao")))
    loc_b = set(_tokens(_record_text(record_b, "location", "localizacao")))
    if loc_a and loc_b and not (loc_a & loc_b):
        conflicts.append({
            "field": "location",
            "a": _record_text(record_a, "location", "localizacao"),
            "b": _record_text(record_b, "location", "localizacao"),
            "severity": "media",
            "detail": "localizações sem token em comum",
        })
    return {"conflicts": conflicts, "count": len(conflicts), "has_conflict": bool(conflicts)}


def person_record_dedupe(records: list[dict[str, Any]], threshold: float = 0.8) -> dict[str, Any]:
    """Remove registros duplicados da mesma pessoa por similaridade.

    Compara cada registro com os representantes já mantidos; quando o
    score de match atinge o ``threshold`` (padrão 0,8), o registro é
    descartado como duplicata do grupo. Devolve os registros mantidos,
    os removidos e os grupos de duplicatas.
    """
    if not isinstance(records, list):
        raise ValidationError("records deve ser uma lista")
    if len(records) > _MAX_RECORDS:
        raise ValidationError(f"records excede {_MAX_RECORDS} itens")
    if not 0.0 < threshold <= 1.0:
        raise ValidationError("threshold deve estar entre 0 (exclusive) e 1")
    kept: list[dict[str, Any]] = []
    removed: list[dict[str, Any]] = []
    groups: list[list[int]] = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValidationError("cada registro deve ser um dicionário")
        _record_name(record)
        duplicate_of: int | None = None
        for kept_index, kept_record in enumerate(kept):
            if person_name_match_score(record, kept_record)["score"] >= threshold:
                duplicate_of = kept_index
                break
        if duplicate_of is None:
            kept.append(record)
            groups.append([index])
        else:
            removed.append(record)
            groups[duplicate_of].append(index)
    return {"records": kept, "removed": removed, "groups": groups, "removed_count": len(removed)}


def person_alias_evidence(record: dict[str, Any]) -> list[dict[str, Any]]:
    """Coleta evidências de alias de uma pessoa (apelido, username antigo).

    Agrega apelidos declarados, usernames, partes locais de e-mails,
    nomes anteriores e apelidos derivados do prenome. Cada evidência
    traz ``alias``, ``source`` e ``confidence`` (0 a 1).
    """
    if not isinstance(record, dict):
        raise ValidationError("record deve ser um dicionário")
    name = _record_name(record)
    aliases: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(alias: Any, source: str, confidence: float) -> None:
        value = _text(alias).strip()
        if value and value.lower() not in seen and value.lower() != _strip_accents(name.lower()):
            seen.add(value.lower())
            aliases.append({"alias": value, "source": source, "confidence": confidence})

    for nickname in record.get("nicknames", record.get("apelidos", [])) or []:
        _add(nickname, "nickname", 0.9)
    for username in record.get("usernames", []) or []:
        _add(username, "username", 0.8)
    if record.get("username"):
        _add(record["username"], "username", 0.8)
    for email in record.get("emails", []) or []:
        if isinstance(email, str) and "@" in email:
            _add(email.split("@")[0], "email", 0.6)
    if record.get("email") and isinstance(record["email"], str) and "@" in record["email"]:
        _add(record["email"].split("@")[0], "email", 0.6)
    for previous in record.get("previous_names", record.get("nomes_anteriores", [])) or []:
        _add(previous, "previous_name", 0.85)
    for nickname in person_name_nickname_candidates(name):
        _add(nickname, "derivado", 0.5)
    return aliases


def person_identity_score(record: dict[str, Any]) -> dict[str, Any]:
    """Calcula o score consolidado de identidade de uma pessoa.

    Pontua a completude do registro (nome, e-mail, username, localização,
    bio, ano de nascimento, links e foto) de 0 a 100 e classifica o
    nível ("alto" >= 80, "medio" >= 50, "baixo" abaixo disso). Devolve o
    score, o nível e as listas de campos presentes e ausentes.
    """
    if not isinstance(record, dict):
        raise ValidationError("record deve ser um dicionário")
    _record_name(record)
    weights = {
        "name": 20, "email": 15, "username": 15, "location": 10,
        "bio": 10, "birth_year": 10, "links": 10, "photo": 10,
    }
    present: list[str] = []
    missing: list[str] = []
    score = 0
    checks = {
        "name": bool(_text(record.get("name", record.get("nome"))).strip()),
        "email": bool(_text(record.get("email")).strip()),
        "username": bool(_text(record.get("username")).strip()),
        "location": bool(_text(record.get("location", record.get("localizacao"))).strip()),
        "bio": bool(_text(record.get("bio")).strip()),
        "birth_year": record.get("birth_year", record.get("ano_nascimento")) is not None,
        "links": bool(record.get("links") or record.get("urls")),
        "photo": bool(_text(record.get("photo", record.get("avatar_url"))).strip()),
    }
    for field, weight in weights.items():
        if checks[field]:
            score += weight
            present.append(field)
        else:
            missing.append(field)
    if score >= 80:
        level = "alto"
    elif score >= 50:
        level = "medio"
    else:
        level = "baixo"
    return {"score": score, "level": level, "present": present, "missing": missing}


# ---------------------------------------------------------------------------
# Linha do tempo e atividade pública


def person_timeline_build(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Monta a linha do tempo de uma pessoa a partir de eventos públicos.

    Cada evento traz ``date`` (AAAA, AAAA-MM ou AAAA-MM-DD), ``title`` e,
    opcionalmente, ``source`` e ``kind``. Valida as datas, ordena
    cronologicamente e devolve os eventos, o intervalo, a contagem por
    ano e o tamanho do período coberto.
    """
    if not isinstance(events, list):
        raise ValidationError("events deve ser uma lista")
    if len(events) > _MAX_EVENTS:
        raise ValidationError(f"events excede {_MAX_EVENTS} itens")
    parsed: list[dict[str, Any]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValidationError("cada evento deve ser um dicionário")
        date = event.get("date", event.get("data", ""))
        title = _text(event.get("title", event.get("titulo"))).strip()
        if not isinstance(date, str) or not _DATE_RE.match(date):
            raise ValidationError(f"data de evento inválida: {date!r} (use AAAA, AAAA-MM ou AAAA-MM-DD)")
        if not title:
            raise ValidationError("evento sem título")
        parsed.append({
            "date": date,
            "title": title,
            "source": _text(event.get("source", event.get("fonte"))),
            "kind": _text(event.get("kind", event.get("tipo"))),
        })
    parsed.sort(key=lambda item: item["date"])
    by_year: dict[str, int] = {}
    for event in parsed:
        by_year[event["date"][:4]] = by_year.get(event["date"][:4], 0) + 1
    span = 0
    if len(parsed) >= 2:
        span = int(parsed[-1]["date"][:4]) - int(parsed[0]["date"][:4])
    return {
        "events": parsed,
        "count": len(parsed),
        "start": parsed[0]["date"] if parsed else "",
        "end": parsed[-1]["date"] if parsed else "",
        "by_year": by_year,
        "span_years": span,
    }


def _post_hour(post: dict[str, Any]) -> int:
    """Extrai a hora (0-23, UTC) de um post público."""
    if "hour" in post and post["hour"] is not None:
        hour = post["hour"]
        if isinstance(hour, int) and 0 <= hour <= 23:
            return hour
        raise ValidationError(f"hora inválida: {hour!r}")
    timestamp = post.get("timestamp", post.get("created_at", post.get("data", "")))
    if not isinstance(timestamp, str) or not timestamp.strip():
        raise ValidationError("post sem timestamp nem hour")
    text = timestamp.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValidationError(f"timestamp inválido: {timestamp!r}") from exc
    return parsed.hour


def person_activity_hours(posts: list[dict[str, Any]]) -> dict[str, Any]:
    """Monta o histograma de horários de atividade pública (UTC).

    Aceita posts com ``timestamp`` ISO ou ``hour`` (0-23). Devolve o
    histograma por hora, a hora de pico, o total e a distribuição por
    período do dia (madrugada, manhã, tarde, noite).
    """
    if not isinstance(posts, list) or not posts:
        raise ValidationError("posts deve ser uma lista não vazia")
    if len(posts) > _MAX_TEXTS:
        raise ValidationError(f"posts excede {_MAX_TEXTS} itens")
    histogram: dict[str, int] = {str(hour): 0 for hour in range(24)}
    by_period: dict[str, int] = {label: 0 for _, _, label in _PERIODS}
    for post in posts:
        if not isinstance(post, dict):
            raise ValidationError("cada post deve ser um dicionário")
        hour = _post_hour(post)
        histogram[str(hour)] += 1
        for start, end, label in _PERIODS:
            if start <= hour <= end:
                by_period[label] += 1
                break
    peak_hour = max(range(24), key=lambda hour: histogram[str(hour)])
    peak_label = next(label for start, end, label in _PERIODS if start <= peak_hour <= end)
    return {
        "histogram": histogram,
        "peak_hour": peak_hour,
        "peak_period": peak_label,
        "total": len(posts),
        "by_period": by_period,
    }


def person_timezone_infer(posts: list[dict[str, Any]]) -> dict[str, Any]:
    """Infere o fuso horário provável a partir da atividade pública.

    Heurística: o pico de atividade costuma cair por volta das 14h no
    horário local; o deslocamento é a diferença entre 14h e a hora de
    pico em UTC. A confiança cresce com a concentração de posts na hora
    de pico. Devolve ``offset_hours`` (UTC-12 a UTC+14), a hora de pico
    em UTC e a confiança.
    """
    activity = person_activity_hours(posts)
    peak_hour = activity["peak_hour"]
    offset = 14 - peak_hour
    while offset > 14:
        offset -= 24
    while offset < -12:
        offset += 24
    concentration = activity["histogram"][str(peak_hour)] / activity["total"] if activity["total"] else 0.0
    confidence = round(min(1.0, concentration * 3), 4)
    return {
        "offset_hours": offset,
        "peak_hour_utc": peak_hour,
        "assumed_local_peak": 14,
        "confidence": confidence,
        "total_posts": activity["total"],
        "note": "heurística: assume pico de atividade às 14h no horário local",
    }


def person_language_profile(texts: list[str]) -> dict[str, Any]:
    """Monta o perfil de idiomas usados em posts públicos.

    Conta stopwords de português, inglês e espanhol nos textos e
    devolve a participação de cada idioma, o idioma dominante e o total
    de palavras analisadas. Textos sem stopwords conhecida viram
    "indefinido".
    """
    if not isinstance(texts, list) or not texts:
        raise ValidationError("texts deve ser uma lista não vazia de strings")
    if len(texts) > _MAX_TEXTS:
        raise ValidationError(f"texts excede {_MAX_TEXTS} itens")
    counts: Counter[str] = Counter()
    total_words = 0
    for text in texts:
        if not isinstance(text, str):
            raise ValidationError("cada texto deve ser uma string")
        words = _tokens(text)
        total_words += len(words)
        word_set = set(words)
        for language, stopwords in _STOPWORDS.items():
            counts[language] += len(word_set & stopwords)
    total_hits = sum(counts.values())
    languages = {
        language: round(counts[language] / total_hits, 4) if total_hits else 0.0
        for language in ("pt", "en", "es")
    }
    dominant = max(languages, key=lambda lang: languages[lang]) if total_hits else "indefinido"
    return {"languages": languages, "dominant": dominant, "total_words": total_words, "stopword_hits": total_hits}


def person_writing_style_fingerprint(texts: list[str]) -> dict[str, Any]:
    """Calcula o fingerprint estilométrico de textos públicos.

    Mede palavras por texto, tamanho médio de palavra e de frase,
    pontuação (! ? , ...), proporção de maiúsculas e de dígitos, uso de
    emoji e riqueza de vocabulário (type-token ratio). Devolve as
    métricas arredondadas; não identifica ninguém sozinho.
    """
    if not isinstance(texts, list) or not texts:
        raise ValidationError("texts deve ser uma lista não vazia de strings")
    if len(texts) > _MAX_TEXTS:
        raise ValidationError(f"texts excede {_MAX_TEXTS} itens")
    total_words = 0
    total_chars = 0
    word_lengths: list[int] = []
    sentence_lengths: list[int] = []
    all_words: list[str] = []
    punctuation: Counter[str] = Counter()
    upper_chars = 0
    digit_chars = 0
    emoji_chars = 0
    for text in texts:
        if not isinstance(text, str):
            raise ValidationError("cada texto deve ser uma string")
        words = re.findall(r"\S+", text)
        total_words += len(words)
        all_words.extend(word.lower() for word in words)
        word_lengths.extend(len(word.strip(".,!?;:")) for word in words)
        sentences = [s for s in re.split(r"[.!?]+", text) if s.strip()]
        sentence_lengths.extend(len(re.findall(r"\S+", sentence)) for sentence in sentences)
        for char in text:
            total_chars += 1
            if char in "!?.,;:":
                punctuation[char] += 1
            if char.isupper():
                upper_chars += 1
            if char.isdigit():
                digit_chars += 1
            if ord(char) >= 0x1F300 or 0x2600 <= ord(char) <= 0x27BF:
                emoji_chars += 1
    count = len(texts)
    unique_words = len(set(all_words))
    return {
        "texts": count,
        "avg_words_per_text": round(total_words / count, 2),
        "avg_word_length": round(sum(word_lengths) / len(word_lengths), 2) if word_lengths else 0.0,
        "avg_sentence_length": round(sum(sentence_lengths) / len(sentence_lengths), 2) if sentence_lengths else 0.0,
        "punctuation": dict(punctuation),
        "uppercase_ratio": round(upper_chars / total_chars, 4) if total_chars else 0.0,
        "digit_ratio": round(digit_chars / total_chars, 4) if total_chars else 0.0,
        "emoji_count": emoji_chars,
        "vocabulary_richness": round(unique_words / total_words, 4) if total_words else 0.0,
        "unique_words": unique_words,
        "total_words": total_words,
    }


# ---------------------------------------------------------------------------
# Indícios: localização, emprego, formação, relações


def person_location_hints(record: dict[str, Any]) -> dict[str, Any]:
    """Coleta indícios de localização a partir de dados públicos do perfil.

    Usa o campo de localização, menções a estados/cidades brasileiros
    na bio, o fuso horário, o idioma dominante e o TLD do e-mail.
    Cada indício traz ``value``, ``source`` e ``confidence``.
    """
    if not isinstance(record, dict):
        raise ValidationError("record deve ser um dicionário")
    hints: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(value: str, source: str, confidence: float) -> None:
        key = (value.lower(), source)
        if value.strip() and key not in seen:
            seen.add(key)
            hints.append({"value": value.strip(), "source": source, "confidence": confidence})

    location = _text(record.get("location", record.get("localizacao"))).strip()
    if location:
        _add(location, "perfil", 0.9)
    bio = _record_text(record, "bio", "about", "description")
    bio_lower = _strip_accents(bio.lower())
    for place in _BR_PLACES:
        if place in bio_lower:
            display = " ".join(word if word in _PARTICLES else word.capitalize() for word in place.split())
            _add(display, "bio", 0.6)
    timezone = _text(record.get("timezone", record.get("fuso_horario"))).strip()
    if timezone:
        region = timezone.split("/", 1)[-1].replace("_", " ")
        _add(f"Fuso {timezone} ({region})", "timezone", 0.5)
    language = _text(record.get("language", record.get("idioma"))).strip().lower()
    if language in ("pt", "português", "portugues"):
        _add("Brasil ou Portugal (idioma português)", "idioma", 0.4)
    email = _text(record.get("email")).strip().lower()
    if email.endswith(".br"):
        _add("Brasil (e-mail .br)", "email", 0.7)
    return {"hints": hints, "candidates": [hint["value"] for hint in hints]}


def person_location_consistency(record_or_hints: dict[str, Any] | list[dict[str, Any]]) -> dict[str, Any]:
    """Mede a consistência entre os indícios de localização de uma pessoa.

    Aceita um registro (extrai os indícios) ou uma lista de indícios.
    Agrupa os valores por país/região inferido e devolve a consistência
    (fração do maior grupo), os grupos que concordam e os divergentes.
    """
    if isinstance(record_or_hints, dict):
        hints = person_location_hints(record_or_hints)["hints"]
    elif isinstance(record_or_hints, list):
        hints = record_or_hints
    else:
        raise ValidationError("esperado um registro ou uma lista de indícios")
    values = [_text(hint.get("value")) for hint in hints if isinstance(hint, dict)]
    if len(values) < 2:
        return {"consistency": 1.0 if values else 0.0, "agreeing": values, "disagreeing": [], "verdict": "insuficiente"}
    groups: dict[str, list[str]] = {}
    for value in values:
        normalized = _strip_accents(value.lower())
        if "brasil" in normalized or ".br" in normalized or "sao paulo" in normalized or "rio de janeiro" in normalized:
            key = "brasil"
        elif "portugal" in normalized:
            key = "portugal"
        else:
            key = normalized.split("(")[0].strip()
        groups.setdefault(key, []).append(value)
    largest = max(groups.values(), key=len)
    consistency = round(len(largest) / len(values), 4)
    agreeing = largest
    disagreeing = [value for value in values if value not in agreeing]
    if consistency >= 0.8:
        verdict = "consistente"
    elif consistency >= 0.5:
        verdict = "parcial"
    else:
        verdict = "inconsistente"
    return {"consistency": consistency, "agreeing": agreeing, "disagreeing": disagreeing, "verdict": verdict}


def person_employment_hints(record: dict[str, Any]) -> dict[str, Any]:
    """Coleta indícios de emprego a partir de dados públicos do perfil.

    Procura cargos na bio, padrões como "trabalho na X" ou "@empresa" e
    domínios de e-mail corporativos (fora dos provedores gratuitos).
    Devolve os indícios, os cargos e os domínios corporativos.
    """
    if not isinstance(record, dict):
        raise ValidationError("record deve ser um dicionário")
    text = _record_text(record, "bio", "about", "description", "headline", "company", "empresa")
    text_lower = _strip_accents(text.lower())
    hints: list[dict[str, Any]] = []
    job_titles = [title for title in _JOB_TITLES if title in text_lower]
    for title in job_titles:
        hints.append({"value": title, "source": "bio", "confidence": 0.7})
    company_match = re.search(r"(?:trabalho (?:na|no|em)|@)\s*([A-Za-zÀ-ÖØ-öø-ÿ0-9][A-Za-zÀ-ÖØ-öø-ÿ0-9 .&-]{1,60})", text, flags=re.IGNORECASE)
    if company_match:
        hints.append({"value": company_match.group(1).strip(" ."), "source": "bio", "confidence": 0.6})
    company = _text(record.get("company", record.get("empresa"))).strip()
    if company:
        hints.append({"value": company, "source": "perfil", "confidence": 0.9})
    company_domains: list[str] = []
    email = _text(record.get("email")).strip().lower()
    if "@" in email:
        domain = email.split("@", 1)[1]
        if domain and domain not in _FREE_EMAIL_DOMAINS:
            company_domains.append(domain)
            hints.append({"value": domain, "source": "email", "confidence": 0.6})
    return {"hints": hints, "job_titles": job_titles, "company_domains": company_domains}


def person_education_hints(record: dict[str, Any]) -> dict[str, Any]:
    """Coleta indícios de formação a partir de dados públicos do perfil.

    Procura graus (graduação, mestrado, doutorado, PhD, MBA), menções a
    universidade/faculdade, domínios .edu e links para o Lattes. Devolve
    os indícios e os graus encontrados.
    """
    if not isinstance(record, dict):
        raise ValidationError("record deve ser um dicionário")
    text = _record_text(record, "bio", "about", "description", "education", "formacao")
    text_lower = _strip_accents(text.lower())
    hints: list[dict[str, Any]] = []
    degrees = [keyword for keyword in _EDU_KEYWORDS if keyword in text_lower]
    for degree in degrees:
        hints.append({"value": degree, "source": "bio", "confidence": 0.6})
    email = _text(record.get("email")).strip().lower()
    if email.endswith(".edu") or ".edu." in email:
        hints.append({"value": email.split("@", 1)[1], "source": "email", "confidence": 0.8})
    links = record.get("links", record.get("urls", [])) or []
    if isinstance(links, str):
        links = [links]
    for link in links:
        if isinstance(link, str) and "lattes" in link.lower():
            hints.append({"value": link, "source": "link", "confidence": 0.9})
    institution_match = re.search(r"(universidade|faculdade|instituto)\s+(?:federal\s+)?(?:de\s+|do\s+|da\s+)?([A-Za-zÀ-ÖØ-öø-ÿ ]{2,40})", text, flags=re.IGNORECASE)
    if institution_match:
        hints.append({"value": institution_match.group(0).strip(), "source": "bio", "confidence": 0.7})
    return {"hints": hints, "degrees": degrees}


def person_relationship_graph_local(interactions: list[dict[str, Any]]) -> dict[str, Any]:
    """Monta o grafo local de relações a partir de interações públicas.

    Aceita interações ``{"from", "to", "kind"}`` ou posts com ``author``
    e ``mentions``. Agrega arestas por par e tipo, conta o grau de cada
    nó e devolve nós, arestas, contatos principais e totais.
    """
    if not isinstance(interactions, list):
        raise ValidationError("interactions deve ser uma lista")
    if len(interactions) > _MAX_RECORDS:
        raise ValidationError(f"interactions excede {_MAX_RECORDS} itens")
    edge_counts: Counter[tuple[str, str, str]] = Counter()
    degree: Counter[str] = Counter()
    for item in interactions:
        if not isinstance(item, dict):
            raise ValidationError("cada interação deve ser um dicionário")
        pairs: list[tuple[str, str, str]] = []
        if "mentions" in item:
            author = _text(item.get("author")).strip()
            if not author:
                raise ValidationError("post com mentions precisa de author")
            for mention in item.get("mentions") or []:
                target = _text(mention).strip().lstrip("@")
                if target:
                    pairs.append((author, target, "mention"))
        else:
            source = _text(item.get("from", item.get("source"))).strip()
            target = _text(item.get("to", item.get("target"))).strip()
            kind = _text(item.get("kind", item.get("tipo"))).strip() or "interacao"
            if not source or not target:
                raise ValidationError("interação precisa de origem e destino")
            pairs.append((source, target, kind))
        for source, target, kind in pairs:
            edge_counts[(source, target, kind)] += 1
            degree[source] += 1
            degree[target] += 1
    nodes = sorted(degree)
    edges = [
        {"from": source, "to": target, "kind": kind, "weight": weight}
        for (source, target, kind), weight in sorted(edge_counts.items())
    ]
    top_contacts = [{"node": node, "degree": count} for node, count in degree.most_common(10)]
    return {"nodes": nodes, "edges": edges, "top_contacts": top_contacts, "node_count": len(nodes), "edge_count": len(edges)}


# ---------------------------------------------------------------------------
# URLs de busca pública (registros, tribunais, notícias, acadêmico)


def person_public_records_search_urls(name: str) -> dict[str, str]:
    """Monta URLs de busca do nome em registros públicos brasileiros.

    Diário Oficial da União (in.gov.br), busca web restrita ao Diário
    Oficial e ao Jusbrasil (acórdãos e andamentos públicos). Só monta
    URLs — nenhuma requisição é feita aqui.
    """
    value = _validate_name(name)
    normalized = person_name_normalize(value)
    query = quote_plus(normalized)
    return {
        "dou": f"https://www.in.gov.br/consulta/-/buscar/dou?q={query}",
        "dou_google": f"https://www.google.com/search?q={quote_plus(chr(34) + normalized + chr(34))}+site%3Ain.gov.br",
        "jusbrasil": f"https://www.jusbrasil.com.br/busca?q={query}",
        "diario_oficial_sp": f"https://www.google.com/search?q={quote_plus(chr(34) + normalized + chr(34))}+site%3Adosp.com.br",
    }


def person_court_search_urls(name: str) -> dict[str, str]:
    """Monta URLs de busca do nome em tribunais (consulta pública).

    Buscas restritas aos portais do STF, STJ, TJSP e TJRJ e ao Jusbrasil.
    Só monta URLs — nenhuma requisição é feita aqui.
    """
    value = _validate_name(name)
    normalized = person_name_normalize(value)
    quoted = quote_plus(f'"{normalized}"')
    return {
        "stf": f"https://www.google.com/search?q={quoted}+site%3Astf.jus.br",
        "stj": f"https://www.google.com/search?q={quoted}+site%3Astj.jus.br",
        "tjsp": f"https://www.google.com/search?q={quoted}+site%3Atjsp.jus.br",
        "tjrj": f"https://www.google.com/search?q={quoted}+site%3Atjrj.jus.br",
        "jusbrasil": f"https://www.jusbrasil.com.br/busca?q={quote_plus(normalized)}",
    }


def person_news_search_urls(name: str) -> dict[str, str]:
    """Monta URLs de busca do nome em notícias (Google, Bing, DuckDuckGo)."""
    value = _validate_name(name)
    query = quote_plus(person_name_normalize(value))
    return {
        "google_news": f"https://news.google.com/search?q={query}",
        "bing_news": f"https://www.bing.com/news/search?q={query}",
        "duckduckgo_news": f"https://duckduckgo.com/?q={query}&iar=news&iax=news&ia=news",
        "google_news_exact": f"https://news.google.com/search?q={quote_plus(chr(34) + person_name_normalize(value) + chr(34))}",
    }


def person_academic_search_urls(name: str) -> dict[str, str]:
    """Monta URLs de busca acadêmica do nome (Scholar, Semantic Scholar, OpenAlex, Crossref)."""
    value = _validate_name(name)
    normalized = person_name_normalize(value)
    query = quote_plus(normalized)
    return {
        "google_scholar": person_google_scholar_url(normalized),
        "semantic_scholar": f"https://www.semanticscholar.org/search?q={query}&sort=relevance",
        "openalex": f"https://openalex.org/authors?search={query}",
        "crossref": f"https://search.crossref.org/?q={query}",
    }


def person_lattes_search_url(name: str) -> str:
    """Monta a URL de busca do nome no Currículo Lattes (CNPq).

    Devolve a página pública de busca textual do CNPq; a busca em si é
    feita no portal, sem autenticação.
    """
    _validate_name(name)
    return "https://buscatextual.cnpq.br/buscatextual/busca.do?metodo=apresentar"


def person_google_scholar_url(name: str) -> str:
    """Monta a URL de busca do autor no Google Scholar (busca por autor)."""
    value = _validate_name(name)
    query = quote_plus(f'author:"{person_name_normalize(value)}"')
    return f"https://scholar.google.com/scholar?q={query}"


def person_researchgate_search_url(name: str) -> str:
    """Monta a URL de busca do nome no ResearchGate."""
    value = _validate_name(name)
    return "https://www.researchgate.net/search/researcher?q=" + quote_plus(person_name_normalize(value))


def person_linkedin_search_url(name: str) -> str:
    """Monta a URL de busca web pública do nome no LinkedIn."""
    value = _validate_name(name)
    return "https://www.linkedin.com/search/results/people/?keywords=" + quote_plus(person_name_normalize(value))


# ---------------------------------------------------------------------------
# ORCID (API pública)


def person_orcid_public(orcid: str, fetcher: Callable[..., FetchResult] | None = None) -> dict[str, Any]:
    """Consulta o perfil público de uma pessoa no ORCID (API pública).

    Valida o formato do ORCID iD (0000-0002-1825-0097) e lê nome,
    biografia e palavras-chave do registro público. Devolve ``exists``
    False quando o ORCID não existe (HTTP 404).
    """
    if not isinstance(orcid, str) or not _ORCID_RE.match(orcid.strip()):
        raise ValidationError("orcid inválido: use o formato 0000-0002-1825-0097")
    orcid_id = orcid.strip()
    data, result = _request_json(
        f"https://pub.orcid.org/v3.0/{orcid_id}/person",
        hosts=("pub.orcid.org",),
        fetcher=_resolve_fetcher(fetcher),
        headers={"Accept": "application/json"},
    )
    if data is None:
        return {"exists": False, "orcid": orcid_id, "status": result.status, "url": result.final_url}
    if not isinstance(data, dict):
        raise NetworkError("o ORCID devolveu um perfil em formato inesperado")
    name_data = data.get("name") or {}
    given = _text((name_data.get("given-names") or {}).get("value")) if isinstance(name_data, dict) else ""
    family = _text((name_data.get("family-name") or {}).get("value")) if isinstance(name_data, dict) else ""
    biography = _text((data.get("biography") or {}).get("content"), 1000) if isinstance(data.get("biography"), dict) else ""
    keywords: list[str] = []
    keywords_data = data.get("keywords") or {}
    if isinstance(keywords_data, dict):
        for item in keywords_data.get("keyword") or []:
            if isinstance(item, dict) and item.get("content"):
                keywords.append(_text(item.get("content"), 100))
    return {
        "exists": True,
        "orcid": orcid_id,
        "given_names": given,
        "family_name": family,
        "full_name": f"{given} {family}".strip(),
        "biography": biography,
        "keywords": keywords,
        "url": result.final_url,
    }


def person_orcid_search(name: str, fetcher: Callable[..., FetchResult] | None = None) -> list[dict[str, Any]]:
    """Busca uma pessoa por nome no ORCID (API pública de busca).

    Devolve até 10 resultados com ORCID iD, prenome e sobrenome de cada
    registro público encontrado.
    """
    value = _validate_name(name)
    query = urlencode({"q": f'"{person_name_normalize(value)}"', "rows": "10"})
    data, _result = _request_json(
        f"https://pub.orcid.org/v3.0/search/?{query}",
        hosts=("pub.orcid.org",),
        fetcher=_resolve_fetcher(fetcher),
        headers={"Accept": "application/json"},
    )
    if data is None:
        return []
    if not isinstance(data, dict):
        raise NetworkError("o ORCID devolveu uma busca em formato inesperado")
    results_raw = data.get("result")
    if results_raw is None:
        return []
    if not isinstance(results_raw, list):
        raise NetworkError("o ORCID devolveu uma busca em formato inesperado")
    results: list[dict[str, Any]] = []
    for item in results_raw:
        if not isinstance(item, dict):
            continue
        identifier = item.get("orcid-identifier") or {}
        results.append({
            "orcid": _text(identifier.get("path"), 25) if isinstance(identifier, dict) else "",
            "given_names": _text(item.get("given-names"), 200),
            "family_name": _text(item.get("family-name"), 200),
        })
    return results
