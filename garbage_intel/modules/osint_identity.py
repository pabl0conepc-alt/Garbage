"""Correlação de identidade e pessoas (OSINT passivo, grupo A).

Correlaciona perfis de fontes públicas a partir de dados que o próprio
operador já possui (usernames, e-mails, telefones, avatares, textos e
horários de atividade), agrupa perfis da mesma pessoa, desambigua
homônimos, detecta inconsistências e monta relatórios com proveniência.

Limitação LGPD: este módulo só agrega e compara identificadores que o
operador obteve de fontes públicas e lícitas. Nada aqui acessa dado
restrito, burla autenticação ou coleta dado de forma furtiva; os scores
são indícios estatísticos, não prova de identidade, e o operador é
responsável por usar o resultado dentro da lei. Funções de relatório
incluem redação de PII e verificação de minimização de dados.

Tudo é offline: nenhuma função faz rede. As funções que montam URLs de
busca (``identity_search_dorking``, ``identity_image_search_urls`` e
``identity_news_monitor_urls``) só devolvem URLs públicas para o operador
abrir no navegador; nada é buscado aqui.
"""

from __future__ import annotations

import copy
import difflib
import hashlib
import math
import re
import unicodedata
from datetime import date, datetime
from typing import Any
from urllib.parse import quote_plus, urlencode

from ..errors import ValidationError

__all__ = [
    "identity_correlate_username_email",
    "identity_correlate_email_phone",
    "identity_correlate_phone_username",
    "identity_correlate_avatar",
    "identity_correlate_writing_style",
    "identity_correlate_timezone",
    "identity_correlate_language",
    "identity_correlate_location",
    "identity_evidence_collect",
    "identity_evidence_weight",
    "identity_link_score",
    "identity_link_explain",
    "identity_cluster_profiles",
    "identity_cluster_merge_suggest",
    "identity_disambiguate",
    "identity_homonym_risk",
    "identity_confidence_report",
    "identity_inconsistency_detect",
    "identity_inconsistency_explain",
    "identity_event_dedupe",
    "identity_first_seen",
    "identity_last_seen",
    "identity_activity_span",
    "identity_dormancy_detect",
    "identity_reactivation_detect",
    "identity_handle_migration",
    "identity_platform_overlap_matrix",
    "identity_cross_platform_summary",
    "identity_report_build",
    "identity_report_redact",
    "identity_pii_scan_text",
    "identity_pii_classify",
    "identity_data_minimization_check",
    "identity_source_reliability",
    "identity_finding_provenance",
    "identity_finding_freshness",
    "identity_duplicate_person_detect",
    "identity_alias_chain",
    "identity_search_dorking",
    "identity_image_search_urls",
    "identity_news_monitor_urls",
    "EVIDENCE_WEIGHTS",
    "SOURCE_RELIABILITY",
]

# ---------------------------------------------------------------------------
# Tabelas e constantes

EVIDENCE_WEIGHTS: dict[str, float] = {
    "username_email": 0.25,
    "email_phone": 0.20,
    "phone_username": 0.15,
    "avatar": 0.20,
    "writing_style": 0.10,
    "timezone": 0.05,
    "language": 0.05,
    "location": 0.10,
}

SOURCE_RELIABILITY: dict[str, float] = {
    "github": 0.90,
    "gitlab": 0.90,
    "site_oficial": 0.90,
    "registro_publico": 0.85,
    "linkedin": 0.80,
    "stackoverflow": 0.80,
    "noticia": 0.70,
    "blog": 0.65,
    "rede_social": 0.60,
    "forum": 0.50,
    "desconhecida": 0.30,
}

_PII_FIELDS = ("email", "phone", "telefone", "cpf", "cnpj", "rg", "address", "endereco", "birthdate", "data_nascimento", "passport", "passaporte")

_STOPWORDS: dict[str, tuple[str, ...]] = {
    "pt": ("de", "a", "o", "que", "e", "do", "da", "em", "um", "para", "com", "não", "uma", "os", "no", "se", "na", "por", "mais", "as", "dos", "como", "mas", "ao", "ele", "das", "seu", "sua", "ou", "quando", "muito", "eu", "também"),
    "en": ("the", "be", "to", "of", "and", "a", "in", "that", "it", "he", "was", "for", "on", "are", "as", "with", "his", "they", "i", "at", "be", "this", "have", "from", "or", "one", "had", "by", "word", "but", "not", "what", "all"),
    "es": ("de", "la", "que", "el", "en", "y", "a", "los", "del", "se", "las", "por", "un", "para", "con", "no", "una", "su", "al", "es", "lo", "como", "más", "pero", "sus", "le", "ya", "o", "este", "sí", "porque", "esta"),
    "fr": ("de", "la", "le", "et", "les", "des", "en", "un", "du", "que", "est", "pour", "qui", "dans", "a", "par", "plus", "pas", "au", "sur", "ce", "il", "ne", "se", "sont", "avec", "être", "aux", "nous", "comme"),
    "de": ("der", "die", "und", "in", "den", "von", "zu", "das", "mit", "sich", "des", "auf", "für", "ist", "im", "dem", "nicht", "ein", "eine", "als", "auch", "es", "an", "werden", "aus", "er", "hat", "dass"),
    "it": ("di", "e", "che", "la", "il", "un", "a", "per", "non", "in", "con", "del", "da", "sono", "le", "si", "dei", "come", "una", "anche", "ma", "se", "al", "lo", "gli", "è", "questo", "più"),
}

_CPF_RE = re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")
_CNPJ_RE = re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\b(?:\+?55\s?)?(?:\(?\d{2}\)?\s?)?(?:9\s?)?\d{4,5}[- ]?\d{4}\b")
_CEP_RE = re.compile(r"\b\d{5}-\d{3}\b")

# ---------------------------------------------------------------------------
# Helpers internos


def _require_str(value: Any, field: str) -> str:
    """Valida uma string não vazia e devolve-a sem espaços nas bordas."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} deve ser uma string não vazia")
    return value.strip()


def _require_list(value: Any, field: str) -> list:
    """Valida uma lista não vazia."""
    if not isinstance(value, (list, tuple)) or not value:
        raise ValidationError(f"{field} deve ser uma lista não vazia")
    return list(value)


def _strip_accents(text: str) -> str:
    """Remove acentos e normaliza para minúsculas."""
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(c for c in decomposed if not unicodedata.combining(c)).lower()


def _tokens(text: str) -> list[str]:
    """Divide um texto em tokens alfanuméricos normalizados."""
    return re.findall(r"[a-z0-9]+", _strip_accents(str(text)))


def _similarity(a: str, b: str) -> float:
    """Similaridade de strings (0..1) via SequenceMatcher."""
    return difflib.SequenceMatcher(None, _strip_accents(str(a)), _strip_accents(str(b))).ratio()


def _jaccard(a: set, b: set) -> float:
    """Similaridade de Jaccard entre dois conjuntos (0..1)."""
    if not a and not b:
        return 0.0
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _norm_phone(phone: str) -> str:
    """Normaliza um telefone para só dígitos, sem DDI 55 inicial."""
    digits = re.sub(r"\D", "", str(phone))
    if len(digits) > 11 and digits.startswith("55"):
        digits = digits[2:]
    return digits


def _local_part(email: str) -> str:
    """Devolve o local-part de um e-mail, validado."""
    value = _require_str(email, "email")
    if "@" not in value or value.count("@") != 1:
        raise ValidationError("email inválido: esperado formato usuario@dominio")
    local, domain = value.split("@")
    if not local or "." not in domain:
        raise ValidationError("email inválido: esperado formato usuario@dominio")
    return local


def _parse_date(value: Any) -> date | None:
    """Converte str ISO, datetime ou date em date; None se inválido."""
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return date.fromisoformat(text[:10])
        except ValueError:
            try:
                return datetime.fromisoformat(text).date()
            except ValueError:
                return None
    return None


def _sorted_dates(sightings: Any) -> list[tuple[date, dict]]:
    """Ordena avistamentos por data; levanta ValidationError se nenhum válido."""
    items = _require_list(sightings, "sightings")
    parsed: list[tuple[date, dict]] = []
    for item in items:
        if not isinstance(item, dict):
            raise ValidationError("cada avistamento deve ser um dict com 'date'")
        parsed_date = _parse_date(item.get("date"))
        if parsed_date is None:
            raise ValidationError(f"data inválida no avistamento: {item.get('date')!r}")
        parsed.append((parsed_date, item))
    parsed.sort(key=lambda pair: pair[0])
    return parsed


def _profile_label(profile: dict) -> str:
    """Rótulo legível de um perfil (username, nome ou e-mail)."""
    for key in ("username", "name", "email", "identifier"):
        value = profile.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return "perfil"


def _profile_texts(profile: dict) -> list[str]:
    """Coleta os textos de um perfil (campo 'texts' ou 'text')."""
    texts = profile.get("texts") or profile.get("text") or []
    if isinstance(texts, str):
        texts = [texts]
    return [t for t in texts if isinstance(t, str) and t.strip()]


def _profile_activity(profile: dict) -> dict[int, int]:
    """Normaliza a atividade de um perfil para {hora: contagem}."""
    raw = profile.get("activity_hours") or profile.get("activity") or {}
    if isinstance(raw, (list, tuple)):
        hist: dict[int, int] = {}
        for hour in raw:
            if isinstance(hour, int) and 0 <= hour <= 23:
                hist[hour] = hist.get(hour, 0) + 1
        return hist
    if isinstance(raw, dict):
        hist = {}
        for key, count in raw.items():
            try:
                hour = int(key)
            except (TypeError, ValueError):
                continue
            if 0 <= hour <= 23 and isinstance(count, (int, float)) and count > 0:
                hist[hour] = int(count)
        return hist
    return {}


def _level(score: float) -> str:
    """Classifica um score 0..1 em nível qualitativo."""
    if score >= 0.8:
        return "alto"
    if score >= 0.5:
        return "medio"
    if score >= 0.3:
        return "baixo"
    return "muito_baixo"


def _mask_value(value: str, keep_start: int = 1, keep_end: int = 1) -> str:
    """Mascara o meio de um valor, mantendo poucos caracteres nas bordas."""
    if len(value) <= keep_start + keep_end:
        return "*" * len(value)
    return value[:keep_start] + "*" * (len(value) - keep_start - keep_end) + value[keep_end:]


# ---------------------------------------------------------------------------
# Correlação entre identificadores


def identity_correlate_username_email(username: str, email: str) -> dict[str, Any]:
    """Correla um username com um e-mail pelo local-part.

    Compara o username com o local-part do e-mail (e com suas variantes
    sem separadores) e devolve ``score`` 0..1, o ``local_part`` e os
    ``matches`` encontrados (igual, contido, similar, padrão nome.sobrenome).
    """
    user = _require_str(username, "username").lstrip("@").lower()
    local = _local_part(email).lower()
    if not user:
        raise ValidationError("username vazio")
    variants = {
        local,
        re.sub(r"[._\-]", "", local),
        local.split("+")[0],
        re.sub(r"[._\-]", "", local.split("+")[0]),
    }
    matches: list[str] = []
    if user in variants:
        matches.append("igual")
    if user in local or local in user:
        matches.append("contido")
    base = re.sub(r"[._\-]", "", user)
    if base and base in variants:
        matches.append("sem_separadores")
    parts = [p for p in re.split(r"[._\-]", local) if p]
    if len(parts) >= 2 and user.startswith(parts[0]):
        matches.append("padrao_nome")
    similarity = max(_similarity(user, variant) for variant in variants)
    if "igual" in matches:
        score = 1.0
    elif "contido" in matches:
        score = 0.85
    elif similarity >= 0.8:
        score = round(similarity, 4)
    elif similarity >= 0.6:
        score = round(similarity * 0.9, 4)
    else:
        score = round(similarity * 0.7, 4)
    return {
        "username": user,
        "email": _require_str(email, "email"),
        "local_part": local,
        "score": score,
        "level": _level(score),
        "matches": matches,
        "similarity": round(similarity, 4),
        "same_person_likely": score >= 0.5,
    }


def identity_correlate_email_phone(email: str, phone: str, records: list[dict] | None = None) -> dict[str, Any]:
    """Correla e-mail e telefone por cadastros que contêm os dois.

    Sem ``records``, só valida os dois identificadores e devolve um
    indício fraco (não há como ligar os dois sem um cadastro comum).
    Com ``records`` (lista de dicts com ``email`` e ``phone``), procura
    cadastros que contenham ambos e devolve o score e os cadastros.
    """
    _local_part(email)
    digits = _norm_phone(_require_str(phone, "phone"))
    if len(digits) < 8:
        raise ValidationError("phone inválido: poucos dígitos")
    shared: list[dict] = []
    if records is not None:
        if not isinstance(records, (list, tuple)):
            raise ValidationError("records deve ser uma lista de dicts")
        for record in records:
            if not isinstance(record, dict):
                continue
            rec_email = str(record.get("email", "")).strip().lower()
            rec_phone = _norm_phone(str(record.get("phone", "") or record.get("telefone", "") or ""))
            if rec_email == email.strip().lower() and rec_phone and rec_phone == digits:
                shared.append(record)
            elif rec_email == email.strip().lower() and rec_phone and rec_phone[-8:] == digits[-8:]:
                shared.append(record)
    if shared:
        score = 1.0 if len(shared) >= 2 else 0.9
    elif records is not None:
        score = 0.1
    else:
        score = 0.2
    return {
        "email": email.strip().lower(),
        "phone": digits,
        "score": score,
        "level": _level(score),
        "shared_records": len(shared),
        "records": shared,
        "same_person_likely": score >= 0.5,
        "note": "sem cadastros comuns o vínculo é apenas um indício" if not shared else "e-mail e telefone aparecem juntos em cadastro(s)",
    }


def identity_correlate_phone_username(phone: str, username: str, records: list[dict] | None = None) -> dict[str, Any]:
    """Correla telefone e username por cadastros que contêm os dois.

    Igual a :func:`identity_correlate_email_phone`, mas para o par
    telefone/username; sem ``records`` o resultado é só um indício fraco.
    """
    digits = _norm_phone(_require_str(phone, "phone"))
    if len(digits) < 8:
        raise ValidationError("phone inválido: poucos dígitos")
    user = _require_str(username, "username").lstrip("@").lower()
    shared: list[dict] = []
    if records is not None:
        if not isinstance(records, (list, tuple)):
            raise ValidationError("records deve ser uma lista de dicts")
        for record in records:
            if not isinstance(record, dict):
                continue
            rec_phone = _norm_phone(str(record.get("phone", "") or record.get("telefone", "") or ""))
            rec_user = str(record.get("username", "") or "").strip().lstrip("@").lower()
            if rec_phone and rec_user and rec_phone[-8:] == digits[-8:] and rec_user == user:
                shared.append(record)
    score = 0.9 if shared else (0.1 if records is not None else 0.2)
    return {
        "phone": digits,
        "username": user,
        "score": score,
        "level": _level(score),
        "shared_records": len(shared),
        "records": shared,
        "same_person_likely": score >= 0.5,
        "note": "sem cadastros comuns o vínculo é apenas um indício" if not shared else "telefone e username aparecem juntos em cadastro(s)",
    }


def identity_correlate_avatar(hash_a: str, hash_b: str) -> dict[str, Any]:
    """Correla dois avatares por hash perceptual (aHash/dHash).

    Recebe dois hashes hexadecimais de mesmo tamanho (ex.: 16 dígitos hex
    = 64 bits) e mede a distância de Hamming: 0 bits diferentes é o mesmo
    avatar, até ~10 bits sugere a mesma imagem com pequenas alterações.
    """
    a = _require_str(hash_a, "hash_a").lower()
    b = _require_str(hash_b, "hash_b").lower()
    if not re.fullmatch(r"[0-9a-f]+", a) or not re.fullmatch(r"[0-9a-f]+", b):
        raise ValidationError("hashes devem ser hexadecimais")
    if len(a) != len(b):
        raise ValidationError("hashes devem ter o mesmo tamanho")
    if len(a) % 2:
        raise ValidationError("hash hexadecimal deve ter tamanho par")
    bits = len(a) * 4
    distance = bin(int(a, 16) ^ int(b, 16)).count("1")
    similarity = round(1.0 - distance / bits, 4)
    if distance == 0:
        verdict = "mesmo_avatar"
    elif distance <= 5:
        verdict = "muito_similar"
    elif distance <= 10:
        verdict = "similar"
    else:
        verdict = "diferente"
    return {
        "hash_a": a,
        "hash_b": b,
        "bits": bits,
        "hamming_distance": distance,
        "similarity": similarity,
        "score": similarity,
        "level": _level(similarity),
        "verdict": verdict,
        "same_person_likely": distance <= 10,
    }


def _stylometry_features(texts: list[str]) -> dict[str, float]:
    """Extrai um vetor de features estilométricas de uma lista de textos."""
    joined = " ".join(texts)
    words = re.findall(r"[A-Za-zÀ-ÿ]+", joined)
    sentences = [s for s in re.split(r"[.!?]+", joined) if s.strip()]
    chars = len(joined)
    punct = sum(joined.count(c) for c in ".,!?;:")
    upper = sum(1 for c in joined if c.isupper())
    digits = sum(1 for c in joined if c.isdigit())
    word_count = max(len(words), 1)
    return {
        "avg_word_len": sum(len(w) for w in words) / word_count,
        "avg_sentence_len": len(words) / max(len(sentences), 1),
        "punct_per_1000": punct / max(chars, 1) * 1000,
        "upper_ratio": upper / max(chars, 1),
        "digit_ratio": digits / max(chars, 1),
        "unique_ratio": len({w.lower() for w in words}) / word_count,
        "comma_ratio": joined.count(",") / max(chars, 1),
        "exclaim_ratio": joined.count("!") / max(chars, 1),
    }


def identity_correlate_writing_style(texts_a: list[str], texts_b: list[str]) -> dict[str, Any]:
    """Correla dois conjuntos de textos pelo estilo de escrita.

    Compara features estilométricas (tamanho médio de palavra e frase,
    pontuação, maiúsculas, dígitos, riqueza vocabular) por similaridade
    de cosseno, mais o overlap de vocabulário (Jaccard).
    """
    a = _require_list(texts_a, "texts_a")
    b = _require_list(texts_b, "texts_b")
    fa = _stylometry_features([str(t) for t in a])
    fb = _stylometry_features([str(t) for t in b])
    keys = list(fa)
    dot = sum(fa[k] * fb[k] for k in keys)
    norm_a = math.sqrt(sum(fa[k] ** 2 for k in keys))
    norm_b = math.sqrt(sum(fb[k] ** 2 for k in keys))
    cosine = dot / (norm_a * norm_b) if norm_a and norm_b else 0.0
    vocab_a = {_strip_accents(w) for w in re.findall(r"[A-Za-zÀ-ÿ]+", " ".join(str(t) for t in a))}
    vocab_b = {_strip_accents(w) for w in re.findall(r"[A-Za-zÀ-ÿ]+", " ".join(str(t) for t in b))}
    vocab_overlap = _jaccard(vocab_a, vocab_b)
    score = round(0.7 * cosine + 0.3 * vocab_overlap, 4)
    return {
        "cosine_similarity": round(cosine, 4),
        "vocab_overlap": round(vocab_overlap, 4),
        "score": score,
        "level": _level(score),
        "features_a": {k: round(v, 4) for k, v in fa.items()},
        "features_b": {k: round(v, 4) for k, v in fb.items()},
        "same_person_likely": score >= 0.6,
    }


def _parse_tz_offset(value: Any) -> int | None:
    """Converte um fuso ('-03:00', 'UTC-3', -3) em offset em horas."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        match = re.search(r"([+-]?\d{1,2})(?::?(\d{2}))?", value.strip())
        if match:
            hours = int(match.group(1))
            minutes = int(match.group(2) or 0)
            return hours + (minutes / 60 if hours >= 0 else -minutes / 60)
    return None


def identity_correlate_timezone(activity_a, activity_b, tz_a=None, tz_b=None) -> dict[str, Any]:
    """Correla dois perfis pelo fuso e horário de atividade.

    ``activity_a``/``activity_b`` são histogramas ``{hora: contagem}`` ou
    listas de horas (0-23). Compara os histogramas por cosseno e, quando
    os fusos são informados, penaliza a diferença de offset.
    """
    hist_a = activity_a if isinstance(activity_a, dict) else None
    if hist_a is None:
        hist_a = {}
        for hour in _require_list(activity_a, "activity_a"):
            if isinstance(hour, int) and 0 <= hour <= 23:
                hist_a[hour] = hist_a.get(hour, 0) + 1
    hist_b = activity_b if isinstance(activity_b, dict) else None
    if hist_b is None:
        hist_b = {}
        for hour in _require_list(activity_b, "activity_b"):
            if isinstance(hour, int) and 0 <= hour <= 23:
                hist_b[hour] = hist_b.get(hour, 0) + 1
    if not hist_a or not hist_b:
        raise ValidationError("atividade vazia: informe horas de 0 a 23")
    hours = range(24)
    vec_a = [hist_a.get(h, 0) for h in hours]
    vec_b = [hist_b.get(h, 0) for h in hours]
    dot = sum(x * y for x, y in zip(vec_a, vec_b))
    norm_a = math.sqrt(sum(x * x for x in vec_a))
    norm_b = math.sqrt(sum(y * y for y in vec_b))
    cosine = dot / (norm_a * norm_b) if norm_a and norm_b else 0.0
    peak_a = max(hist_a, key=hist_a.get)
    peak_b = max(hist_b, key=hist_b.get)
    peak_diff = min(abs(peak_a - peak_b), 24 - abs(peak_a - peak_b))
    off_a = _parse_tz_offset(tz_a)
    off_b = _parse_tz_offset(tz_b)
    tz_diff = abs(off_a - off_b) if off_a is not None and off_b is not None else None
    score = cosine
    if tz_diff is not None:
        score = cosine * max(0.0, 1.0 - tz_diff / 12.0)
    score = round(score, 4)
    return {
        "cosine_similarity": round(cosine, 4),
        "peak_hour_a": peak_a,
        "peak_hour_b": peak_b,
        "peak_diff_hours": peak_diff,
        "tz_offset_a": off_a,
        "tz_offset_b": off_b,
        "tz_diff_hours": tz_diff,
        "score": score,
        "level": _level(score),
        "same_person_likely": score >= 0.6,
    }


def _detect_language(text: str) -> tuple[str, float]:
    """Detecta o idioma de um texto por contagem de stopwords."""
    tokens = set(_tokens(text))
    if not tokens:
        return "desconhecido", 0.0
    best_lang, best_hits = "desconhecido", 0
    for lang, stops in _STOPWORDS.items():
        hits = len(tokens & set(stops))
        if hits > best_hits:
            best_lang, best_hits = lang, hits
    confidence = round(best_hits / max(len(tokens), 1), 4)
    return best_lang, confidence


def identity_correlate_language(texts_a: list[str], texts_b: list[str]) -> dict[str, Any]:
    """Correla dois conjuntos de textos pelo idioma usado.

    Detecta o idioma predominante de cada lado por stopwords e compara:
    mesmo idioma com alta confiança pesa mais; idiomas diferentes zeram
    o score (salvo textos curtos demais para detectar).
    """
    a = _require_list(texts_a, "texts_a")
    b = _require_list(texts_b, "texts_b")
    lang_a, conf_a = _detect_language(" ".join(str(t) for t in a))
    lang_b, conf_b = _detect_language(" ".join(str(t) for t in b))
    if lang_a == "desconhecido" or lang_b == "desconhecido":
        score = 0.3
    elif lang_a == lang_b:
        score = round(0.6 + 0.4 * min(conf_a + conf_b, 1.0), 4)
    else:
        score = 0.0
    return {
        "language_a": lang_a,
        "language_b": lang_b,
        "confidence_a": conf_a,
        "confidence_b": conf_b,
        "score": score,
        "level": _level(score),
        "same_language": lang_a == lang_b and lang_a != "desconhecido",
        "same_person_likely": score >= 0.6,
    }


def identity_correlate_location(loc_a, loc_b) -> dict[str, Any]:
    """Correla dois indícios de localização (cidade, estado, país).

    Aceita strings (``"São Paulo, BR"``) ou dicts com ``city``/``state``/
    ``country``. Score 1.0 para local idêntico, parcial por tokens em
    comum (cidade pesa mais que país).
    """
    def _norm_loc(value: Any) -> dict[str, Any]:
        if isinstance(value, dict):
            parts = {k: str(v).strip() for k, v in value.items() if v}
            text = ", ".join(parts.values())
        elif isinstance(value, str):
            parts = {"raw": value.strip()}
            text = value.strip()
        else:
            raise ValidationError("localização deve ser string ou dict")
        if not text:
            raise ValidationError("localização vazia")
        return {"parts": parts, "text": text, "tokens": set(_tokens(text))}

    a = _norm_loc(loc_a)
    b = _norm_loc(loc_b)
    if _strip_accents(a["text"]) == _strip_accents(b["text"]):
        score = 1.0
        matches = ["exato"]
    else:
        overlap = _jaccard(a["tokens"], b["tokens"])
        city_a = _strip_accents(str(a["parts"].get("city", a["text"])))
        city_b = _strip_accents(str(b["parts"].get("city", b["text"])))
        matches = []
        if city_a and city_a == city_b:
            matches.append("cidade")
        if overlap > 0:
            matches.append("tokens_em_comum")
        score = round(0.7 * overlap + (0.3 if "cidade" in matches else 0.0), 4)
        score = min(score, 0.9)
    return {
        "location_a": a["text"],
        "location_b": b["text"],
        "score": score,
        "level": _level(score),
        "matches": matches,
        "shared_tokens": sorted(a["tokens"] & b["tokens"]),
        "same_person_likely": score >= 0.5,
    }


# ---------------------------------------------------------------------------
# Evidências, score de ligação e clustering


def identity_evidence_collect(profile_a: dict, profile_b: dict) -> list[dict[str, Any]]:
    """Coleta evidências de ligação entre dois perfis.

    Roda cada correlador disponível conforme os campos presentes nos
    perfis (username/e-mail/telefone, avatar, textos, atividade,
    localização) e devolve a lista de evidências com ``type``, ``score``,
    ``weight`` e ``contribution`` (score × peso).
    """
    if not isinstance(profile_a, dict) or not isinstance(profile_b, dict):
        raise ValidationError("perfis devem ser dicts")
    evidences: list[dict[str, Any]] = []

    def _add(kind: str, score: float, detail: str) -> None:
        weight = EVIDENCE_WEIGHTS[kind]
        evidences.append({
            "type": kind,
            "score": round(float(score), 4),
            "weight": weight,
            "contribution": round(float(score) * weight, 4),
            "detail": detail,
        })

    if profile_a.get("username") and profile_b.get("email"):
        result = identity_correlate_username_email(str(profile_a["username"]), str(profile_b["email"]))
        _add("username_email", result["score"], f"username '{result['username']}' vs local-part '{result['local_part']}'")
    if profile_a.get("email") and profile_b.get("email") and profile_a.get("phone") and profile_b.get("phone"):
        result = identity_correlate_email_phone(str(profile_a["email"]), str(profile_a["phone"]),
                                                records=[profile_a, profile_b])
        if result["shared_records"]:
            _add("email_phone", result["score"], "e-mail e telefone no mesmo cadastro")
    if profile_a.get("phone") and profile_b.get("username"):
        result = identity_correlate_phone_username(str(profile_a["phone"]), str(profile_b["username"]),
                                                   records=[profile_a, profile_b])
        if result["shared_records"]:
            _add("phone_username", result["score"], "telefone e username no mesmo cadastro")
    if profile_a.get("avatar_hash") and profile_b.get("avatar_hash"):
        result = identity_correlate_avatar(str(profile_a["avatar_hash"]), str(profile_b["avatar_hash"]))
        _add("avatar", result["score"], f"distância de Hamming {result['hamming_distance']} de {result['bits']} bits")
    texts_a, texts_b = _profile_texts(profile_a), _profile_texts(profile_b)
    if texts_a and texts_b:
        style = identity_correlate_writing_style(texts_a, texts_b)
        _add("writing_style", style["score"], "estilometria dos textos")
        lang = identity_correlate_language(texts_a, texts_b)
        _add("language", lang["score"], f"idiomas {lang['language_a']} vs {lang['language_b']}")
    act_a, act_b = _profile_activity(profile_a), _profile_activity(profile_b)
    if act_a and act_b:
        tz = identity_correlate_timezone(act_a, act_b, profile_a.get("timezone"), profile_b.get("timezone"))
        _add("timezone", tz["score"], f"pico de atividade {tz['peak_hour_a']}h vs {tz['peak_hour_b']}h")
    if profile_a.get("location") and profile_b.get("location"):
        loc = identity_correlate_location(profile_a["location"], profile_b["location"])
        _add("location", loc["score"], f"'{loc['location_a']}' vs '{loc['location_b']}'")
    return evidences


def identity_evidence_weight(evidence_type: str) -> float:
    """Atribui o peso de um tipo de evidência (tabela interna).

    Levanta ValidationError para tipo desconhecido.
    """
    key = _require_str(evidence_type, "evidence_type").lower()
    if key not in EVIDENCE_WEIGHTS:
        raise ValidationError(f"tipo de evidência desconhecido: {evidence_type!r} (conhecidos: {sorted(EVIDENCE_WEIGHTS)})")
    return EVIDENCE_WEIGHTS[key]


def identity_link_score(profile_a: dict, profile_b: dict) -> dict[str, Any]:
    """Calcula o score de ligação entre dois perfis (0..1).

    Média ponderada das evidências coletadas; sem nenhuma evidência em
    comum o score é 0. Devolve ``score``, ``level``, ``evidences`` e a
    soma dos pesos usados.
    """
    evidences = identity_evidence_collect(profile_a, profile_b)
    if not evidences:
        return {"score": 0.0, "level": "muito_baixo", "evidences": [], "total_weight": 0.0,
                "same_person_likely": False}
    total_weight = sum(e["weight"] for e in evidences)
    score = round(sum(e["contribution"] for e in evidences) / total_weight, 4) if total_weight else 0.0
    return {
        "score": score,
        "level": _level(score),
        "evidences": evidences,
        "total_weight": round(total_weight, 4),
        "same_person_likely": score >= 0.5,
    }


def identity_link_explain(profile_a: dict, profile_b: dict) -> dict[str, Any]:
    """Explica o score de ligação com as evidências que mais pesaram.

    Devolve o score, o nível, as evidências ordenadas por contribuição e
    um texto de explicação em PT-BR por evidência.
    """
    result = identity_link_score(profile_a, profile_b)
    ranked = sorted(result["evidences"], key=lambda e: e["contribution"], reverse=True)
    explanations = []
    for evidence in ranked:
        explanations.append(
            f"{evidence['type']}: score {evidence['score']} × peso {evidence['weight']} "
            f"= {evidence['contribution']} — {evidence['detail']}"
        )
    summary = (
        f"Ligação {_level(result['score'])} (score {result['score']}) entre "
        f"'{_profile_label(profile_a)}' e '{_profile_label(profile_b)}' com "
        f"{len(ranked)} evidência(s)."
    )
    if ranked:
        summary += f" A evidência que mais pesou foi '{ranked[0]['type']}' ({ranked[0]['contribution']})."
    return {
        "score": result["score"],
        "level": result["level"],
        "same_person_likely": result["same_person_likely"],
        "evidences": ranked,
        "explanations": explanations,
        "summary": summary,
    }


def identity_cluster_profiles(profiles: list[dict], threshold: float = 0.6) -> list[list[dict]]:
    """Agrupa perfis que pertencem à mesma pessoa (union-find).

    Liga dois perfis quando o :func:`identity_link_score` entre eles é
    maior ou igual ao ``threshold`` (0..1). Devolve os clusters como
    listas de perfis; perfis isolados formam clusters de um só elemento.
    """
    items = _require_list(profiles, "profiles")
    if not 0.0 <= threshold <= 1.0:
        raise ValidationError("threshold deve estar entre 0 e 1")
    for item in items:
        if not isinstance(item, dict):
            raise ValidationError("cada perfil deve ser um dict")
    parent = list(range(len(items)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            if identity_link_score(items[i], items[j])["score"] >= threshold:
                parent[find(i)] = find(j)
    groups: dict[int, list[dict]] = {}
    for index, item in enumerate(items):
        groups.setdefault(find(index), []).append(item)
    return list(groups.values())


def identity_cluster_merge_suggest(clusters: list[list[dict]], profiles: list[dict] | None = None) -> list[dict[str, Any]]:
    """Sugere merges entre clusters de perfis.

    Para cada par de clusters, calcula o melhor score de ligação entre
    perfis de clusters diferentes; sugere merge quando esse score passa
    de 0.4. ``profiles`` é aceito por compatibilidade e ignorado quando
    os clusters já contêm os perfis.
    """
    groups = _require_list(clusters, "clusters")
    suggestions: list[dict[str, Any]] = []
    for i in range(len(groups)):
        for j in range(i + 1, len(groups)):
            best = 0.0
            best_pair: tuple[str, str] | None = None
            for pa in groups[i]:
                for pb in groups[j]:
                    if not isinstance(pa, dict) or not isinstance(pb, dict):
                        continue
                    score = identity_link_score(pa, pb)["score"]
                    if score > best:
                        best, best_pair = score, (_profile_label(pa), _profile_label(pb))
            if best >= 0.4 and best_pair is not None:
                suggestions.append({
                    "cluster_a": i,
                    "cluster_b": j,
                    "best_score": round(best, 4),
                    "best_pair": best_pair,
                    "recommendation": "merge" if best >= 0.6 else "revisar",
                })
    suggestions.sort(key=lambda s: s["best_score"], reverse=True)
    return suggestions


def identity_disambiguate(candidates: list[dict], attributes: dict) -> list[dict[str, Any]]:
    """Desambigua homônimos com atributos distintivos.

    Pontua cada candidato pelos atributos conhecidos (``attributes``):
    valor igual soma 1, similar (>= 0.8) soma 0.5, diferente soma 0.
    Devolve os candidatos ordenados com ``score``, ``matches`` e um
    ``verdict`` (``unico`` quando o melhor vence com folga, ``ambiguo``).
    """
    items = _require_list(candidates, "candidates")
    if not isinstance(attributes, dict) or not attributes:
        raise ValidationError("attributes deve ser um dict não vazio")
    ranked: list[dict[str, Any]] = []
    for candidate in items:
        if not isinstance(candidate, dict):
            raise ValidationError("cada candidato deve ser um dict")
        matches: list[str] = []
        points = 0.0
        for key, expected in attributes.items():
            actual = candidate.get(key)
            if actual is None:
                continue
            if str(actual).strip().lower() == str(expected).strip().lower():
                points += 1.0
                matches.append(key)
            elif _similarity(str(actual), str(expected)) >= 0.8:
                points += 0.5
                matches.append(key + " (similar)")
        score = round(points / len(attributes), 4)
        ranked.append({"candidate": candidate, "label": _profile_label(candidate),
                       "score": score, "matches": matches})
    ranked.sort(key=lambda r: r["score"], reverse=True)
    verdict = "ambiguo"
    if ranked and ranked[0]["score"] > 0 and (len(ranked) == 1 or ranked[0]["score"] - ranked[1]["score"] >= 0.25):
        verdict = "unico"
    for entry in ranked:
        entry["verdict"] = verdict if entry is ranked[0] else "descartado"
    return ranked


def identity_homonym_risk(name: str, candidates: list[dict] | None = None) -> dict[str, Any]:
    """Estima o risco de confundir homônimos para um nome.

    O risco cresce com o número de candidatos com o mesmo nome e com
    nomes curtos/genéricos; diminui quando os candidatos têm atributos
    distintivos (local, data de nascimento, username) diferentes.
    """
    value = _require_str(name, "name")
    items = list(candidates or [])
    tokens = _tokens(value)
    generic = len(tokens) <= 2 and all(len(t) <= 6 for t in tokens)
    count = len(items)
    if count == 0:
        risk = 0.3 if generic else 0.15
    elif count == 1:
        risk = 0.4
    else:
        risk = min(0.4 + 0.1 * (count - 1), 0.9)
    if generic:
        risk = min(risk + 0.1, 1.0)
    distinct_attrs = set()
    for item in items:
        if isinstance(item, dict):
            for key in ("location", "birthdate", "username", "email"):
                if item.get(key):
                    distinct_attrs.add(key)
    if len(distinct_attrs) >= 3 and count > 1:
        risk = max(risk - 0.15, 0.1)
    risk = round(risk, 4)
    return {
        "name": value,
        "candidates": count,
        "generic_name": generic,
        "distinctive_attributes": sorted(distinct_attrs),
        "risk": risk,
        "level": "alto" if risk >= 0.7 else ("medio" if risk >= 0.4 else "baixo"),
    }


def identity_confidence_report(profile: dict, evidences: list[dict] | None = None) -> dict[str, Any]:
    """Monta o relatório de confiança da identidade consolidada.

    Combina o número de fontes, a quantidade de evidências e a força
    média delas; lista os fatores que pesaram e as lacunas (campos
    ausentes que limitam a confiança).
    """
    if not isinstance(profile, dict) or not profile:
        raise ValidationError("profile deve ser um dict não vazio")
    sources = profile.get("sources") or []
    if isinstance(sources, str):
        sources = [sources]
    evs = list(evidences or [])
    factors: list[str] = []
    gaps: list[str] = []
    score = 0.0
    if len(sources) >= 3:
        score += 0.3
        factors.append(f"{len(sources)} fontes independentes")
    elif len(sources) >= 2:
        score += 0.2
        factors.append(f"{len(sources)} fontes")
    elif len(sources) == 1:
        score += 0.1
        factors.append("1 fonte")
    else:
        gaps.append("nenhuma fonte registrada")
    if evs:
        avg = sum(float(e.get("score", 0)) for e in evs) / len(evs)
        score += 0.4 * avg
        factors.append(f"{len(evs)} evidência(s), score médio {round(avg, 2)}")
    else:
        gaps.append("nenhuma evidência coletada")
    filled = [k for k in ("username", "email", "phone", "name", "location") if profile.get(k)]
    score += 0.3 * (len(filled) / 5)
    factors.append(f"{len(filled)}/5 identificadores preenchidos")
    for key in ("username", "email", "name"):
        if not profile.get(key):
            gaps.append(f"sem {key}")
    score = round(min(score, 1.0), 4)
    return {
        "subject": _profile_label(profile),
        "confidence": score,
        "level": _level(score),
        "factors": factors,
        "gaps": gaps,
        "sources_count": len(sources),
        "evidences_count": len(evs),
    }


# ---------------------------------------------------------------------------
# Inconsistências


_INCONSISTENCY_SEVERITY = {
    "birthdate": "alta",
    "email": "alta",
    "phone": "alta",
    "name": "media",
    "username": "media",
    "location": "baixa",
}


def identity_inconsistency_detect(records: list[dict]) -> list[dict[str, Any]]:
    """Detecta inconsistências entre fontes (nome, local, datas).

    Recebe registros de fontes diferentes (cada dict com ``source`` e
    campos como ``name``, ``location``, ``birthdate``, ``email``) e
    devolve, por campo, os valores distintos encontrados e as fontes
    de cada valor.
    """
    items = _require_list(records, "records")
    fields = ("name", "username", "email", "phone", "location", "birthdate")
    found: list[dict[str, Any]] = []
    for field in fields:
        values: dict[str, list[str]] = {}
        for record in items:
            if not isinstance(record, dict):
                continue
            raw = record.get(field)
            if raw is None or (isinstance(raw, str) and not raw.strip()):
                continue
            key = _strip_accents(str(raw)) if field != "email" else str(raw).strip().lower()
            if field == "phone":
                key = _norm_phone(str(raw))
            values.setdefault(key, []).append(str(record.get("source", "desconhecida")))
        if len(values) > 1:
            found.append({
                "field": field,
                "severity": _INCONSISTENCY_SEVERITY.get(field, "media"),
                "values": [{"value": value, "sources": sorted(set(srcs))} for value, srcs in values.items()],
            })
    return found


def identity_inconsistency_explain(inconsistencies: list[dict]) -> list[dict[str, Any]]:
    """Explica cada inconsistência encontrada, com causa provável.

    Para cada item de :func:`identity_inconsistency_detect`, gera um
    texto em PT-BR e uma sugestão de resolução (verificar fonte,
    erro de digitação, mudança real de dado).
    """
    if not isinstance(inconsistencies, (list, tuple)):
        raise ValidationError("inconsistencies deve ser uma lista")
    explained: list[dict[str, Any]] = []
    for item in inconsistencies:
        if not isinstance(item, dict) or "field" not in item:
            raise ValidationError("cada inconsistência deve ser um dict com 'field'")
        values = item.get("values") or []
        labels = [str(v.get("value")) for v in values if isinstance(v, dict)]
        field = item["field"]
        if field == "birthdate":
            hint = "datas de nascimento diferentes sugerem registros de pessoas distintas ou erro de cadastro; conferir documento oficial."
        elif field in ("email", "phone"):
            hint = "contatos diferentes podem ser cadastros antigos e novos da mesma pessoa; verificar qual está ativo."
        elif field == "name":
            hint = "nomes diferentes podem ser variação (apelido, nome social, erro de digitação) ou homônimos; comparar outros atributos."
        elif field == "location":
            hint = "locais diferentes podem ser mudança de cidade ou imprecisão da fonte; verificar a data de cada registro."
        else:
            hint = "valores diferentes para o mesmo campo; verificar a fonte mais confiável e a data de cada registro."
        explained.append({
            "field": field,
            "severity": item.get("severity", "media"),
            "explanation": f"O campo '{field}' tem {len(values)} valor(es) distinto(s) entre as fontes: {', '.join(labels)}. {hint}",
            "suggestion": "Manter os dois valores com proveniência até confirmar qual é o correto; não descartar sem checar a fonte.",
            "values": values,
        })
    return explained


# ---------------------------------------------------------------------------
# Linha do tempo e atividade


def identity_event_dedupe(events: list[dict]) -> dict[str, Any]:
    """Remove eventos duplicados da linha do tempo da pessoa.

    Dois eventos são duplicados quando têm a mesma data e tipo e títulos
    com similaridade >= 0.85. Devolve os eventos únicos e a contagem de
    removidos.
    """
    items = _require_list(events, "events")
    kept: list[dict] = []
    removed = 0
    for event in items:
        if not isinstance(event, dict):
            raise ValidationError("cada evento deve ser um dict com 'date' e 'type'")
        event_date = _parse_date(event.get("date"))
        if event_date is None:
            raise ValidationError(f"data inválida no evento: {event.get('date')!r}")
        title = str(event.get("title") or event.get("description") or "").strip()
        duplicate = False
        for other in kept:
            if _parse_date(other.get("date")) != event_date:
                continue
            if str(other.get("type", "")).strip().lower() != str(event.get("type", "")).strip().lower():
                continue
            other_title = str(other.get("title") or other.get("description") or "").strip()
            if _similarity(title, other_title) >= 0.85 or title == other_title:
                duplicate = True
                break
        if duplicate:
            removed += 1
        else:
            kept.append(event)
    return {"events": kept, "kept": len(kept), "removed": removed, "total": len(items)}


def identity_first_seen(sightings: list[dict]) -> dict[str, Any]:
    """Primeira aparição do identificador em fontes públicas.

    Devolve a data mais antiga, a fonte e o identificador do avistamento.
    """
    parsed = _sorted_dates(sightings)
    first_date, first = parsed[0]
    return {"date": first_date.isoformat(), "source": first.get("source", "desconhecida"),
            "identifier": first.get("identifier") or first.get("username") or first.get("email") or "",
            "total_sightings": len(parsed)}


def identity_last_seen(sightings: list[dict]) -> dict[str, Any]:
    """Última aparição do identificador em fontes públicas."""
    parsed = _sorted_dates(sightings)
    last_date, last = parsed[-1]
    return {"date": last_date.isoformat(), "source": last.get("source", "desconhecida"),
            "identifier": last.get("identifier") or last.get("username") or last.get("email") or "",
            "total_sightings": len(parsed)}


def identity_activity_span(sightings: list[dict]) -> dict[str, Any]:
    """Período total de atividade do identificador.

    Devolve primeira e última data, o total de dias e de dias distintos
    com atividade, e um rótulo (``curto``, ``medio`` ou ``longo``).
    """
    parsed = _sorted_dates(sightings)
    first = parsed[0][0]
    last = parsed[-1][0]
    days = (last - first).days
    distinct = len({d for d, _ in parsed})
    label = "curto" if days < 90 else ("medio" if days < 365 else "longo")
    return {"first_seen": first.isoformat(), "last_seen": last.isoformat(),
            "days": days, "active_days": distinct, "sightings": len(parsed), "span": label}


def identity_dormancy_detect(sightings: list[dict], threshold_days: int = 180) -> list[dict[str, Any]]:
    """Detecta dormência prolongada da identidade.

    Lista os intervalos sem nenhum avistamento com duração maior ou
    igual a ``threshold_days`` (padrão 180).
    """
    if not isinstance(threshold_days, int) or threshold_days < 1:
        raise ValidationError("threshold_days deve ser um inteiro >= 1")
    parsed = _sorted_dates(sightings)
    gaps: list[dict[str, Any]] = []
    for (prev_date, _), (next_date, _) in zip(parsed, parsed[1:]):
        gap = (next_date - prev_date).days
        if gap >= threshold_days:
            gaps.append({"start": prev_date.isoformat(), "end": next_date.isoformat(),
                         "days": gap, "dormant": True})
    return gaps


def identity_reactivation_detect(sightings: list[dict], threshold_days: int = 180) -> list[dict[str, Any]]:
    """Detecta reativação após dormência.

    Para cada dormência encontrada, devolve a data de reativação (o
    primeiro avistamento após o intervalo) e a duração da dormência.
    """
    gaps = identity_dormancy_detect(sightings, threshold_days)
    reactivations = []
    for gap in gaps:
        reactivations.append({"dormancy_start": gap["start"], "dormancy_end": gap["end"],
                              "dormancy_days": gap["days"], "reactivated_at": gap["end"]})
    return reactivations


def identity_handle_migration(profiles: list[dict]) -> list[dict[str, Any]]:
    """Detecta migração de handle entre plataformas.

    Dois perfis com usernames diferentes, mas nome e/ou localização
    muito similares e com janelas de atividade sequenciais (um termina
    quando o outro começa), são sinalizados como possível migração.
    """
    items = _require_list(profiles, "profiles")
    migrations: list[dict[str, Any]] = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            a, b = items[i], items[j]
            if not isinstance(a, dict) or not isinstance(b, dict):
                continue
            user_a = str(a.get("username", "")).strip().lower()
            user_b = str(b.get("username", "")).strip().lower()
            if not user_a or not user_b or user_a == user_b:
                continue
            name_sim = _similarity(str(a.get("name", "")), str(b.get("name", ""))) if a.get("name") and b.get("name") else 0.0
            loc_sim = 0.0
            if a.get("location") and b.get("location"):
                loc_sim = identity_correlate_location(a["location"], b["location"])["score"]
            similarity = max(name_sim, loc_sim)
            if similarity < 0.8:
                continue
            direction = None
            end_a = _parse_date(a.get("last_seen") or a.get("last_activity"))
            start_b = _parse_date(b.get("first_seen") or b.get("first_activity"))
            end_b = _parse_date(b.get("last_seen") or b.get("last_activity"))
            start_a = _parse_date(a.get("first_seen") or a.get("first_activity"))
            if end_a and start_b and end_a <= start_b:
                direction = f"{user_a} -> {user_b}"
            elif end_b and start_a and end_b <= start_a:
                direction = f"{user_b} -> {user_a}"
            migrations.append({
                "from": user_a, "to": user_b,
                "platform_a": a.get("platform", ""), "platform_b": b.get("platform", ""),
                "similarity": round(similarity, 4),
                "direction": direction,
                "likely_migration": direction is not None,
            })
    return migrations


def identity_platform_overlap_matrix(profiles: list[dict]) -> dict[str, Any]:
    """Matriz de overlap de identificadores entre plataformas.

    Para cada par de plataformas, conta quantos identificadores
    (username, e-mail, telefone) normalizados aparecem nas duas, e o
    índice de Jaccard entre os conjuntos de identificadores.
    """
    items = _require_list(profiles, "profiles")
    by_platform: dict[str, set[str]] = {}
    for profile in items:
        if not isinstance(profile, dict):
            continue
        platform = str(profile.get("platform", "desconhecida")).strip().lower()
        identifiers: set[str] = set()
        if profile.get("username"):
            identifiers.add("user:" + str(profile["username"]).strip().lower())
        if profile.get("email"):
            identifiers.add("email:" + str(profile["email"]).strip().lower())
        if profile.get("phone"):
            identifiers.add("phone:" + _norm_phone(str(profile["phone"])))
        if profile.get("name"):
            identifiers.add("name:" + _strip_accents(str(profile["name"])))
        by_platform.setdefault(platform, set()).update(identifiers)
    platforms = sorted(by_platform)
    matrix: dict[str, dict[str, int]] = {}
    jaccard: dict[str, dict[str, float]] = {}
    for pa in platforms:
        matrix[pa] = {}
        jaccard[pa] = {}
        for pb in platforms:
            shared = by_platform[pa] & by_platform[pb]
            matrix[pa][pb] = len(shared)
            jaccard[pa][pb] = round(_jaccard(by_platform[pa], by_platform[pb]), 4)
    return {"platforms": platforms, "matrix": matrix, "jaccard": jaccard,
            "identifiers_per_platform": {p: len(v) for p, v in by_platform.items()}}


def identity_cross_platform_summary(profiles: list[dict]) -> dict[str, Any]:
    """Resumo consolidado multi-plataforma da identidade.

    Junta plataformas, usernames, e-mails, telefones e o período de
    atividade de todos os perfis informados.
    """
    items = _require_list(profiles, "profiles")
    platforms: set[str] = set()
    usernames: set[str] = set()
    emails: set[str] = set()
    phones: set[str] = set()
    dates: list[date] = []
    for profile in items:
        if not isinstance(profile, dict):
            continue
        if profile.get("platform"):
            platforms.add(str(profile["platform"]).strip())
        if profile.get("username"):
            usernames.add(str(profile["username"]).strip())
        if profile.get("email"):
            emails.add(str(profile["email"]).strip().lower())
        if profile.get("phone"):
            phones.add(_norm_phone(str(profile["phone"])))
        for key in ("first_seen", "last_seen", "date"):
            parsed = _parse_date(profile.get(key))
            if parsed:
                dates.append(parsed)
    return {
        "profiles": len(items),
        "platforms": sorted(platforms),
        "platform_count": len(platforms),
        "usernames": sorted(usernames),
        "emails": sorted(emails),
        "phones": sorted(phones),
        "first_seen": min(dates).isoformat() if dates else None,
        "last_seen": max(dates).isoformat() if dates else None,
        "primary_username": sorted(usernames)[0] if usernames else None,
    }


# ---------------------------------------------------------------------------
# Relatório, PII e proveniência


def identity_report_build(profile: dict, evidences: list[dict] | None = None, sources: list | None = None) -> dict[str, Any]:
    """Monta o relatório de identidade com fontes e confiança.

    Consolida o perfil, as evidências coletadas, as fontes e o relatório
    de confiança; o relatório carrega a data de geração e um aviso de
    que os scores são indícios, não prova.
    """
    if not isinstance(profile, dict) or not profile:
        raise ValidationError("profile deve ser um dict não vazio")
    evs = list(evidences or [])
    srcs = list(sources or profile.get("sources") or [])
    confidence = identity_confidence_report({**profile, "sources": srcs}, evs)
    return {
        "subject": _profile_label(profile),
        "generated_at": date.today().isoformat(),
        "profile": copy.deepcopy(profile),
        "evidences": copy.deepcopy(evs),
        "sources": copy.deepcopy(srcs),
        "confidence": confidence["confidence"],
        "confidence_level": confidence["level"],
        "confidence_factors": confidence["factors"],
        "confidence_gaps": confidence["gaps"],
        "disclaimer": "Scores são indícios estatísticos a partir de fontes públicas; não constituem prova de identidade.",
    }


def identity_report_redact(report: dict, fields: list[str] | None = None) -> dict[str, Any]:
    """Redige dados pessoais do relatório (LGPD).

    Mascara os campos de PII (e-mail, telefone, CPF, endereço, data de
    nascimento) no ``profile`` do relatório; ``fields`` permite escolher
    quais campos redigir. Devolve o relatório redigido e a lista de
    campos redigidos.
    """
    if not isinstance(report, dict) or not report:
        raise ValidationError("report deve ser um dict não vazio")
    targets = [f.strip().lower() for f in fields] if fields else list(_PII_FIELDS)
    if not targets:
        raise ValidationError("fields não pode ser uma lista vazia")
    redacted = copy.deepcopy(report)
    done: list[str] = []
    profile = redacted.get("profile")
    if isinstance(profile, dict):
        for key in list(profile):
            if key.lower() in targets and profile[key]:
                value = str(profile[key])
                if key.lower() == "email" and "@" in value:
                    local, domain = value.split("@", 1)
                    profile[key] = _mask_value(local, 1, 0) + "@" + domain
                elif key.lower() in ("phone", "telefone"):
                    digits = _norm_phone(value)
                    profile[key] = digits[:2] + "*" * max(len(digits) - 4, 0) + digits[-2:] if len(digits) > 4 else "*" * len(digits)
                else:
                    profile[key] = _mask_value(value, 1, 1)
                done.append(key)
    return {"report": redacted, "redacted_fields": done, "redacted": bool(done)}


def identity_pii_scan_text(text: str) -> list[dict[str, Any]]:
    """Varre um texto em busca de PII (CPF, CNPJ, e-mail, telefone, CEP).

    Devolve cada achado com ``type``, o valor mascarado, a posição
    (``start``/``end``) e o valor completo apenas quando necessário para
    o operador conferir — o valor bruto fica em ``value`` e o mascarado
    em ``masked``.
    """
    value = _require_str(text, "text")
    findings: list[dict[str, Any]] = []
    patterns = (("cpf", _CPF_RE), ("cnpj", _CNPJ_RE), ("email", _EMAIL_RE),
                ("telefone", _PHONE_RE), ("cep", _CEP_RE))
    for kind, pattern in patterns:
        for match in pattern.finditer(value):
            raw = match.group(0)
            if kind == "telefone" and len(re.sub(r"\D", "", raw)) < 8:
                continue
            findings.append({"type": kind, "value": raw,
                             "masked": _mask_value(raw, 2, 2),
                             "start": match.start(), "end": match.end()})
    findings.sort(key=lambda f: f["start"])
    return findings


def identity_pii_classify(findings: list[dict]) -> list[dict[str, Any]]:
    """Classifica a PII encontrada por tipo e sensibilidade.

    Sensibilidade: CPF/CNPJ ``alta``, e-mail/telefone ``media``, CEP
    ``baixa``. Cada item ganha a recomendação de tratamento.
    """
    if not isinstance(findings, (list, tuple)):
        raise ValidationError("findings deve ser uma lista")
    sensitivity = {"cpf": "alta", "cnpj": "alta", "email": "media",
                   "telefone": "media", "phone": "media", "cep": "baixa"}
    recommendation = {
        "alta": "Não armazenar sem base legal; redigir no relatório.",
        "media": "Minimizar: manter só se necessário ao caso, com acesso restrito.",
        "baixa": "Pode constar no relatório com acesso restrito.",
    }
    classified = []
    for finding in findings:
        if not isinstance(finding, dict) or "type" not in finding:
            raise ValidationError("cada achado deve ser um dict com 'type'")
        level = sensitivity.get(str(finding["type"]).lower(), "media")
        classified.append({**finding, "sensitivity": level, "recommendation": recommendation[level]})
    return classified


def identity_data_minimization_check(report: dict) -> dict[str, Any]:
    """Verifica a minimização de dados no relatório (LGPD).

    Aponta campos de PII desnecessários presentes no ``profile`` do
    relatório (CPF, endereço completo, data de nascimento) e devolve
    ``ok`` (True quando não há excesso), a lista de excessos e as
    recomendações.
    """
    if not isinstance(report, dict) or not report:
        raise ValidationError("report deve ser um dict não vazio")
    profile = report.get("profile") or {}
    unnecessary = ("cpf", "cnpj", "rg", "address", "endereco", "birthdate",
                   "data_nascimento", "passport", "passaporte")
    present = [key for key in unnecessary if isinstance(profile, dict) and profile.get(key)]
    issues = []
    for key in present:
        issues.append(f"campo '{key}' é PII sensível e raramente necessário no relatório; redigir ou remover")
    return {"ok": not present, "unnecessary_fields": present, "issues": issues,
            "recommendation": "Manter só identificadores necessários ao caso; redigir o restante." if present else "Relatório dentro do princípio da minimização."}


def identity_source_reliability(source) -> dict[str, Any]:
    """Pontua a confiabilidade de cada fonte usada.

    Aceita o nome/tipo da fonte (string) ou um dict com ``type``,
    ``name`` ou ``platform``. Devolve ``score`` 0..1 e ``level``.
    """
    if isinstance(source, dict):
        key = str(source.get("type") or source.get("name") or source.get("platform") or "").strip().lower()
    elif isinstance(source, str):
        key = source.strip().lower()
    else:
        raise ValidationError("source deve ser string ou dict")
    if not key:
        raise ValidationError("source vazia")
    normalized = key.replace(" ", "_")
    score = SOURCE_RELIABILITY.get(normalized, SOURCE_RELIABILITY.get(key, 0.3))
    return {"source": key, "score": score, "level": _level(score)}


def identity_finding_provenance(finding: str, source: str, method: str, collected_at: str | None = None) -> dict[str, Any]:
    """Registra a proveniência de um achado (fonte, data, método)."""
    finding_text = _require_str(finding, "finding")
    source_text = _require_str(source, "source")
    method_text = _require_str(method, "method")
    when = collected_at or date.today().isoformat()
    if _parse_date(when) is None:
        raise ValidationError(f"collected_at inválido: {when!r}")
    return {"finding": finding_text, "source": source_text, "method": method_text,
            "collected_at": _parse_date(when).isoformat()}


def identity_finding_freshness(finding: dict, reference_date: str | date | None = None) -> dict[str, Any]:
    """Mede a atualidade de um achado a partir da sua data.

    ``reference_date`` é a data de referência (padrão: hoje). Devolve a
    idade em dias e o rótulo: ``atual`` (<=30d), ``recente`` (<=180d),
    ``antigo`` (<=365d) ou ``obsoleto`` (>365d).
    """
    if not isinstance(finding, dict):
        raise ValidationError("finding deve ser um dict com 'date' ou 'collected_at'")
    raw = finding.get("date") or finding.get("collected_at")
    found_date = _parse_date(raw)
    if found_date is None:
        raise ValidationError(f"data inválida no achado: {raw!r}")
    reference = _parse_date(reference_date) if reference_date is not None else date.today()
    if reference is None:
        raise ValidationError(f"reference_date inválida: {reference_date!r}")
    age = (reference - found_date).days
    if age < 0:
        raise ValidationError("data do achado é posterior à data de referência")
    if age <= 30:
        label = "atual"
    elif age <= 180:
        label = "recente"
    elif age <= 365:
        label = "antigo"
    else:
        label = "obsoleto"
    return {"date": found_date.isoformat(), "reference_date": reference.isoformat(),
            "age_days": age, "freshness": label}


def identity_duplicate_person_detect(persons: list[dict], threshold: float = 0.7) -> list[dict[str, Any]]:
    """Detecta a mesma pessoa registrada duas vezes no caso.

    Compara cada par de registros com :func:`identity_link_score` e
    devolve os pares com score maior ou igual ao ``threshold``.
    """
    items = _require_list(persons, "persons")
    if not 0.0 <= threshold <= 1.0:
        raise ValidationError("threshold deve estar entre 0 e 1")
    duplicates: list[dict[str, Any]] = []
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            if not isinstance(items[i], dict) or not isinstance(items[j], dict):
                continue
            score = identity_link_score(items[i], items[j])["score"]
            if score >= threshold:
                duplicates.append({"person_a": _profile_label(items[i]), "person_b": _profile_label(items[j]),
                                   "score": round(score, 4), "indices": (i, j)})
    return duplicates


def identity_alias_chain(profiles: list[dict]) -> dict[str, Any]:
    """Monta a cadeia de aliases da pessoa (grafo de identificadores).

    Liga perfis que compartilham username, e-mail, telefone ou nome
    normalizado e devolve as cadeias (componentes conexos) com os
    aliases e as arestas que os ligam.
    """
    items = _require_list(profiles, "profiles")
    for item in items:
        if not isinstance(item, dict):
            raise ValidationError("cada perfil deve ser um dict")
    parent = list(range(len(items)))
    edges: list[dict[str, Any]] = []

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _identifiers(profile: dict) -> set[str]:
        ids: set[str] = set()
        if profile.get("username"):
            ids.add("user:" + str(profile["username"]).strip().lower())
        if profile.get("email"):
            ids.add("email:" + str(profile["email"]).strip().lower())
        if profile.get("phone"):
            ids.add("phone:" + _norm_phone(str(profile["phone"])))
        if profile.get("name"):
            ids.add("name:" + _strip_accents(str(profile["name"])))
        return ids

    id_sets = [_identifiers(p) for p in items]
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            shared = id_sets[i] & id_sets[j]
            if shared:
                parent[find(i)] = find(j)
                edges.append({"from": _profile_label(items[i]), "to": _profile_label(items[j]),
                              "shared": sorted(shared)})
    groups: dict[int, list[int]] = {}
    for index in range(len(items)):
        groups.setdefault(find(index), []).append(index)
    chains = []
    for members in groups.values():
        aliases = sorted({_profile_label(items[i]) for i in members})
        chains.append({"aliases": aliases, "size": len(members),
                       "usernames": sorted({str(items[i].get("username")) for i in members if items[i].get("username")})})
    return {"chains": chains, "edges": edges, "chain_count": len(chains)}


# ---------------------------------------------------------------------------
# URLs de busca pública (só montam URLs; nenhuma rede é feita aqui)


def identity_search_dorking(name: str, username: str | None = None, email: str | None = None,
                            location: str | None = None) -> list[dict[str, Any]]:
    """Monta buscas avançadas (dorks) da pessoa em buscadores públicos.

    Gera consultas com o nome entre aspas, combinadas com username,
    e-mail e localização, para Google, Bing e DuckDuckGo. Só devolve
    URLs; nada é buscado aqui.
    """
    person = _require_str(name, "name")
    queries = [f'"{person}"']
    if username:
        queries.append(f'"{person}" "{username.strip()}"')
        queries.append(f'"{username.strip()}" site:github.com')
    if email:
        _local_part(email)
        queries.append(f'"{email.strip()}"')
    if location:
        queries.append(f'"{person}" "{location.strip()}"')
    queries.append(f'"{person}" filetype:pdf')
    engines = {
        "google": "https://www.google.com/search?q=",
        "bing": "https://www.bing.com/search?q=",
        "duckduckgo": "https://duckduckgo.com/?q=",
    }
    results = []
    for engine, base in engines.items():
        for query in queries:
            results.append({"engine": engine, "query": query, "url": base + quote_plus(query)})
    return results


def identity_image_search_urls(name: str, username: str | None = None, avatar_url: str | None = None) -> dict[str, str]:
    """Monta URLs de busca por imagem ou avatar da pessoa.

    Devolve buscas por imagem no Google, Bing e Yandex, e a busca
    reversa no TinEye (quando há URL do avatar). Só monta URLs.
    """
    person = _require_str(name, "name")
    query = f"{person} {username.strip()}" if username else person
    urls = {
        "google_images": "https://www.google.com/search?tbm=isch&q=" + quote_plus(query),
        "bing_images": "https://www.bing.com/images/search?q=" + quote_plus(query),
        "yandex_images": "https://yandex.com/images/search?text=" + quote_plus(query),
        "google_lens": "https://lens.google.com/uploadbyurl?url=" + quote_plus(avatar_url.strip()) if avatar_url else "",
    }
    if avatar_url:
        urls["tineye"] = "https://tineye.com/search?url=" + quote_plus(avatar_url.strip())
    return urls


def identity_news_monitor_urls(name: str, username: str | None = None) -> list[dict[str, Any]]:
    """Monta URLs para monitorar o nome da pessoa em notícias.

    Gera buscas de notícias no Google News e no Bing News, com e sem
    username. Só monta URLs; o monitoramento em si é do operador.
    """
    person = _require_str(name, "name")
    queries = [f'"{person}"']
    if username:
        queries.append(f'"{person}" "{username.strip()}"')
    results = []
    for query in queries:
        results.append({"engine": "google_news", "query": query,
                        "url": "https://news.google.com/search?q=" + quote_plus(query) + "&hl=pt-BR&gl=BR&ceid=BR:pt-419"})
        results.append({"engine": "bing_news", "query": query,
                        "url": "https://www.bing.com/news/search?q=" + quote_plus(query)})
    return results
