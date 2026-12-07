"""Vazamentos e exposição de dados — lote C04, grupo C (candidatas).

Análise de vazamentos divulgados publicamente e de material fornecido
pelo próprio operador (corpus local, pastes e logs de stealer que ele
já tem em mãos). Nenhuma função aqui baixa, distribui ou consulta
bases reais de vazamento, nem verifica se um identificador específico
aparece num vazamento: tudo é análise do material dado pelo operador
ou montagem de URLs públicas de busca e de remoção.

Limitação LGPD: e-mails, senhas, telefones, CPFs e outros identificadores
são dados pessoais sensíveis. As funções deste módulo só tratam valores
fornecidos pelo próprio operador no âmbito de uma investigação legítima;
senhas nunca voltam em texto claro nas saídas (só hash SHA-256 e
amostra censurada) e nenhum dado é enviado para fora da máquina. Os
testes usam apenas fixtures sintéticas inventadas.
"""

from __future__ import annotations

import hashlib
import math
import re
from datetime import date, datetime, timezone
from typing import Any
from urllib.parse import quote_plus, urlencode

from ..errors import ValidationError

__all__ = [
    "breach_source_catalog_public",
    "breach_data_class_profile",
    "breach_password_pattern_profile",
    "breach_password_reuse_across_entries",
    "breach_email_domain_exposure_count",
    "breach_credential_age_profile",
    "breach_leak_source_reliability_score",
    "breach_paste_content_classify",
    "breach_paste_credential_extract",
    "breach_paste_url_extract",
    "breach_telegram_leak_channel_search_url",
    "breach_forum_mention_search_url",
    "breach_onion_search_url",
    "breach_ransomware_victim_search_url",
    "breach_ransomware_group_profile_public",
    "breach_stealer_log_family_classify",
    "breach_stealer_log_url_profile",
    "breach_stealer_log_credential_count",
    "breach_combo_password_strength_profile",
    "breach_hash_type_profile_corpus",
    "breach_cracked_password_match_local",
    "breach_notification_timeline_public",
    "breach_impact_score_estimate",
    "breach_exposure_report_build",
    "breach_data_removal_request_urls",
]

_MAX_ITEMS = 10000
_MAX_TEXT = 1_000_000

_DATA_CLASS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "email": ("email", "e-mail", "mail"),
    "senha": ("senha", "password", "passwd"),
    "hash_senha": ("hash", "bcrypt", "md5", "sha1", "sha256"),
    "nome": ("nome", "name", "full name", "fullname"),
    "telefone": ("telefone", "phone", "celular", "mobile"),
    "cpf": ("cpf",),
    "documento": ("rg", "cnh", "passport", "passaporte", "documento", "document"),
    "endereco": ("endereço", "endereco", "address", "rua", "cep"),
    "cartao": ("cartão", "cartao", "credit card", "card number", "cartão de crédito"),
    "cvv": ("cvv", "cvc"),
    "data_nascimento": ("nascimento", "birth", "dob", "data de nascimento"),
    "financeiro": ("banco", "bank", "conta", "account", "saldo", "balance", "pix"),
    "saude": ("saúde", "saude", "health", "medical", "hospital", "exame"),
    "localizacao": ("localização", "localizacao", "location", "gps", "latitude", "longitude"),
    "ip": ("ip address", "endereço ip", " ip "),
    "username": ("username", "usuário", "usuario", "login"),
    "biometria": ("biometria", "biometric", "digital", "fingerprint", "face id"),
}

_IMPACT_WEIGHTS: dict[str, int] = {
    "email": 8, "senha": 20, "hash_senha": 12, "nome": 6, "telefone": 10,
    "cpf": 25, "documento": 20, "endereco": 12, "cartao": 25, "cvv": 10,
    "data_nascimento": 10, "financeiro": 20, "saude": 30, "localizacao": 8,
    "ip": 5, "username": 5, "biometria": 30,
}

_COMMON_PASSWORDS = frozenset({
    "123456", "password", "123456789", "qwerty", "12345678", "111111",
    "123123", "12345", "1234567", "senha", "1234567890", "admin", "letmein",
    "welcome", "monkey", "dragon", "football", "master", "sunshine",
    "iloveyou", "trustno1", "000000", "abc123", "1234", "123456a",
    "password1", "123321", "654321", "qwerty123", "1q2w3e4r", "senha123",
    "brasil", "flamengo", "corinthians", "palmeiras", "vasco",
})

_STEALER_MARKERS: dict[str, tuple[str, ...]] = {
    "RedLine": ("userinformation.txt", "creditcards.txt", "passwords.txt", "cookies.txt", "autofill", "screenshots"),
    "Vidar": ("cc.txt", "passwords.txt", "cookies.txt", "autofill.txt", "screenshot.jpg", "files\\"),
    "Raccoon": ("system_info.txt", "passwords.txt", "cookies.txt", "autofill.txt", "wallets"),
    "Lumma": ("passwords.txt", "cookies.txt", "autofill", "wallets", "system.txt"),
    "StealC": ("passwords.txt", "cookies.txt", "autofill", "system_info"),
    "Vidar/RedLine genérico": ("passwords.txt", "cookies.txt"),
}

_RANSOMWARE_GROUPS: dict[str, dict[str, Any]] = {
    "lockbit": {
        "name": "LockBit",
        "aliases": ("LockBit 2.0", "LockBit 3.0", "LockBit Black"),
        "first_seen": "2019",
        "status": "ativo (fragmentado após a operação Cronos, 2024)",
        "tactics": ("RaaS", "dupla extorsão", "site de vazamento", "criptografia rápida"),
        "notes": "Um dos grupos RaaS mais prolíficos; operação policial internacional em 2024 apreendeu infraestrutura, mas afiliados continuaram ativos.",
    },
    "blackcat": {
        "name": "BlackCat / ALPHV",
        "aliases": ("ALPHV", "BlackCat"),
        "first_seen": "2021",
        "status": "inativo (saída de cena após o ataque à Change Healthcare, 2024)",
        "tactics": ("RaaS", "Rust", "dupla extorsão", "tripla extorsão"),
        "notes": "Escrito em Rust; desapareceu após reter o resgate da Change Healthcare.",
    },
    "alphv": {
        "name": "BlackCat / ALPHV",
        "aliases": ("ALPHV", "BlackCat"),
        "first_seen": "2021",
        "status": "inativo (saída de cena após o ataque à Change Healthcare, 2024)",
        "tactics": ("RaaS", "Rust", "dupla extorsão", "tripla extorsão"),
        "notes": "Escrito em Rust; desapareceu após reter o resgate da Change Healthcare.",
    },
    "clop": {
        "name": "Cl0p",
        "aliases": ("Clop", "Cl0p"),
        "first_seen": "2019",
        "status": "ativo",
        "tactics": ("exploração de zero-day em file transfer", "só extorsão, sem criptografia"),
        "notes": "Famoso pelos ataques ao MOVEit Transfer (2023) e a outros softwares de transferência de ficheiros.",
    },
    "cl0p": {
        "name": "Cl0p",
        "aliases": ("Clop", "Cl0p"),
        "first_seen": "2019",
        "status": "ativo",
        "tactics": ("exploração de zero-day em file transfer", "só extorsão, sem criptografia"),
        "notes": "Famoso pelos ataques ao MOVEit Transfer (2023) e a outros softwares de transferência de ficheiros.",
    },
    "revil": {
        "name": "REvil / Sodinokibi",
        "aliases": ("Sodinokibi", "REvil"),
        "first_seen": "2019",
        "status": "inativo (desmantelado em 2022)",
        "tactics": ("RaaS", "dupla extorsão", "ataques à cadeia de suprimentos"),
        "notes": "Responsável pelo ataque à Kaseya (2021); membros presos na Rússia em 2022.",
    },
    "conti": {
        "name": "Conti",
        "aliases": ("Conti",),
        "first_seen": "2020",
        "status": "dissolvido (2022)",
        "tactics": ("RaaS", "dupla extorsão", "ataques a governos"),
        "notes": "Declarou apoio à Rússia em 2022; vazamento interno de chats levou à dissolução e à dispersão dos membros.",
    },
    "ransomhub": {
        "name": "RansomHub",
        "aliases": ("RansomHub",),
        "first_seen": "2024",
        "status": "ativo",
        "tactics": ("RaaS", "dupla extorsão", "afiliados ex-ALPHV/LockBit"),
        "notes": "Surgiu em 2024 absorvendo afiliados de grupos desmantelados.",
    },
    "akira": {
        "name": "Akira",
        "aliases": ("Akira",),
        "first_seen": "2023",
        "status": "ativo",
        "tactics": ("dupla extorsão", "ataques a VPN", "Linux e Windows"),
        "notes": "Ativo desde 2023, com variantes para Linux/ESXi.",
    },
    "play": {
        "name": "Play",
        "aliases": ("Play", "PlayCrypt"),
        "first_seen": "2022",
        "status": "ativo",
        "tactics": ("dupla extorsão", "e-mail de contato no site de vazamento"),
        "notes": "Grupo que publica vítimas com e-mail de contato em vez de portal de negociação.",
    },
    "blackbasta": {
        "name": "Black Basta",
        "aliases": ("BlackBasta",),
        "first_seen": "2022",
        "status": "ativo",
        "tactics": ("dupla extorsão", "QakBot", "acesso inicial comprado"),
        "notes": "Ligado a antigos operadores do Conti; usa QakBot como acesso inicial.",
    },
    "medusa": {
        "name": "Medusa",
        "aliases": ("Medusa", "MedusaLocker"),
        "first_seen": "2021",
        "status": "ativo",
        "tactics": ("RaaS", "dupla extorsão", "site de vazamento com contagem regressiva"),
        "notes": "RaaS com site de vazamento que exibe contagem regressiva para publicação dos dados.",
    },
}

_REMOVAL_URLS: tuple[dict[str, str], ...] = (
    {"service": "Google — remoção de resultados", "url": "https://support.google.com/websearch/answer/9673730", "kind": "buscador"},
    {"service": "Bing — remoção de conteúdo", "url": "https://www.microsoft.com/pt-br/concern/bing", "kind": "buscador"},
    {"service": "Have I Been Pwned — opt-out", "url": "https://haveibeenpwned.com/OptOut", "kind": "vazamento"},
    {"service": "Mozilla Monitor — remoção", "url": "https://monitor.mozilla.org/", "kind": "vazamento"},
    {"service": "Spokeo — opt-out", "url": "https://www.spokeo.com/optout", "kind": "data broker"},
    {"service": "Whitepages — opt-out", "url": "https://www.whitepages.com/opt-out", "kind": "data broker"},
    {"service": "TruePeopleSearch — remoção", "url": "https://www.truepeoplesearch.com/removal", "kind": "data broker"},
    {"service": "MyLife — opt-out", "url": "https://www.mylife.com/opt-out", "kind": "data broker"},
    {"service": "BeenVerified — opt-out", "url": "https://www.beenverified.com/opt-out", "kind": "data broker"},
    {"service": "ANPD — petição LGPD (Brasil)", "url": "https://www.gov.br/anpd/pt-br", "kind": "regulador"},
)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://[^\s<>\")\]]+")
_CREDENTIAL_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}|[A-Za-z0-9._\-]{3,})\s*[:;|]\s*(\S+)\s*$"
)
_HASH_RE = re.compile(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{128}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _require_text(value: Any, name: str) -> str:
    """Valida uma entrada de texto não vazia e devolve-a sem espaços."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} deve ser uma string não vazia")
    return value.strip()


def _require_list(value: Any, name: str) -> list[Any]:
    """Valida uma lista (ou tuplo) e devolve-a como lista."""
    if not isinstance(value, (list, tuple)):
        raise ValidationError(f"{name} deve ser uma lista")
    if len(value) > _MAX_ITEMS:
        raise ValidationError(f"{name} excede o limite de {_MAX_ITEMS} itens")
    return list(value)


def _require_bounded_text(value: Any, name: str) -> str:
    """Valida um texto e impõe o limite de tamanho do módulo."""
    text = _require_text(value, name)
    if len(text) > _MAX_TEXT:
        raise ValidationError(f"{name} excede o limite de {_MAX_TEXT} caracteres")
    return text


def _sha256_hex(value: str) -> str:
    """SHA-256 hexadecimal de um valor (para referenciar sem expor)."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _mask_password(password: str) -> str:
    """Amostra censurada de uma senha: primeiro carácter + asteriscos."""
    if not password:
        return ""
    if len(password) == 1:
        return "*"
    return password[0] + "*" * (len(password) - 1)


def _parse_date(value: Any) -> date | None:
    """Converte uma data (``date``/str ISO) em ``date``, ou None."""
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(text).date()
        except ValueError:
            try:
                return date.fromisoformat(text[:10])
            except ValueError:
                return None
    return None


def _search_urls(query: str, extra: str = "") -> dict[str, str]:
    """URLs de busca nos motores públicos para uma consulta."""
    full = f"{query} {extra}".strip()
    encoded = urlencode({"q": full})
    encoded_plus = quote_plus(full)
    return {
        "duckduckgo": f"https://duckduckgo.com/?{encoded}",
        "google": f"https://www.google.com/search?{encoded}",
        "bing": f"https://www.bing.com/search?q={encoded_plus}",
    }


# ---------------------------------------------------------------------------
# Catálogo, classes de dados e corpus do operador


def breach_source_catalog_public() -> dict[str, Any]:
    """Catálogo curado de fontes públicas de divulgação de vazamentos.

    Lista serviços conhecidos de consulta/notificação de vazamentos com
    URL, tipo e se a consulta básica é gratuita. Não consulta nenhum
    deles — é só o catálogo para o operador escolher onde verificar.
    """
    sources = [
        {"name": "Have I Been Pwned", "url": "https://haveibeenpwned.com/", "kind": "consulta de vazamento", "free": True, "coverage": "vazamentos públicos agregados"},
        {"name": "Mozilla Monitor", "url": "https://monitor.mozilla.org/", "kind": "monitoramento", "free": True, "coverage": "vazamentos públicos agregados"},
        {"name": "CyberNews Leak Checker", "url": "https://cybernews.com/personal-data-leak-check/", "kind": "consulta de vazamento", "free": True, "coverage": "vazamentos públicos agregados"},
        {"name": "Identity Theft Resource Center", "url": "https://www.idtheftcenter.org/", "kind": "notificação e orientação", "free": True, "coverage": "vazamentos notificados nos EUA"},
        {"name": "BreachDirectory", "url": "https://breachdirectory.org/", "kind": "consulta de vazamento", "free": True, "coverage": "vazamentos públicos agregados"},
        {"name": "DeHashed", "url": "https://www.dehashed.com/", "kind": "consulta de vazamento", "free": False, "coverage": "vazamentos e stealer logs agregados"},
        {"name": "LeakCheck", "url": "https://leakcheck.io/", "kind": "consulta de vazamento", "free": False, "coverage": "vazamentos públicos agregados"},
        {"name": "Intelligence X", "url": "https://intelx.io/", "kind": "busca em vazamentos", "free": False, "coverage": "vazamentos, pastes e dark web"},
        {"name": "Snusbase", "url": "https://snusbase.com/", "kind": "consulta de vazamento", "free": False, "coverage": "vazamentos e combo lists agregados"},
        {"name": "Hudson Rock Infostealer Search", "url": "https://www.infostealers.com/", "kind": "consulta de stealer log", "free": True, "coverage": "computadores infectados por stealers"},
    ]
    return {"sources": sources, "total": len(sources)}


def breach_data_class_profile(description: str) -> dict[str, Any]:
    """Perfil de classes de dados presentes num vazamento divulgado.

    ``description`` é a descrição pública do vazamento (texto). Detecta
    classes de dados por palavras-chave e devolve ``{classes, counts,
    total_mentions}``.
    """
    text = _require_bounded_text(description, "description")
    lowered = text.lower()
    counts: dict[str, int] = {}
    for data_class, keywords in _DATA_CLASS_KEYWORDS.items():
        hits = 0
        for keyword in keywords:
            hits += lowered.count(keyword)
        if hits:
            counts[data_class] = hits
    classes = sorted(counts, key=lambda key: -counts[key])
    return {"classes": classes, "counts": counts, "total_mentions": sum(counts.values())}


def _password_charset(password: str) -> set[str]:
    """Classes de caracteres presentes numa senha."""
    classes: set[str] = set()
    for char in password:
        if char.islower():
            classes.add("lower")
        elif char.isupper():
            classes.add("upper")
        elif char.isdigit():
            classes.add("digit")
        else:
            classes.add("symbol")
    return classes


def breach_password_pattern_profile(passwords: list[Any]) -> dict[str, Any]:
    """Perfil de padrões de senha num corpus fornecido pelo operador.

    ``passwords`` é uma lista de senhas do corpus local. As senhas
    nunca voltam nas saídas — só estatísticas agregadas. Devolve
    tamanho (média/mediana/mín/máx), quota por padrão (só dígitos, só
    letras, ano no fim, sequência de teclado, repetição) e classes de
    caracteres.
    """
    entries = _require_list(passwords, "passwords")
    values = [str(item) for item in entries if isinstance(item, str) and item]
    if not values:
        return {
            "total": 0, "mean_length": 0.0, "median_length": 0, "min_length": 0,
            "max_length": 0, "patterns": {}, "charset_classes": {},
        }
    lengths = sorted(len(value) for value in values)
    middle = len(lengths) // 2
    median = lengths[middle] if len(lengths) % 2 else (lengths[middle - 1] + lengths[middle]) / 2
    patterns = {
        "digits_only": 0, "letters_only": 0, "mixed_alnum": 0, "with_symbol": 0,
        "year_suffix": 0, "keyboard_sequence": 0, "repeated_chars": 0,
        "common_password": 0,
    }
    keyboard = ("qwerty", "asdf", "zxcv", "1234", "12345", "1q2w3e", "qazwsx")
    charset_counts: dict[str, int] = {}
    for value in values:
        lowered = value.lower()
        if value.isdigit():
            patterns["digits_only"] += 1
        elif value.isalpha():
            patterns["letters_only"] += 1
        else:
            patterns["mixed_alnum"] += 1
        if any(not char.isalnum() for char in value):
            patterns["with_symbol"] += 1
        if re.search(r"(19|20)\d{2}$", value):
            patterns["year_suffix"] += 1
        if any(seq in lowered for seq in keyboard):
            patterns["keyboard_sequence"] += 1
        if re.search(r"(.)\1{2,}", value):
            patterns["repeated_chars"] += 1
        if lowered in _COMMON_PASSWORDS:
            patterns["common_password"] += 1
        for cls in _password_charset(value):
            charset_counts[cls] = charset_counts.get(cls, 0) + 1
    total = len(values)
    return {
        "total": total,
        "mean_length": round(sum(lengths) / total, 2),
        "median_length": median,
        "min_length": lengths[0],
        "max_length": lengths[-1],
        "patterns": {key: {"count": count, "share": round(count / total, 4)} for key, count in patterns.items()},
        "charset_classes": {key: {"count": count, "share": round(count / total, 4)} for key, count in charset_counts.items()},
    }


def breach_password_reuse_across_entries(entries: list[Any]) -> dict[str, Any]:
    """Detecta a mesma senha em vários e-mails do corpus.

    ``entries`` é uma lista de ``{email, password}`` do corpus do
    operador. Agrupa por SHA-256 da senha — a senha nunca volta em
    texto claro. Devolve ``{groups, total_reused, affected_emails}``;
    cada grupo tem ``password_sha256``, ``emails`` e ``count``.
    """
    records = _require_list(entries, "entries")
    by_hash: dict[str, set[str]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        email = str(record.get("email") or "").strip().lower()
        password = str(record.get("password") or "")
        if not email or not password:
            continue
        by_hash.setdefault(_sha256_hex(password), set()).add(email)
    groups = [
        {"password_sha256": digest, "emails": sorted(emails), "count": len(emails)}
        for digest, emails in by_hash.items()
        if len(emails) > 1
    ]
    groups.sort(key=lambda group: -group["count"])
    affected = {email for group in groups for email in group["emails"]}
    return {
        "groups": groups,
        "total_reused": len(groups),
        "affected_emails": sorted(affected),
        "affected_count": len(affected),
    }


def breach_email_domain_exposure_count(entries: list[Any]) -> dict[str, Any]:
    """Conta exposição por domínio num corpus fornecido.

    ``entries`` é uma lista de ``{email, ...}`` (ou de strings de
    e-mail). Devolve ``{total, domains, top_domain}`` com a contagem
    por domínio, ordenada.
    """
    records = _require_list(entries, "entries")
    counts: dict[str, int] = {}
    invalid = 0
    for record in records:
        if isinstance(record, dict):
            email = str(record.get("email") or "")
        elif isinstance(record, str):
            email = record
        else:
            invalid += 1
            continue
        match = _EMAIL_RE.search(email)
        if not match:
            invalid += 1
            continue
        domain = match.group(0).rsplit("@", 1)[-1].lower()
        counts[domain] = counts.get(domain, 0) + 1
    total = sum(counts.values())
    ordered = dict(sorted(counts.items(), key=lambda kv: -kv[1]))
    return {
        "total": total,
        "domains": ordered,
        "top_domain": next(iter(ordered), None),
        "invalid": invalid,
    }


def breach_credential_age_profile(
    entries: list[Any], reference_date: Any = None
) -> dict[str, Any]:
    """Perfil de idade das credenciais num corpus fornecido.

    ``entries`` é uma lista de registos com ``date``/``breach_date``
    (ISO). ``reference_date`` é a data de referência (padrão: hoje).
    Devolve ``{total, buckets, mean_age_days, oldest, newest}`` com
    faixas de idade (<1 ano, 1-3, 3-5, >5 anos, sem data).
    """
    records = _require_list(entries, "entries")
    reference = _parse_date(reference_date) if reference_date is not None else date.today()
    if reference is None:
        raise ValidationError("reference_date inválida")
    buckets = {"<1 ano": 0, "1-3 anos": 0, "3-5 anos": 0, ">5 anos": 0, "sem data": 0}
    ages: list[int] = []
    oldest: str | None = None
    newest: str | None = None
    for record in records:
        if not isinstance(record, dict):
            buckets["sem data"] += 1
            continue
        raw = record.get("date") or record.get("breach_date") or record.get("created_at")
        parsed = _parse_date(raw)
        if parsed is None:
            buckets["sem data"] += 1
            continue
        age_days = (reference - parsed).days
        ages.append(age_days)
        if oldest is None or parsed.isoformat() < oldest:
            oldest = parsed.isoformat()
        if newest is None or parsed.isoformat() > newest:
            newest = parsed.isoformat()
        if age_days < 365:
            buckets["<1 ano"] += 1
        elif age_days < 3 * 365:
            buckets["1-3 anos"] += 1
        elif age_days < 5 * 365:
            buckets["3-5 anos"] += 1
        else:
            buckets[">5 anos"] += 1
    mean_age = round(sum(ages) / len(ages), 1) if ages else 0.0
    return {
        "total": len(records),
        "buckets": buckets,
        "mean_age_days": mean_age,
        "oldest": oldest,
        "newest": newest,
    }


def breach_leak_source_reliability_score(source: dict[str, Any]) -> dict[str, Any]:
    """Score de confiabilidade de uma fonte pública de vazamento.

    ``source`` tem ``name`` e, opcionalmente, ``has_primary_evidence``
    (bool), ``cross_references`` (nº de fontes que confirmam),
    ``reputation`` (0-20), ``sample_size`` e ``age_days``. Devolve
    ``{score, level, factors}`` com o peso de cada fator (0-100).
    """
    if not isinstance(source, dict):
        raise ValidationError("source deve ser um dicionário")
    name = _require_text(source.get("name"), "name")
    factors: dict[str, int] = {}
    factors["primary_evidence"] = 30 if source.get("has_primary_evidence") else 0
    cross = source.get("cross_references") or 0
    try:
        cross = int(cross)
    except (TypeError, ValueError):
        cross = 0
    factors["cross_references"] = min(25, max(0, cross) * 5)
    reputation = source.get("reputation")
    try:
        reputation = int(reputation) if reputation is not None else 10
    except (TypeError, ValueError):
        reputation = 10
    factors["reputation"] = max(0, min(20, reputation))
    sample = source.get("sample_size")
    try:
        sample = int(sample) if sample is not None else 0
    except (TypeError, ValueError):
        sample = 0
    factors["sample_size"] = 15 if sample >= 1000 else (10 if sample >= 100 else (5 if sample > 0 else 0))
    age = source.get("age_days")
    try:
        age = int(age) if age is not None else 0
    except (TypeError, ValueError):
        age = 0
    factors["recency"] = 10 if age <= 30 else (5 if age <= 365 else 0)
    score = sum(factors.values())
    level = "alta" if score >= 75 else ("média" if score >= 45 else "baixa")
    return {"name": name, "score": score, "level": level, "factors": factors}


# ---------------------------------------------------------------------------
# Pastes


def breach_paste_content_classify(text: str) -> dict[str, Any]:
    """Classifica o conteúdo de um paste público fornecido.

    Detecta sinais de dump de credenciais, lista de hashes, dados
    pessoais, cartões, código ou spam. Devolve ``{category,
    confidence, signals}`` com a contagem de cada sinal.
    """
    content = _require_bounded_text(text, "text")
    lines = content.splitlines()
    signals: dict[str, int] = {}
    credential_lines = 0
    for line in lines:
        match = _CREDENTIAL_LINE_RE.match(line)
        if match and match.group(1).lower() not in ("http", "https"):
            credential_lines += 1
    signals["credential_lines"] = credential_lines
    signals["emails"] = len(_EMAIL_RE.findall(content))
    signals["hashes"] = len(_HASH_RE.findall(content))
    signals["urls"] = len(_URL_RE.findall(content))
    signals["cards"] = len(_CARD_RE.findall(content))
    signals["cpf"] = len(re.findall(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b", content))
    signals["phones"] = len(re.findall(r"\b(?:\+55\s?)?(?:\(?\d{2}\)?\s?)?\d{4,5}-?\d{4}\b", content))
    signals["code_markers"] = len(re.findall(r"(?m)^\s*(?:def |class |function |import |#include|<\?php)", content))
    signals["base64_blobs"] = len(re.findall(r"(?m)^[A-Za-z0-9+/]{40,}={0,2}$", content))
    if signals["credential_lines"] >= 3 or (signals["emails"] >= 5 and signals["credential_lines"] >= 1):
        category, confidence = "credential_dump", 0.9
    elif signals["hashes"] >= 5:
        category, confidence = "hash_list", 0.85
    elif signals["cards"] >= 3:
        category, confidence = "card_dump", 0.85
    elif signals["emails"] >= 10 or signals["cpf"] >= 3 or signals["phones"] >= 5:
        category, confidence = "personal_data", 0.8
    elif signals["code_markers"] >= 3:
        category, confidence = "code", 0.8
    elif signals["base64_blobs"] >= 3:
        category, confidence = "encoded_blob", 0.7
    elif signals["urls"] >= 5:
        category, confidence = "url_list", 0.7
    else:
        category, confidence = "other", 0.5
    return {"category": category, "confidence": confidence, "signals": signals}


def breach_paste_credential_extract(text: str) -> dict[str, Any]:
    """Extrai credenciais de texto de paste fornecido pelo operador.

    Reconhece linhas ``email:senha`` / ``utilizador:senha`` (e com
    ``;`` ou ``|``). A senha nunca volta em texto claro: só a amostra
    censurada e o SHA-256. Devolve ``{total, entries}``.
    """
    content = _require_bounded_text(text, "text")
    entries: list[dict[str, Any]] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        match = _CREDENTIAL_LINE_RE.match(line)
        if not match or match.group(1).lower() in ("http", "https"):
            continue
        login, password = match.group(1), match.group(2)
        entries.append(
            {
                "line": lineno,
                "login": login,
                "is_email": "@" in login,
                "password_masked": _mask_password(password),
                "password_sha256": _sha256_hex(password),
            }
        )
    return {"total": len(entries), "entries": entries}


def breach_paste_url_extract(text: str) -> dict[str, Any]:
    """Extrai URLs de texto de paste fornecido pelo operador.

    Devolve ``{total, urls, domains}`` com as URLs deduplicadas e a
    contagem por domínio.
    """
    content = _require_bounded_text(text, "text")
    urls: list[str] = []
    seen: set[str] = set()
    for match in _URL_RE.finditer(content):
        url = match.group(0).rstrip(".,;")
        if url not in seen:
            seen.add(url)
            urls.append(url)
    domains: dict[str, int] = {}
    for url in urls:
        host = url.split("/", 3)[2].lower() if "/" in url[8:] else ""
        if host:
            domains[host] = domains.get(host, 0) + 1
    return {
        "total": len(urls),
        "urls": urls,
        "domains": dict(sorted(domains.items(), key=lambda kv: -kv[1])),
    }


# ---------------------------------------------------------------------------
# URLs de busca pública


def breach_telegram_leak_channel_search_url(query: str) -> dict[str, str]:
    """Monta URL de busca pública de canal de vazamento no Telegram.

    O Telegram não tem busca web pública de canais; montam-se as URLs
    dos motores de busca com ``site:t.me``. Só monta as URLs — não faz
    nenhuma requisição.
    """
    clean = _require_text(query, "query")
    return _search_urls(f"site:t.me {clean}", "leak vazamento")


def breach_forum_mention_search_url(query: str, forum: str | None = None) -> dict[str, str]:
    """Monta URL de busca pública de menção de vazamento em fóruns.

    ``forum`` restringe a busca a um domínio de fórum (ex.:
    ``breachforums.is``). Só monta as URLs — não faz nenhuma requisição.
    """
    clean = _require_text(query, "query")
    extra = f"site:{forum.strip()}" if forum and forum.strip() else "forum leak"
    return _search_urls(clean, extra)


def breach_onion_search_url(query: str) -> dict[str, str]:
    """Monta URL de busca pública em motor de busca onion Ahmia.

    Devolve a URL do Ahmia (``ahmia.fi``) e as URLs dos motores
    públicos. Só monta as URLs — não faz nenhuma requisição nem acessa
    a rede Tor.
    """
    clean = _require_text(query, "query")
    encoded = urlencode({"q": clean})
    urls = _search_urls(clean, "onion leak")
    urls["ahmia"] = f"https://ahmia.fi/search/?{encoded}"
    return urls


def breach_ransomware_victim_search_url(victim: str) -> dict[str, str]:
    """Monta URL de busca pública de vítima em site de vazamento de ransomware.

    Só monta as URLs dos motores de busca — não faz nenhuma requisição
    nem acessa sites de vazamento (muitos são .onion).
    """
    clean = _require_text(victim, "victim")
    return _search_urls(clean, "ransomware leak site vítima")


def breach_ransomware_group_profile_public(group: str) -> dict[str, Any]:
    """Perfil público de um grupo de ransomware a partir de fontes abertas.

    Usa um catálogo curado de grupos conhecidos (nome, aliases, ano de
    surgimento, estado e táticas, conforme reportagem pública). Para
    grupos desconhecidos devolve ``known: False`` com URLs de busca.
    """
    clean = _require_text(group, "group")
    key = re.sub(r"[^a-z0-9]", "", clean.lower())
    profile = _RANSOMWARE_GROUPS.get(key)
    if profile is None:
        return {
            "group": clean,
            "known": False,
            "search_urls": _search_urls(clean, "ransomware group"),
        }
    return {"group": clean, "known": True, "search_urls": _search_urls(profile["name"], "ransomware"), **profile}


# ---------------------------------------------------------------------------
# Stealer logs (material do operador)


def breach_stealer_log_family_classify(log_text: str) -> dict[str, Any]:
    """Classifica a família de stealer pelo formato do log fornecido.

    Compara os nomes de ficheiro/estrutura do log com marcadores
    conhecidos de famílias (RedLine, Vidar, Raccoon, Lumma, StealC).
    Devolve ``{family, confidence, candidates}`` com a pontuação de
    cada família candidata.
    """
    text = _require_bounded_text(log_text, "log_text")
    lowered = text.lower()
    candidates: list[dict[str, Any]] = []
    for family, markers in _STEALER_MARKERS.items():
        matched = [marker for marker in markers if marker in lowered]
        score = len(matched) / len(markers) if markers else 0.0
        candidates.append(
            {"family": family, "score": round(score, 2), "matched": matched}
        )
    candidates.sort(key=lambda item: -item["score"])
    best = candidates[0] if candidates and candidates[0]["score"] > 0 else None
    family = best["family"] if best else "desconhecida"
    # O marcador genérico só vale quando nenhuma família específica pontuou.
    if family == "Vidar/RedLine genérico" and len(candidates) > 1 and candidates[1]["score"] > 0:
        family = candidates[1]["family"]
        best = candidates[1]
    return {
        "family": family,
        "confidence": best["score"] if best else 0.0,
        "candidates": candidates,
    }


def breach_stealer_log_url_profile(log_text: str) -> dict[str, Any]:
    """Perfil de domínios presentes em stealer log fornecido.

    Extrai URLs e hosts do texto do log. Devolve ``{total_urls,
    domains, onion_count, ip_count, top_domain}``.
    """
    text = _require_bounded_text(log_text, "log_text")
    urls = [match.group(0).rstrip(".,;") for match in _URL_RE.finditer(text)]
    hosts = re.findall(r"(?i)(?:url|host|site)\s*[:=]\s*([A-Za-z0-9.\-]+)", text)
    domains: dict[str, int] = {}
    onion = 0
    ips = 0
    for url in urls:
        host = url.split("/", 3)[2].lower() if "/" in url[8:] else ""
        if host:
            domains[host] = domains.get(host, 0) + 1
            if host.endswith(".onion"):
                onion += 1
            if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
                ips += 1
    for host in hosts:
        host = host.lower()
        if "." in host:
            domains[host] = domains.get(host, 0) + 1
    ordered = dict(sorted(domains.items(), key=lambda kv: -kv[1]))
    return {
        "total_urls": len(urls),
        "domains": ordered,
        "domain_count": len(ordered),
        "onion_count": onion,
        "ip_count": ips,
        "top_domain": next(iter(ordered), None),
    }


def breach_stealer_log_credential_count(log_text: str) -> dict[str, Any]:
    """Conta credenciais num stealer log fornecido pelo operador.

    Conta linhas de senha que aparecem até 3 linhas depois de uma
    linha de URL, e linhas de login no mesmo intervalo. Devolve
    ``{credentials, url_lines, password_lines, login_lines}``.
    """
    text = _require_bounded_text(log_text, "log_text")
    lines = text.splitlines()
    url_lines = 0
    password_lines = 0
    login_lines = 0
    credentials = 0
    last_url = -10
    for index, line in enumerate(lines):
        lowered = line.lower()
        if "://" in line or re.match(r"\s*(url|host|site)\s*[:=]", lowered):
            url_lines += 1
            last_url = index
        if re.match(r"\s*(password|pass|pwd)\s*[:=]", lowered):
            password_lines += 1
            if index - last_url <= 3:
                credentials += 1
        if re.match(r"\s*(login|username|user|email)\s*[:=]", lowered):
            login_lines += 1
    return {
        "credentials": credentials,
        "url_lines": url_lines,
        "password_lines": password_lines,
        "login_lines": login_lines,
    }


# ---------------------------------------------------------------------------
# Combos, hashes e listas locais


def _password_entropy(password: str) -> float:
    """Entropia estimada de uma senha (bits) pelo tamanho do alfabeto."""
    charset = 0
    if any(char.islower() for char in password):
        charset += 26
    if any(char.isupper() for char in password):
        charset += 26
    if any(char.isdigit() for char in password):
        charset += 10
    if any(not char.isalnum() for char in password):
        charset += 33
    if charset == 0:
        return 0.0
    return len(password) * math.log2(charset)


def breach_combo_password_strength_profile(entries: list[Any]) -> dict[str, Any]:
    """Perfil de força de senhas num combo list fornecido.

    ``entries`` é uma lista de ``{email, password}`` do corpus do
    operador. Classifica cada senha por entropia estimada (fraca <40
    bits, média 40-60, forte >60) e sinaliza senhas comuns. As senhas
    nunca voltam nas saídas — só contagens e hashes.
    """
    records = _require_list(entries, "entries")
    buckets = {"weak": 0, "medium": 0, "strong": 0}
    entropies: list[float] = []
    common = 0
    weakest: list[dict[str, Any]] = []
    total = 0
    for record in records:
        if not isinstance(record, dict):
            continue
        password = str(record.get("password") or "")
        if not password:
            continue
        total += 1
        entropy = _password_entropy(password)
        entropies.append(entropy)
        if password.lower() in _COMMON_PASSWORDS:
            common += 1
        if entropy < 40:
            buckets["weak"] += 1
            weakest.append({"password_sha256": _sha256_hex(password), "entropy": round(entropy, 1)})
        elif entropy <= 60:
            buckets["medium"] += 1
        else:
            buckets["strong"] += 1
    weakest.sort(key=lambda item: item["entropy"])
    return {
        "total": total,
        "buckets": buckets,
        "weak_share": round(buckets["weak"] / total, 4) if total else 0.0,
        "mean_entropy": round(sum(entropies) / len(entropies), 1) if entropies else 0.0,
        "common_passwords": common,
        "weakest": weakest[:10],
    }


_HASH_PATTERNS: tuple[tuple[str, Any], ...] = (
    ("bcrypt", re.compile(r"^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$")),
    ("argon2", re.compile(r"^\$argon2[di]\$")),
    ("scrypt", re.compile(r"^\$scrypt\$")),
    ("md5crypt", re.compile(r"^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$")),
    ("sha512crypt", re.compile(r"^\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$")),
    ("sha256crypt", re.compile(r"^\$5\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$")),
    ("sha512", re.compile(r"^[0-9a-fA-F]{128}$")),
    ("sha256", re.compile(r"^[0-9a-fA-F]{64}$")),
    ("sha1", re.compile(r"^[0-9a-fA-F]{40}$")),
    ("md5_or_ntlm", re.compile(r"^[0-9a-fA-F]{32}$")),
)


def breach_hash_type_profile_corpus(hashes: list[Any]) -> dict[str, Any]:
    """Perfil de tipos de hash presentes num corpus fornecido.

    ``hashes`` é uma lista de strings de hash. Detecta bcrypt, argon2,
    scrypt, md5crypt, sha512crypt, sha256crypt, SHA-512/256/1 e
    MD5/NTLM (32 hex é ambíguo e fica como ``md5_or_ntlm``). Devolve
    ``{total, types, unknown}``.
    """
    entries = _require_list(hashes, "hashes")
    types: dict[str, int] = {}
    unknown: list[str] = []
    for value in entries:
        if not isinstance(value, str) or not value.strip():
            continue
        clean = value.strip()
        matched = None
        for name, pattern in _HASH_PATTERNS:
            if pattern.match(clean):
                matched = name
                break
        if matched:
            types[matched] = types.get(matched, 0) + 1
        else:
            unknown.append(clean[:64])
    return {
        "total": sum(types.values()) + len(unknown),
        "types": dict(sorted(types.items(), key=lambda kv: -kv[1])),
        "unknown": unknown,
    }


def breach_cracked_password_match_local(
    password: str, cracked_list: list[Any]
) -> dict[str, Any]:
    """Casa uma senha com lista local de senhas vazadas do operador.

    ``cracked_list`` pode ter senhas em texto claro ou hashes hex
    (MD5, SHA-1 ou SHA-256). A comparação usa hashes, sem expor a
    senha: devolve ``{found, matched_by}`` com o algoritmo que casou
    (``md5``/``sha1``/``sha256``/``plaintext``).
    """
    clean = _require_text(password, "password")
    entries = _require_list(cracked_list, "cracked_list")
    candidates = {
        "md5": hashlib.md5(clean.encode("utf-8")).hexdigest(),
        "sha1": hashlib.sha1(clean.encode("utf-8")).hexdigest(),
        "sha256": hashlib.sha256(clean.encode("utf-8")).hexdigest(),
    }
    for item in entries:
        if not isinstance(item, str):
            continue
        value = item.strip()
        if not value:
            continue
        if value == clean:
            return {"found": True, "matched_by": "plaintext"}
        lowered = value.lower()
        for algorithm, digest in candidates.items():
            if lowered == digest:
                return {"found": True, "matched_by": algorithm}
    return {"found": False, "matched_by": None}


# ---------------------------------------------------------------------------
# Linha do tempo, impacto e relatório


def breach_notification_timeline_public(events: list[Any]) -> dict[str, Any]:
    """Linha do tempo de divulgação pública de um vazamento.

    ``events`` é uma lista de ``{date, source, description}``. Devolve
    os eventos ordenados, os intervalos entre divulgações consecutivas
    e o período total coberto.
    """
    records = _require_list(events, "events")
    parsed: list[dict[str, Any]] = []
    for event in records:
        if not isinstance(event, dict):
            continue
        when = _parse_date(event.get("date"))
        if when is None:
            continue
        parsed.append(
            {
                "date": when.isoformat(),
                "source": str(event.get("source") or ""),
                "description": str(event.get("description") or ""),
            }
        )
    parsed.sort(key=lambda item: item["date"])
    gaps: list[dict[str, Any]] = []
    for earlier, later in zip(parsed, parsed[1:]):
        days = (
            date.fromisoformat(later["date"]) - date.fromisoformat(earlier["date"])
        ).days
        gaps.append({"from": earlier["date"], "to": later["date"], "days": days})
    span = 0
    if len(parsed) >= 2:
        span = (
            date.fromisoformat(parsed[-1]["date"]) - date.fromisoformat(parsed[0]["date"])
        ).days
    return {
        "events": parsed,
        "total": len(parsed),
        "gaps": gaps,
        "span_days": span,
        "first": parsed[0]["date"] if parsed else None,
        "last": parsed[-1]["date"] if parsed else None,
    }


def breach_impact_score_estimate(
    data_classes: list[Any], records_affected: int | None = None
) -> dict[str, Any]:
    """Estima o impacto de um vazamento por classes de dados expostas.

    ``data_classes`` é a lista de classes (ex.: ``email``, ``cpf``,
    ``senha``, ``cartao``). Cada classe tem um peso; o número de
    registos afetados soma até 10 pontos (escala logarítmica). Devolve
    ``{score, level, classes, weights}`` (0-100; nível baixo/médio/
    alto/crítico).
    """
    classes = _require_list(data_classes, "data_classes")
    normalized = [str(item).strip().lower() for item in classes if str(item).strip()]
    weights: dict[str, int] = {}
    for data_class in normalized:
        if data_class in _IMPACT_WEIGHTS:
            weights[data_class] = _IMPACT_WEIGHTS[data_class]
    score = sum(weights.values())
    if records_affected is not None:
        if isinstance(records_affected, bool) or not isinstance(records_affected, int) or records_affected < 0:
            raise ValidationError("records_affected deve ser um inteiro >= 0")
        if records_affected > 0:
            score += min(10, int(math.log10(records_affected)) + 1)
    score = min(100, score)
    level = (
        "baixo" if score < 30 else ("médio" if score < 60 else ("alto" if score < 85 else "crítico"))
    )
    return {
        "score": score,
        "level": level,
        "classes": sorted(set(normalized)),
        "weights": weights,
        "records_affected": records_affected,
    }


_SEVERITY_RANK = {"baixa": 0, "média": 1, "alta": 2, "crítica": 3}


def breach_exposure_report_build(
    identifier: str, findings: list[Any]
) -> dict[str, Any]:
    """Monta relatório consolidado de exposição de um identificador.

    ``identifier`` é o e-mail/utilizador/telefone investigado e
    ``findings`` é a lista de achados do operador, cada um com
    ``source``, ``data_classes`` e, opcionalmente, ``date`` e
    ``severity``. Devolve o relatório com totais, classes unidas,
    severidade máxima e o período coberto. Nenhum achado deve conter
    senhas em texto claro.
    """
    clean = _require_text(identifier, "identifier")
    records = _require_list(findings, "findings")
    normalized: list[dict[str, Any]] = []
    classes: set[str] = set()
    sources: set[str] = set()
    severity_counts: dict[str, int] = {}
    max_severity = "baixa"
    dates: list[str] = []
    for finding in records:
        if not isinstance(finding, dict):
            continue
        source = str(finding.get("source") or "").strip()
        severity = str(finding.get("severity") or "baixa").strip().lower()
        if severity not in _SEVERITY_RANK:
            severity = "baixa"
        finding_classes = [
            str(item).strip().lower()
            for item in (finding.get("data_classes") or [])
            if str(item).strip()
        ]
        classes.update(finding_classes)
        if source:
            sources.add(source)
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        if _SEVERITY_RANK[severity] > _SEVERITY_RANK[max_severity]:
            max_severity = severity
        when = _parse_date(finding.get("date"))
        if when is not None:
            dates.append(when.isoformat())
        normalized.append(
            {
                "source": source,
                "data_classes": finding_classes,
                "date": when.isoformat() if when else None,
                "severity": severity,
            }
        )
    dates.sort()
    return {
        "identifier": clean,
        "total_findings": len(normalized),
        "sources": sorted(sources),
        "data_classes": sorted(classes),
        "max_severity": max_severity,
        "severity_counts": severity_counts,
        "first_seen": dates[0] if dates else None,
        "last_seen": dates[-1] if dates else None,
        "findings": normalized,
    }


def breach_data_removal_request_urls(service: str | None = None) -> dict[str, Any]:
    """Monta URLs públicas de pedido de remoção e opt-out.

    Lista curada de páginas de remoção de buscadores, serviços de
    consulta de vazamento, data brokers e do regulador brasileiro
    (ANPD/LGPD). ``service`` filtra por nome. Só monta as URLs — não
    faz nenhuma requisição.
    """
    urls = [dict(item) for item in _REMOVAL_URLS]
    if service is not None:
        needle = _require_text(service, "service").lower()
        urls = [item for item in urls if needle in item["service"].lower()]
    return {"urls": urls, "total": len(urls)}
