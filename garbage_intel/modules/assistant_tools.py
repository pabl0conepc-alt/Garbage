"""Ferramentas de apoio ao assistente sobre texto (lote J05, grupo J).

Extração e classificação puramente locais (regex e contagem de
palavras-chave, só stdlib): nenhuma chamada a LLM remoto. Os resultados
são sugestões para revisão do operador, nunca vereditos finais.

Limitação LGPD: o texto analisado pode conter dados pessoais
fornecidos pelo operador no âmbito do caso; as saídas só repetem
trechos do próprio texto de entrada e não cruzam com fontes externas.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from ..errors import ValidationError

__all__ = [
    "extract_entities_from_text",
    "extract_timeline_from_text",
    "classify_document_topic",
    "detect_language_of_text",
    "transcribe_audio_summary",
]

_MAX_TEXT = 1_000_000

_PATTERNS = {
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "url": re.compile(r"https?://[^\s\"'<>]+"),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "ipv6": re.compile(r"\b(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}\b"),
    "sha256": re.compile(r"\b[0-9a-fA-F]{64}\b"),
    "md5": re.compile(r"\b[0-9a-fA-F]{32}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "cnpj": re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"),
}

_DATE_ISO = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_DATE_BR = re.compile(r"\b(\d{2})/(\d{2})/(\d{4})\b")

_TOPICS = {
    "malware": ["malware", "ransomware", "trojan", "vírus", "virus", "payload", "backdoor"],
    "phishing": ["phishing", "boleto falso", "link malicioso", "engenharia social", "spoofing"],
    "vazamento": ["vazamento", "breach", "exposição de dados", "dados expostos", "leak"],
    "financeiro": ["fatura", "pagamento", "boleto", "pix", "transferência", "banco"],
    "juridico": ["contrato", "processo", "advogado", "tribunal", "lgpd", "notificação"],
    "rede": ["firewall", "roteador", "dns", "proxy", "vpn", "porta", "tráfego"],
}

_STOPWORDS = {
    "pt": {"de", "a", "o", "que", "e", "do", "da", "em", "um", "para", "com", "não", "uma", "os", "no", "se", "na", "por", "mais", "as", "dos", "como", "mas", "foi", "ao", "ele", "das", "tem", "à", "seu", "sua", "ou", "ser", "quando", "muito", "há", "nos", "já", "está", "eu", "também", "só", "pelo", "pela", "até", "isso", "ela", "entre", "era", "depois", "sem", "mesmo", "aos", "ter", "seus", "quem", "nas", "me", "esse", "eles", "estão", "você", "tinha", "foram", "essa", "num", "nem", "suas", "meu", "às", "minha", "têm", "numa", "pelos", "elas", "havia", "seja", "qual", "será", "nós", "tenho", "lhe", "deles", "essas", "esses", "pelas", "este", "fosse", "dele"},
    "en": {"the", "be", "to", "of", "and", "a", "in", "that", "it", "was", "for", "on", "are", "as", "with", "his", "they", "i", "at", "be", "this", "have", "from", "or", "one", "had", "by", "word", "but", "not", "what", "all", "were", "we", "when", "your", "can", "said", "there", "use", "an", "each", "which", "she", "do", "how", "their", "if", "will", "up", "other", "about", "out", "many", "then", "them", "these", "so", "some", "her", "would", "make", "like", "him", "into", "time", "has", "look", "two", "more", "write", "go", "see", "number", "no", "way", "could", "people", "my", "than", "first", "water", "been", "call", "who", "oil", "its", "now", "find", "long", "down", "day", "did", "get", "come", "made", "may", "part"},
    "es": {"de", "la", "que", "el", "en", "y", "a", "los", "del", "se", "las", "por", "un", "para", "con", "no", "una", "su", "al", "lo", "como", "más", "pero", "sus", "le", "ya", "o", "este", "sí", "porque", "esta", "entre", "cuando", "muy", "sin", "sobre", "también", "me", "hasta", "hay", "donde", "quien", "desde", "todo", "nos", "durante", "todos", "uno", "les", "ni", "contra", "eso", "ante", "ellos", "e", "esto", "mí", "antes", "algunos", "qué", "yo", "otro", "otras", "otra", "él", "tanto", "esa", "estos", "mucho", "quienes", "nada", "muchos", "cual", "poco", "ella", "estar", "estas", "algunas", "algo", "nosotros", "mi", "mis", "tú", "te", "ti", "tu", "tus", "ellas", "nosotras", "vosotros", "vosotras", "os", "mío", "mía", "míos", "mías", "tuyo", "tuya", "tuyos", "tuyas", "suyo", "suya", "suyos", "suyas", "nuestro", "nuestra", "nuestros", "nuestras", "vuestro", "vuestra", "vuestros", "vuestras", "esos", "esas", "estoy", "estás", "está", "estamos", "estáis", "están", "esté", "estés", "estemos", "estéis", "estén", "estaré", "estarás", "estará", "estaremos", "estaréis", "estarán", "estaría", "estarías", "estaríamos", "estaríais", "estarían", "estaba", "estabas", "estábamos", "estabais", "estaban", "estuve", "estuviste", "estuvo", "estuvimos", "estuvisteis", "estuvieron", "estuviera", "estuvieras", "estuviéramos", "estuvierais", "estuvieran", "estuviese", "estuvieses", "estuviésemos", "estuvieseis", "estuviesen", "estando", "estado", "estada", "estados", "estadas", "estad", "he", "has", "ha", "hemos", "habéis", "han", "haya", "hayas", "hayamos", "hayáis", "hayan", "habré", "habrás", "habrá", "habremos", "habréis", "habrán", "habría", "habrías", "habríamos", "habríais", "habrían", "había", "habías", "habíamos", "habíais", "habían", "hube", "hubiste", "hubo", "hubimos", "hubisteis", "hubieron", "hubiera", "hubieras", "hubiéramos", "hubierais", "hubieran", "hubiese", "hubieses", "hubiésemos", "hubieseis", "hubiesen", "habiendo", "habido", "habida", "habidos", "habidas", "soy", "eres", "es", "somos", "sois", "son", "sea", "seas", "seamos", "seáis", "sean", "seré", "serás", "será", "seremos", "seréis", "serán", "sería", "serías", "seríamos", "seríais", "serían", "era", "eras", "éramos", "erais", "eran", "fui", "fuiste", "fue", "fuimos", "fuisteis", "fueron", "fuera", "fueras", "fuéramos", "fuerais", "fueran", "fuese", "fueses", "fuésemos", "fueseis", "fuesen", "sintiendo", "sentido", "sentida", "sentidos", "sentidas", "siente", "sentid", "tengo", "tienes", "tiene", "tenemos", "tenéis", "tienen", "tenga", "tengas", "tengamos", "tengáis", "tengan", "tendré", "tendrás", "tendrá", "tendremos", "tendréis", "tendrán", "tendría", "tendrías", "tendríamos", "tendríais", "tendrían", "tenía", "tenías", "teníamos", "teníais", "tenían", "tuve", "tuviste", "tuvo", "tuvimos", "tuvisteis", "tuvieron", "tuviera", "tuvieras", "tuviéramos", "tuvierais", "tuvieran", "tuviese", "tuvieses", "tuviésemos", "tuvieseis", "tuviesen", "teniendo", "tenido", "tenida", "tenidos", "tenidas", "tened"},
}


def _check_text(text: Any) -> str:
    """Valida o texto de entrada."""
    if not isinstance(text, str):
        raise ValidationError("text precisa ser uma string")
    if not text.strip():
        raise ValidationError("text não pode ser vazio")
    if len(text) > _MAX_TEXT:
        raise ValidationError("text excede o tamanho máximo permitido")
    return text


def _sentences(text: str) -> list[str]:
    """Divide o texto em frases simples."""
    parts = re.split(r"(?<=[.!?])\s+", text.strip())
    return [p.strip() for p in parts if p.strip()]


def extract_entities_from_text(text: str) -> dict[str, list[str]]:
    """Extrai entidades de texto com revisão do operador.

    Devolve entidades encontradas por padrão (e-mail, URL, IP, hash,
    CVE, CNPJ) sem ordenação garantida e sem deduplicação externa.
    O operador deve revisar antes de usar qualquer entidade no caso.
    """
    text = _check_text(text)
    found: dict[str, list[str]] = {}
    for kind, pattern in _PATTERNS.items():
        matches = sorted(set(pattern.findall(text)))
        if kind == "cve":
            matches = [m.upper() for m in matches]
        if matches:
            found[kind] = matches
    return found


def extract_timeline_from_text(text: str) -> list[dict[str, str]]:
    """Extrai eventos datados de texto para a linha do tempo.

    Reconhece datas ISO (AAAA-MM-DD) e brasileiras (DD/MM/AAAA) e
    associa cada data à frase em que aparece, ordenando por data.
    """
    text = _check_text(text)
    events: list[dict[str, Any]] = []
    for sentence in _sentences(text):
        for match in _DATE_ISO.finditer(sentence):
            year, month, day = match.groups()
            events.append({"date": f"{year}-{month}-{day}", "event": sentence, "_sort": (year, month, day)})
        for match in _DATE_BR.finditer(sentence):
            day, month, year = match.groups()
            events.append({"date": f"{year}-{month}-{day}", "event": sentence, "_sort": (year, month, day)})
    events.sort(key=lambda e: e["_sort"])
    return [{"date": e["date"], "event": e["event"]} for e in events]


def classify_document_topic(text: str) -> dict[str, Any]:
    """Classifica o tópico de um documento para triagem.

    Pontuação por palavras-chave por tópico; devolve o tópico vencedor,
    a pontuação de todos os tópicos e a confiança relativa.
    """
    text = _check_text(text)
    lowered = text.lower()
    scores = {topic: sum(lowered.count(kw) for kw in kws) for topic, kws in _TOPICS.items()}
    total = sum(scores.values())
    best = max(scores, key=lambda t: (scores[t], t))
    return {
        "topic": best if total else "indefinido",
        "scores": scores,
        "confidence": round(scores[best] / total, 4) if total else 0.0,
        "total_hits": total,
    }


def detect_language_of_text(text: str) -> dict[str, Any]:
    """Detecta o idioma de um texto para roteamento de análise.

    Contagem de stopwords em PT, EN e ES (stdlib). Devolve o idioma
    vencedor e a contagem por idioma; empates favorecem PT.
    """
    text = _check_text(text)
    words = re.findall(r"[a-zà-úñ]+", text.lower())
    counts = {lang: sum(1 for w in words if w in stops) for lang, stops in _STOPWORDS.items()}
    total = sum(counts.values())
    best = max(("pt", "en", "es"), key=lambda lang: counts[lang])
    return {
        "language": best if total else "indefinido",
        "scores": counts,
        "confidence": round(counts[best] / total, 4) if total else 0.0,
        "words_checked": len(words),
    }


def transcribe_audio_summary(transcript: str, max_points: int = 5) -> dict[str, Any]:
    """Resume uma transcrição de áudio em pontos-chave.

    Recebe a transcrição já feita (este módulo não processa áudio) e
    escolhe as frases mais relevantes por palavras de sinalização
    (conclusão, decisão, prazo, risco, ação).
    """
    text = _check_text(transcript)
    if not isinstance(max_points, int) or isinstance(max_points, bool) or not 1 <= max_points <= 20:
        raise ValidationError("max_points precisa ser um inteiro entre 1 e 20")
    signals = ["conclu", "decid", "prazo", "risco", "ação", "acao", "precisa", "importante", "alerta", "urgente", "responsável", "responsavel", "entregar", "aprova"]
    scored: list[tuple[int, str]] = []
    for sentence in _sentences(text):
        lowered = sentence.lower()
        score = sum(1 for s in signals if s in lowered) * 10 + min(len(sentence.split()), 30)
        scored.append((score, sentence))
    scored.sort(key=lambda item: -item[0])
    points = [s for _, s in scored[:max_points]]
    word_count = Counter(re.findall(r"[a-zà-ú]+", text.lower()))
    keywords = [w for w, _ in word_count.most_common(8) if len(w) > 3]
    return {
        "key_points": points,
        "points": len(points),
        "keywords": keywords,
        "sentences": len(_sentences(text)),
    }
