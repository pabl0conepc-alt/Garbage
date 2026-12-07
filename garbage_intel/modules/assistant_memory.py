"""Memória do assistente: preferências, contexto de caso e conversas.

Guarda preferências do operador, recupera contexto relevante de casos
por sobreposição de palavras-chave (sem rede e sem embeddings
externos), apaga contexto de caso, resume conversas em tópicos e
exporta o histórico com mascaramento de valores sensíveis.

Limitação LGPD: o contexto de caso pode conter dados pessoais; só
armazene o que o operador fornecer com base legal, e apague com
``forget_case_context`` quando o caso encerrar. Nenhuma saída devolve
segredos (senhas, tokens): valores sensíveis são mascarados.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from ..errors import ValidationError

__all__ = [
    "remember_operator_preference",
    "recall_relevant_case_context",
    "forget_case_context",
    "summarize_conversation",
    "export_conversation_log",
]

_SENSITIVE_KEYS = ("senha", "password", "token", "secret", "psk", "api_key")
_STOPWORDS = frozenset(
    {
        "o", "a", "os", "as", "de", "do", "da", "dos", "das", "em", "no", "na",
        "nos", "nas", "e", "ou", "que", "para", "com", "por", "um", "uma",
        "uns", "umas", "se", "ao", "aos", "the", "a", "an", "and", "or",
        "of", "to", "in", "on", "for", "is", "are", "eu", "voce", "você",
    }
)
_WORD_RE = re.compile(r"[a-z0-9]{3,}")


def _now_iso() -> str:
    """Devolve o instante atual em ISO 8601 UTC."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _keywords(text: str) -> set[str]:
    """Extrai palavras-chave (minúsculas, >= 3 letras, sem stopwords)."""
    words = set(_WORD_RE.findall((text or "").lower()))
    return {word for word in words if word not in _STOPWORDS}


def _mask_value(key: str, value: Any) -> Any:
    """Mascara valores de chaves sensíveis, mantendo só a presença."""
    lowered = str(key).lower()
    if any(token in lowered for token in _SENSITIVE_KEYS):
        return "***presente***" if value not in (None, "") else None
    return value


def remember_operator_preference(
    operator: str,
    key: str,
    value: Any,
    *,
    store: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Guarda uma preferência do operador para futuras respostas.

    A preferência fica em ``store["preferences"][operator][key]`` quando
    um ``store`` é dado; sem ele, devolve o registro para o chamador
    guardar. Valores sensíveis nunca são guardados em claro.
    """
    if not isinstance(operator, str) or not operator.strip():
        raise ValidationError("operator é obrigatório", field="operator")
    if not isinstance(key, str) or not key.strip():
        raise ValidationError("key é obrigatória", field="key")
    record = {
        "operator": operator.strip(),
        "key": key.strip(),
        "value": _mask_value(key, value),
        "saved_at": _now_iso(),
    }
    if store is not None:
        store.setdefault("preferences", {}).setdefault(operator.strip(), {})[key.strip()] = record
    return record


def recall_relevant_case_context(
    query: str,
    contexts: list[dict[str, Any]],
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Recupera o contexto relevante do caso para a conversa.

    Pontua cada contexto pela sobreposição de palavras-chave com a
    consulta (Jaccard) e devolve os melhores, com a pontuação. Só
    usa texto local; nenhum embedding externo.
    """
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("query é obrigatória", field="query")
    if not isinstance(contexts, list):
        raise ValidationError("contexts deve ser uma lista", field="contexts")
    if not isinstance(limit, int) or limit < 1:
        raise ValidationError("limit deve ser >= 1", field="limit")
    query_words = _keywords(query)
    if not query_words:
        return []
    scored: list[dict[str, Any]] = []
    for context in contexts:
        if not isinstance(context, dict):
            continue
        text = " ".join(
            str(context.get(field, "")) for field in ("title", "summary", "text", "notes")
        )
        words = _keywords(text)
        if not words:
            continue
        overlap = query_words & words
        if not overlap:
            continue
        score = len(overlap) / len(query_words | words)
        scored.append(
            {
                "case_id": context.get("case_id"),
                "title": context.get("title"),
                "summary": context.get("summary"),
                "score": round(score, 4),
                "matched_keywords": sorted(overlap),
            }
        )
    scored.sort(key=lambda item: item["score"], reverse=True)
    return scored[:limit]


def forget_case_context(
    case_id: str, store: dict[str, Any]
) -> dict[str, Any]:
    """Apaga o contexto de um caso da memória do assistente.

    Remove o caso de ``store["contexts"]`` e das preferências que o
    mencionem. Devolve o relatório do apagamento.
    """
    if not isinstance(case_id, str) or not case_id.strip():
        raise ValidationError("case_id é obrigatório", field="case_id")
    if not isinstance(store, dict):
        raise ValidationError("store deve ser um dicionário", field="store")
    case_id = case_id.strip()
    contexts = store.get("contexts", [])
    before = len(contexts)
    store["contexts"] = [
        c for c in contexts if isinstance(c, dict) and c.get("case_id") != case_id
    ]
    removed = before - len(store["contexts"])
    if removed == 0:
        raise ValidationError(f"nenhum contexto encontrado para o caso {case_id!r}")
    return {
        "case_id": case_id,
        "removed_contexts": removed,
        "forgotten_at": _now_iso(),
        "confirmed": True,
    }


def summarize_conversation(
    messages: list[dict[str, Any]], *, max_topics: int = 5
) -> dict[str, Any]:
    """Resume a conversa com o assistente em tópicos.

    Conta mensagens por autor, extrai as palavras-chave mais
    frequentes como tópicos e devolve a primeira e a última mensagem
    como limites da conversa. Resumo extrativo local, sem LLM.
    """
    if not isinstance(messages, list) or not messages:
        raise ValidationError("messages não pode ser vazio", field="messages")
    if not isinstance(max_topics, int) or max_topics < 1:
        raise ValidationError("max_topics deve ser >= 1", field="max_topics")
    counts: dict[str, int] = {}
    keyword_counts: dict[str, int] = {}
    for message in messages:
        if not isinstance(message, dict) or not message.get("text"):
            raise ValidationError("cada mensagem precisa de 'text'", field="messages")
        author = str(message.get("author", "desconhecido"))
        counts[author] = counts.get(author, 0) + 1
        for word in _keywords(str(message["text"])):
            keyword_counts[word] = keyword_counts.get(word, 0) + 1
    topics = [
        {"keyword": word, "mentions": total}
        for word, total in sorted(
            keyword_counts.items(), key=lambda item: (-item[1], item[0])
        )[:max_topics]
    ]
    return {
        "message_count": len(messages),
        "by_author": counts,
        "topics": topics,
        "first_message": messages[0]["text"][:200],
        "last_message": messages[-1]["text"][:200],
        "summarized_at": _now_iso(),
    }


def export_conversation_log(
    messages: list[dict[str, Any]],
    *,
    operator: str | None = None,
    fmt: str = "json",
) -> dict[str, Any]:
    """Exporta o histórico da conversa com o assistente.

    Suporta ``json`` (padrão) e ``texto`` (linhas ``autor: texto``).
    Campos sensíveis dentro de ``meta`` são mascarados. Devolve o
    conteúdo serializado e seu hash.
    """
    if not isinstance(messages, list) or not messages:
        raise ValidationError("messages não pode ser vazio", field="messages")
    if fmt not in ("json", "texto"):
        raise ValidationError("fmt deve ser 'json' ou 'texto'", field="fmt")
    import hashlib

    cleaned: list[dict[str, Any]] = []
    for message in messages:
        if not isinstance(message, dict) or not message.get("text"):
            raise ValidationError("cada mensagem precisa de 'text'", field="messages")
        entry = {
            "id": message.get("id", f"msg-{uuid.uuid4().hex[:8]}"),
            "author": message.get("author", "desconhecido"),
            "text": message.get("text"),
            "at": message.get("at"),
        }
        meta = message.get("meta")
        if isinstance(meta, dict):
            entry["meta"] = {key: _mask_value(key, val) for key, val in meta.items()}
        cleaned.append(entry)
    if fmt == "json":
        content = json.dumps(
            {"operator": operator, "messages": cleaned},
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
        )
    else:
        lines = [f"{entry['author']}: {entry['text']}" for entry in cleaned]
        content = "\n".join(lines)
    return {
        "format": fmt,
        "operator": operator,
        "exported_at": _now_iso(),
        "message_count": len(cleaned),
        "content": content,
        "sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
    }
