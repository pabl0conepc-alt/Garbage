"""Assistente local do operador (grupo J, lote J01).

Ajuda o operador a resumir casos e documentos, explicar relações e
resultados, levantar hipóteses e redigir consultas — tudo com regras
determinísticas locais, sem modelo externo e sem rede. Nada aqui
consulta um LLM remoto: os resumos são extrativos (frases com maior
cobertura de termos do caso) e as respostas citam apenas fontes
fornecidas pelo operador, com verificação explícita de cada citação.

Limitação LGPD: o assistente só trabalha com dados do caso fornecidos
pelo operador; não busca pessoas nem dados pessoais. Afirmações sem
fonte no caso são sinalizadas por ``flag_unsupported_claim`` e nunca
apresentadas como fato.
"""

from __future__ import annotations

import copy
import re
from typing import Any

from ..errors import ValidationError

__all__ = [
    "summarize_case_for_operator",
    "summarize_document",
    "explain_entity_relationship",
    "explain_query_results",
    "suggest_next_investigative_step",
    "generate_investigative_hypotheses",
    "rank_hypotheses_by_evidence",
    "draft_search_queries",
    "translate_operator_question",
    "answer_with_citations",
    "verify_answer_citations",
    "flag_unsupported_claim",
    "request_operator_clarification",
    "set_assistant_tone",
    "set_assistant_verbosity",
    "limit_assistant_token_budget",
    "track_assistant_token_usage",
    "require_confirmation_for_write",
    "preview_assistant_action",
    "undo_assistant_action",
]

_TONES = ("direto", "técnico", "didático")
_VERBOSITY = ("curto", "normal", "detalhado")
_STOPWORDS = {
    "a", "o", "e", "de", "do", "da", "em", "um", "uma", "os", "as",
    "que", "com", "por", "para", "se", "no", "na", "nos", "nas", "ao",
    "ou", "é", "são", "foi", "ser", "ter", "como", "mais", "mas", "não",
    "the", "a", "an", "and", "of", "to", "in", "is", "was", "for",
}
_VAGUE = ("ele", "ela", "isso", "aquilo", "esse", "essa", "este", "esta",
          "coisa", "negócio", "alguém", "algum", "alguma", "lá", "aqui")
_WRITE_ACTIONS = {"create", "update", "delete", "write", "criar",
                  "atualizar", "excluir", "escrever", "importar", "exportar"}
_TOKEN_WORDS_PER_TOKEN = 0.75  # aproximação documentada: ~4 caracteres/token


def _require_mapping(value: Any, name: str) -> dict[str, Any]:
    """Valida que ``value`` é um dict e devolve uma cópia profunda."""
    if not isinstance(value, dict):
        raise ValidationError(f"{name} must be a dict")
    return copy.deepcopy(value)


def _require_list(value: Any, name: str) -> list[Any]:
    """Valida que ``value`` é uma lista e devolve uma cópia profunda."""
    if not isinstance(value, list):
        raise ValidationError(f"{name} must be a list")
    return copy.deepcopy(value)


def _clean(value: Any, limit: int = 4096) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value))[:limit]


def _require_text(value: Any, name: str, limit: int = 100_000) -> str:
    """Valida texto não vazio e devolve a versão limpa."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{name} must be a non-empty string")
    if len(value) > limit:
        raise ValidationError(f"{name} exceeds {limit} characters")
    return _clean(value.strip(), limit)


def _words(text: str) -> list[str]:
    """Palavras minúsculas de um texto, sem pontuação."""
    return re.findall(r"[a-z0-9áéíóúâêôãõç]+", text.lower())


def _keywords(text: str) -> dict[str, int]:
    """Frequência das palavras relevantes (sem stopwords) de um texto."""
    counts: dict[str, int] = {}
    for word in _words(text):
        if word in _STOPWORDS or len(word) < 3:
            continue
        counts[word] = counts.get(word, 0) + 1
    return counts


def _split_sentences(text: str) -> list[str]:
    """Divide um texto em frases, preservando a ordem."""
    parts = re.split(r"(?<=[.!?])\s+", text.strip())
    return [p.strip() for p in parts if p.strip()]


def _apply_tone(text: str, tone: str) -> str:
    """Reescreve o prefixo de uma resposta conforme o tom configurado."""
    if tone == "didático":
        return "Explicando passo a passo: " + text
    if tone == "técnico":
        return text
    return text


def estimate_tokens(text: str) -> int:
    """Estima tokens de um texto (~1 token por palavra, aproximação local)."""
    if not isinstance(text, str):
        raise ValidationError("text must be a string")
    return max(1, int(len(_words(text)) / _TOKEN_WORDS_PER_TOKEN))


def summarize_case_for_operator(case: dict[str, Any],
                                tone: str = "direto") -> dict[str, Any]:
    """Resume o caso em linguagem direta com achados e lacunas.

    Junta contagens, o achado mais grave, as lacunas declaradas e os
    próximos passos óbvios (achados sem evidência, recomendações sem
    responsável) num resumo curto pronto para leitura do operador.
    """
    case = _require_mapping(case, "case")
    if tone not in _TONES:
        raise ValidationError(f"tone must be one of {_TONES}")
    findings = case.get("findings") or []
    if not isinstance(findings, list):
        raise ValidationError("case.findings must be a list")
    severity_rank = {"crítica": 0, "critical": 0, "alta": 1, "high": 1,
                     "média": 2, "medium": 2, "baixa": 3, "low": 3}
    ranked = sorted(
        (f for f in findings if isinstance(f, dict)),
        key=lambda f: severity_rank.get(str(f.get("severity", "média")).lower(), 2))
    lines = [f"Caso {_clean(case.get('case_id', ''), 100)}: "
             f"{_clean(case.get('title', 'sem título'), 200)}."]
    lines.append(f"{len(findings)} achado(s) registrado(s).")
    if ranked:
        top = ranked[0]
        lines.append(f"Achado principal: {_clean(top.get('title', ''), 300)} "
                     f"(severidade {str(top.get('severity', '')).lower()}).")
    gaps = [g for g in case.get("gaps", []) if isinstance(g, str)]
    for gap in gaps[:5]:
        lines.append(f"Lacuna: {_clean(gap, 300)}.")
    unresolved = [f for f in ranked if not f.get("evidence")]
    if unresolved:
        lines.append(f"{len(unresolved)} achado(s) sem evidência registrada.")
    text = " ".join(lines)
    return {"case_id": _clean(case.get("case_id", ""), 100),
            "summary": _apply_tone(text, tone),
            "findings_count": len(findings),
            "top_finding": _clean(ranked[0].get("title", ""), 300) if ranked else "",
            "gaps": [_clean(g, 300) for g in gaps],
            "findings_without_evidence": len(unresolved)}


def summarize_document(text: str, max_sentences: int = 5) -> dict[str, Any]:
    """Resume um documento longo preservando citações.

    Resumo extrativo: pontua cada frase pela cobertura dos termos mais
    frequentes do documento e devolve as melhores, na ordem original,
    com o índice da frase de origem como citação.
    """
    text = _require_text(text, "text")
    if not isinstance(max_sentences, int) or max_sentences < 1:
        raise ValidationError("max_sentences must be a positive integer")
    sentences = _split_sentences(text)
    keywords = _keywords(text)
    scored = []
    for index, sentence in enumerate(sentences):
        score = sum(keywords.get(w, 0) for w in set(_words(sentence)))
        scored.append((score, index, sentence))
    scored.sort(key=lambda item: (-item[0], item[1]))
    chosen = sorted(scored[:max_sentences], key=lambda item: item[1])
    return {"sentences": [{"index": index, "text": sentence,
                           "citation": f"[frase {index + 1}]"}
                          for _, index, sentence in chosen],
            "total_sentences": len(sentences),
            "summary": " ".join(sentence for _, _, sentence in chosen)}


def explain_entity_relationship(entity_a: str, entity_b: str,
                                relations: list[dict[str, Any]]) -> dict[str, Any]:
    """Explica a relação entre duas entidades em linguagem simples.

    Procura nas relações fornecidas os caminhos diretos e indiretos
    (até dois saltos) entre as entidades e descreve cada um em
    linguagem natural, citando a fonte da relação.
    """
    entity_a = _require_text(entity_a, "entity_a", 200)
    entity_b = _require_text(entity_b, "entity_b", 200)
    relations = _require_list(relations, "relations")
    direct = []
    indirect: list[dict[str, Any]] = []
    nodes: dict[str, list[tuple[str, str, str]]] = {}
    for relation in relations:
        if not isinstance(relation, dict):
            raise ValidationError("each relation must be a dict")
        src = str(relation.get("from", "")).strip()
        dst = str(relation.get("to", "")).strip()
        kind = str(relation.get("type", "relacionado")).strip()
        source = str(relation.get("source", "")).strip()
        if not src or not dst:
            continue
        nodes.setdefault(src, []).append((dst, kind, source))
        nodes.setdefault(dst, [])
        if {src, dst} == {entity_a, entity_b}:
            direct.append({"from": src, "to": dst, "type": kind,
                           "source": source})
    for middle, kind1, src1 in nodes.get(entity_a, []):
        if middle in (entity_a, entity_b):
            continue
        for dst, kind2, src2 in nodes.get(middle, []):
            if dst == entity_b:
                indirect.append({"via": middle, "path": [
                    {"from": entity_a, "to": middle, "type": kind1, "source": src1},
                    {"from": middle, "to": entity_b, "type": kind2, "source": src2}]})
    if direct:
        explanation = (f"{entity_a} e {entity_b} têm relação direta: "
                       + "; ".join(f"{d['from']} {d['type']} {d['to']}"
                                   for d in direct) + ".")
    elif indirect:
        path = indirect[0]["path"]
        explanation = (f"{entity_a} e {entity_b} não têm relação direta, "
                       f"mas se ligam via {indirect[0]['via']}: "
                       f"{path[0]['from']} {path[0]['type']} {path[0]['to']} e "
                       f"{path[1]['from']} {path[1]['type']} {path[1]['to']}.")
    else:
        explanation = (f"Nenhuma relação encontrada entre {entity_a} e "
                       f"{entity_b} nas relações fornecidas.")
    return {"entity_a": entity_a, "entity_b": entity_b,
            "related": bool(direct or indirect),
            "direct": direct, "indirect": indirect,
            "explanation": explanation}


def explain_query_results(query: str,
                          results: list[dict[str, Any]]) -> dict[str, Any]:
    """Explica em linguagem natural o resultado de uma busca.

    Conta quantos resultados vieram, quais tipos predominam e destaca
    o primeiro resultado, para o operador entender o que a busca
    retornou sem ler item por item.
    """
    query = _require_text(query, "query", 1000)
    results = _require_list(results, "results")
    by_type: dict[str, int] = {}
    for result in results:
        if not isinstance(result, dict):
            raise ValidationError("each result must be a dict")
        kind = str(result.get("type", "resultado")).strip() or "resultado"
        by_type[kind] = by_type.get(kind, 0) + 1
    if not results:
        text = f"A busca por \"{query}\" não retornou resultados."
    else:
        top = ", ".join(f"{count} {kind}" for kind, count in
                        sorted(by_type.items(), key=lambda kv: -kv[1])[:3])
        first = results[0]
        text = (f"A busca por \"{query}\" retornou {len(results)} resultado(s): "
                f"{top}. Primeiro resultado: "
                f"{_clean(first.get('title', first.get('id', '')), 200)}.")
    return {"query": query, "total": len(results), "by_type": by_type,
            "explanation": text}


def suggest_next_investigative_step(case: dict[str, Any]) -> dict[str, Any]:
    """Sugere o próximo passo de investigação com justificativa.

    Regras locais, em ordem de prioridade: achado crítico sem
    evidência, lacuna declarada, recomendação sem responsável e, por
    fim, revisão do caso quando nada está pendente.
    """
    case = _require_mapping(case, "case")
    findings = case.get("findings") or []
    if not isinstance(findings, list):
        raise ValidationError("case.findings must be a list")
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        severity = str(finding.get("severity", "")).lower()
        if severity in ("crítica", "critical") and not finding.get("evidence"):
            return {"step": "Coletar evidência para o achado crítico "
                            f"'{_clean(finding.get('title', ''), 200)}'",
                    "reason": "Achado crítico sem evidência registrada não "
                              "sustenta conclusão.",
                    "priority": "alta"}
    gaps = [g for g in case.get("gaps", []) if isinstance(g, str) and g.strip()]
    if gaps:
        return {"step": f"Investigar a lacuna: {_clean(gaps[0], 300)}",
                "reason": "Lacuna declarada no caso ainda sem resposta.",
                "priority": "alta"}
    recommendations = case.get("recommendations") or []
    if isinstance(recommendations, list):
        for rec in recommendations:
            if isinstance(rec, dict) and not str(rec.get("owner", "")).strip():
                return {"step": "Atribuir responsável à recomendação "
                                f"'{_clean(rec.get('action', ''), 200)}'",
                        "reason": "Recomendação sem responsável tende a não "
                                  "ser executada.",
                        "priority": "média"}
    return {"step": "Revisar o caso e registrar a conclusão final",
            "reason": "Nenhuma pendência crítica, lacuna ou recomendação "
                      "sem responsável.",
            "priority": "baixa"}


def generate_investigative_hypotheses(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Gera hipóteses testáveis a partir das evidências.

    Para cada achado com evidência, formula uma hipótese no formato
    "se ... então ..." com o teste que a confirmaria ou refutaria e a
    evidência que a sustenta. Achados sem evidência geram hipótese
    marcada como não testável ainda.
    """
    findings = _require_list(findings, "findings")
    hypotheses = []
    for index, finding in enumerate(findings, start=1):
        if not isinstance(finding, dict):
            raise ValidationError("each finding must be a dict")
        title = _clean(finding.get("title", f"Achado {index}"), 300)
        evidence = [e for e in finding.get("evidence", [])
                    if isinstance(e, str)]
        if evidence:
            hypotheses.append({
                "id": f"H{index}",
                "hypothesis": f"Se {title.lower()}, então as evidências "
                              f"registradas devem se confirmar em fonte independente.",
                "test": "Buscar a mesma evidência em uma segunda fonte "
                        "independente e comparar.",
                "supporting_evidence": [_clean(e, 300) for e in evidence],
                "testable": True,
            })
        else:
            hypotheses.append({
                "id": f"H{index}",
                "hypothesis": f"{title} pode indicar atividade relevante, "
                              "mas ainda sem evidência.",
                "test": "Coletar evidência que confirme ou refute o achado.",
                "supporting_evidence": [],
                "testable": False,
            })
    return hypotheses


def rank_hypotheses_by_evidence(hypotheses: list[dict[str, Any]],
                                evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ordena hipóteses pela força da evidência disponível.

    Pontua cada hipótese pelo número de evidências de apoio e pelo
    peso declarado de cada evidência (``weight`` de 1 a 5, padrão 1).
    Empate é resolvido pela ordem original.
    """
    hypotheses = _require_list(hypotheses, "hypotheses")
    evidence = _require_list(evidence, "evidence")
    weights: dict[str, int] = {}
    for item in evidence:
        if not isinstance(item, dict):
            raise ValidationError("each evidence item must be a dict")
        weight = item.get("weight", 1)
        if not isinstance(weight, int) or not 1 <= weight <= 5:
            raise ValidationError("evidence weight must be an int from 1 to 5")
        weights[str(item.get("id", ""))] = weight
    ranked = []
    for order, hypothesis in enumerate(hypotheses):
        if not isinstance(hypothesis, dict):
            raise ValidationError("each hypothesis must be a dict")
        supporting = hypothesis.get("supporting_evidence", [])
        if not isinstance(supporting, list):
            raise ValidationError("supporting_evidence must be a list")
        score = sum(weights.get(str(e), 1) for e in supporting)
        ranked.append({"hypothesis": hypothesis, "score": score,
                       "order": order})
    ranked.sort(key=lambda item: (-item["score"], item["order"]))
    return [{"id": h["hypothesis"].get("id", ""),
             "hypothesis": _clean(h["hypothesis"].get("hypothesis", ""), 500),
             "score": h["score"],
             "supporting_count": len(h["hypothesis"].get("supporting_evidence", []))}
            for h in ranked]


# ---------------------------------------------------------------- consultas e respostas

def draft_search_queries(question: str) -> list[str]:
    """Redige consultas de busca a partir da pergunta do operador.

    Extrai os termos relevantes da pergunta e gera variações: a
    consulta exata entre aspas, a consulta com os termos principais e
    uma versão com sinônimos de investigação (evidência, registro,
    indicador) para ampliar a cobertura.
    """
    question = _require_text(question, "question", 1000)
    keywords = _keywords(question)
    terms = sorted(keywords, key=lambda w: (-keywords[w], w))
    if not terms:
        raise ValidationError("question has no usable search terms")
    main = " ".join(terms[:6])
    queries = [f'"{main}"', main]
    for extra in ("evidência", "registro", "indicador"):
        queries.append(f"{main} {extra}")
    return queries


def translate_operator_question(question: str) -> dict[str, Any]:
    """Traduz a pergunta do operador para uma consulta estruturada.

    Detecta a intenção (buscar, listar, contar, comparar, explicar)
    pelas palavras iniciais, extrai os termos e a entidade citada
    entre aspas quando houver, e devolve a consulta estruturada.
    """
    question = _require_text(question, "question", 1000)
    lowered = question.lower()
    intent = "buscar"
    for keyword, name in (("quantos", "contar"), ("quantas", "contar"),
                          ("liste", "listar"), ("listar", "listar"),
                          ("compare", "comparar"), ("comparar", "comparar"),
                          ("explique", "explicar"), ("por que", "explicar"),
                          ("porque", "explicar")):
        if keyword in lowered:
            intent = name
            break
    quoted = re.findall(r'"([^"]+)"', question)
    entity = quoted[0] if quoted else ""
    terms = sorted(_keywords(question), key=lambda w: -_keywords(question)[w])
    return {"intent": intent,
            "entity": entity,
            "terms": terms[:8],
            "original": question,
            "structured": {"intent": intent,
                           "filters": {"entity": entity} if entity else {},
                           "terms": terms[:8]}}


def answer_with_citations(question: str,
                          sources: list[dict[str, Any]]) -> dict[str, Any]:
    """Responde a pergunta citando fontes do caso.

    Procura nas fontes os trechos com maior sobreposição de termos com
    a pergunta e monta a resposta a partir deles, numerando as
    citações. Quando nenhuma fonte cobre a pergunta, responde que não
    há informação no caso — nunca inventa conteúdo.
    """
    question = _require_text(question, "question", 1000)
    sources = _require_list(sources, "sources")
    question_terms = set(_keywords(question))
    if not question_terms:
        raise ValidationError("question has no usable terms")
    scored = []
    for index, source in enumerate(sources, start=1):
        if not isinstance(source, dict):
            raise ValidationError("each source must be a dict")
        text = str(source.get("text", "")) or str(source.get("content", ""))
        overlap = question_terms & set(_words(text))
        scored.append((len(overlap), index, source, text))
    scored.sort(key=lambda item: (-item[0], item[1]))
    citations = []
    answer_parts = []
    for score, index, source, text in scored:
        if score == 0:
            continue
        citations.append({"n": len(citations) + 1,
                          "source_id": _clean(source.get("id", f"fonte {index}"), 100),
                          "excerpt": _clean(text, 300)})
        answer_parts.append(f"{_clean(text, 300)} [{len(citations)}]")
    if not citations:
        return {"question": question,
                "answer": "Não há informação sobre isso nas fontes do caso.",
                "citations": [], "covered": False}
    return {"question": question,
            "answer": " ".join(answer_parts),
            "citations": citations, "covered": True}


def verify_answer_citations(answer: dict[str, Any],
                            sources: list[dict[str, Any]]) -> dict[str, Any]:
    """Verifica se cada citação da resposta existe no caso.

    Confere se os números de citação citados no texto (``[n]``)
    correspondem a fontes existentes e se o trecho citado aparece de
    fato no texto da fonte. Devolve o veredito por citação.
    """
    answer = _require_mapping(answer, "answer")
    sources = _require_list(sources, "sources")
    by_id: dict[str, str] = {}
    for source in sources:
        if not isinstance(source, dict):
            raise ValidationError("each source must be a dict")
        by_id[str(source.get("id", ""))] = (
            str(source.get("text", "")) or str(source.get("content", "")))
    text = str(answer.get("answer", ""))
    cited_numbers = [int(n) for n in re.findall(r"\[(\d+)\]", text)]
    citations = answer.get("citations", [])
    if not isinstance(citations, list):
        raise ValidationError("answer.citations must be a list")
    results = []
    for citation in citations:
        if not isinstance(citation, dict):
            raise ValidationError("each citation must be a dict")
        number = citation.get("n")
        source_id = str(citation.get("source_id", ""))
        excerpt = str(citation.get("excerpt", ""))
        exists = source_id in by_id
        matches = exists and excerpt[:80] in by_id[source_id]
        results.append({"n": number, "source_id": source_id,
                        "exists": exists, "excerpt_matches": bool(matches),
                        "valid": bool(exists and matches)})
    orphan_numbers = [n for n in cited_numbers
                      if n not in {c.get("n") for c in citations
                                   if isinstance(c, dict)}]
    return {"all_valid": all(r["valid"] for r in results) and not orphan_numbers,
            "citations": results,
            "orphan_citation_numbers": orphan_numbers}


def flag_unsupported_claim(claims: list[dict[str, Any]],
                           sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sinaliza afirmações da IA sem fonte no caso.

    Uma afirmação é considerada sustentada quando ao menos dois termos
    relevantes dela aparecem em alguma fonte; caso contrário é
    sinalizada como sem suporte, com os termos que faltam.
    """
    claims = _require_list(claims, "claims")
    sources = _require_list(sources, "sources")
    corpus = " ".join(str(s.get("text", "")) or str(s.get("content", ""))
                      for s in sources if isinstance(s, dict))
    corpus_words = set(_words(corpus))
    flagged = []
    for claim in claims:
        if not isinstance(claim, dict):
            raise ValidationError("each claim must be a dict")
        text = str(claim.get("text", ""))
        if not text.strip():
            raise ValidationError("each claim needs non-empty text")
        terms = [w for w in set(_words(text)) if w not in _STOPWORDS and len(w) >= 3]
        missing = [w for w in terms if w not in corpus_words]
        supported = len(terms) - len(missing) >= 2 or not terms
        flagged.append({"text": _clean(text, 1000),
                        "supported": supported,
                        "missing_terms": sorted(missing),
                        "flag": None if supported else "sem suporte no caso"})
    return flagged


def request_operator_clarification(question: str) -> dict[str, Any]:
    """Pede esclarecimento quando a pergunta é ambígua.

    Detecta pronomes e termos vagos, pergunta com mais de uma
    interpretação possível e pergunta sem termos pesquisáveis, e
    devolve perguntas de esclarecimento específicas. Perguntas claras
    devolvem ``needs_clarification: False``.
    """
    question = _require_text(question, "question", 1000)
    words = set(_words(question))
    issues = []
    vague_found = sorted(words & set(_VAGUE))
    if vague_found:
        issues.append(f"termo vago: {', '.join(vague_found)}")
    if question.count("?") > 1:
        issues.append("mais de uma pergunta na mesma frase")
    if not _keywords(question):
        issues.append("nenhum termo pesquisável na pergunta")
    if not issues:
        return {"question": question, "needs_clarification": False,
                "issues": [], "clarification_questions": []}
    clarifications = []
    if vague_found:
        clarifications.append(
            f"O que você quer dizer com \"{vague_found[0]}\"? "
            "Informe o nome ou identificador exato.")
    if "mais de uma pergunta" in " ".join(issues):
        clarifications.append("Pode separar em uma pergunta por vez?")
    if "nenhum termo" in " ".join(issues):
        clarifications.append("Pode reformular incluindo o nome do caso, "
                              "entidade ou indicador?")
    return {"question": question, "needs_clarification": True,
            "issues": issues, "clarification_questions": clarifications}


# ---------------------------------------------------------------- configuração e controle

def _assistant_config(config: dict[str, Any] | None) -> dict[str, Any]:
    """Configuração do assistente com padrões, sem mutar a entrada."""
    base = {"tone": "direto", "verbosity": "normal",
            "token_budget_per_response": 2000,
            "token_budget_per_session": 20000,
            "require_confirmation_for_write": True}
    if config is None:
        return base
    config = _require_mapping(config, "config")
    base.update({k: v for k, v in config.items() if k in base})
    return base


def set_assistant_tone(config: dict[str, Any] | None,
                       tone: str) -> dict[str, Any]:
    """Define o tom das respostas (direto, técnico, didático)."""
    if tone not in _TONES:
        raise ValidationError(f"tone must be one of {_TONES}")
    result = _assistant_config(config)
    result["tone"] = tone
    return result


def set_assistant_verbosity(config: dict[str, Any] | None,
                            verbosity: str) -> dict[str, Any]:
    """Define o nível de detalhe das respostas (curto, normal, detalhado)."""
    if verbosity not in _VERBOSITY:
        raise ValidationError(f"verbosity must be one of {_VERBOSITY}")
    result = _assistant_config(config)
    result["verbosity"] = verbosity
    return result


def limit_assistant_token_budget(config: dict[str, Any] | None,
                                 per_response: int,
                                 per_session: int) -> dict[str, Any]:
    """Limita os tokens por resposta e por sessão."""
    for name, value in (("per_response", per_response),
                        ("per_session", per_session)):
        if not isinstance(value, int) or value < 1:
            raise ValidationError(f"{name} must be a positive integer")
    if per_response > per_session:
        raise ValidationError("per_response cannot exceed per_session")
    result = _assistant_config(config)
    result["token_budget_per_response"] = per_response
    result["token_budget_per_session"] = per_session
    return result


def track_assistant_token_usage(session: dict[str, Any],
                                tokens: int) -> dict[str, Any]:
    """Registra o uso de tokens por sessão e por caso.

    Soma os tokens ao total da sessão e ao total do caso informado,
    e sinaliza quando o orçamento da sessão configurado é excedido.
    A sessão de entrada não é mutada.
    """
    session = _require_mapping(session, "session")
    if not isinstance(tokens, int) or tokens < 0:
        raise ValidationError("tokens must be a non-negative integer")
    session["tokens_used"] = int(session.get("tokens_used", 0)) + tokens
    case_id = str(session.get("case_id", ""))
    by_case = session.get("tokens_by_case", {})
    if not isinstance(by_case, dict):
        by_case = {}
    by_case[case_id] = int(by_case.get(case_id, 0)) + tokens
    session["tokens_by_case"] = by_case
    budget = session.get("token_budget_per_session")
    session["budget_exceeded"] = (isinstance(budget, int) and budget > 0
                                  and session["tokens_used"] > budget)
    return session


def require_confirmation_for_write(config: dict[str, Any] | None,
                                   enabled: bool) -> dict[str, Any]:
    """Exige confirmação do operador antes de ação de escrita."""
    if not isinstance(enabled, bool):
        raise ValidationError("enabled must be a bool")
    result = _assistant_config(config)
    result["require_confirmation_for_write"] = enabled
    return result


def preview_assistant_action(action: dict[str, Any]) -> dict[str, Any]:
    """Mostra a prévia da ação que o assistente executará.

    Descreve a ação (tipo, alvo e parâmetros resumidos), indica se ela
    é de escrita e se exige confirmação conforme a política local, e
    estima o impacto — sem executar nada.
    """
    action = _require_mapping(action, "action")
    action_type = str(action.get("type", "")).strip().lower()
    if not action_type:
        raise ValidationError("action.type must be a non-empty string")
    target = _clean(action.get("target", ""), 300)
    params = action.get("params", {})
    if not isinstance(params, dict):
        raise ValidationError("action.params must be a dict")
    is_write = action_type in _WRITE_ACTIONS
    return {"type": action_type, "target": target,
            "summary": (f"{'Escrever' if is_write else 'Ler'} "
                        f"{action_type} em {target or 'alvo não informado'}"),
            "is_write": is_write,
            "requires_confirmation": is_write,
            "params_preview": {k: _clean(v, 200) for k, v in params.items()},
            "reversible": action_type in ("create", "update", "criar", "atualizar")}


def undo_assistant_action(history: list[dict[str, Any]]) -> dict[str, Any]:
    """Desfaz a última ação executada pelo assistente.

    Remove a última ação reversível do histórico e devolve a ação
    desfeita com a instrução de reversão. Ações marcadas como
    irreversíveis não podem ser desfeitas. A lista original não é mutada.
    """
    history = _require_list(history, "history")
    if not history:
        raise ValidationError("history is empty: nothing to undo")
    last = history[-1]
    if not isinstance(last, dict):
        raise ValidationError("each history entry must be a dict")
    if last.get("reversible") is False:
        raise ValidationError("last action is marked irreversible")
    undone = copy.deepcopy(last)
    remaining = copy.deepcopy(history[:-1])
    return {"undone": undone, "remaining_history": remaining,
            "undo_note": (f"Ação '{_clean(last.get('type', ''), 100)}' em "
                          f"'{_clean(last.get('target', ''), 200)}' desfeita.")}
