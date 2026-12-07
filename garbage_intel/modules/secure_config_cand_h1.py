"""Drift de sshd_config contra baseline — lote H02 (grupo H).

Compara apenas textos exportados pelo próprio operador (o
``sshd_config`` atual e o baseline salvo). Tudo é offline e
somente leitura: nada acessa o sistema ao vivo, nada executa e
nenhuma rede é usada. Cada mudança é classificada como
``melhoria``, ``regressao``, ``neutra``, ``nova`` ou ``removida``,
com atenção especial a chaves de segurança (PermitRootLogin,
PasswordAuthentication, PermitEmptyPasswords e similares).

Limitação LGPD: este módulo só processa exports de hosts sob
responsabilidade do próprio operador. Nada aqui busca dados de
terceiros, nada sai do host e nada serve para doxxing.
"""

from __future__ import annotations

import re
from typing import Any

from ..errors import ValidationError

_MAX_TEXT = 2 * 1024 * 1024
_MAX_LINES = 100_000

# Chaves cuja mudança para um valor mais permissivo é regressão.
_SECURITY_KEYS = {
    "permitrootlogin": {"seguro": {"no", "prohibit-password", "without-password", "forced-commands-only"}, "inseguro": {"yes"}},
    "passwordauthentication": {"seguro": {"no"}, "inseguro": {"yes"}},
    "pubkeyauthentication": {"seguro": {"yes"}, "inseguro": {"no"}},
    "permitemptypasswords": {"seguro": {"no"}, "inseguro": {"yes"}},
    "x11forwarding": {"seguro": {"no"}, "inseguro": {"yes"}},
    "allowtcpforwarding": {"seguro": {"no"}, "inseguro": {"yes"}},
    "gatewayports": {"seguro": {"no"}, "inseguro": {"yes"}},
    "permituserenvironment": {"seguro": {"no"}, "inseguro": {"yes"}},
    "hostbasedauthentication": {"seguro": {"no"}, "inseguro": {"yes"}},
    "challengeresponseauthentication": {"seguro": {"no"}, "inseguro": {"yes"}},
    "kbdinteractiveauthentication": {"seguro": {"no"}, "inseguro": {"yes"}},
    "usepam": {"seguro": {"yes"}, "inseguro": {"no"}},
    "strictmodes": {"seguro": {"yes"}, "inseguro": {"no"}},
    "ignorerhosts": {"seguro": {"yes"}, "inseguro": {"no"}},
    "permitsrootlogin": {"seguro": {"no"}, "inseguro": {"yes"}},
}

# Mudanças numéricas: menor é mais seguro.
_NUMERIC_TIGHTER_IS_BETTER = {"maxauthtries", "logingracetime", "maxsessions", "clientaliveinterval"}


def _require_text(value: Any, what: str) -> str:
    """Valida que a entrada é texto dentro do limite."""
    if not isinstance(value, str):
        raise ValidationError(f"{what} precisa ser texto")
    if len(value) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} bytes")
    return value


def _parse_sshd_config(text: str) -> dict[str, tuple[int, str]]:
    """Extrai chave -> (linha, valor) de um sshd_config.

    A primeira ocorrência de cada chave vence (regra do sshd).
    Comentários e linhas vazias são ignorados; chaves são
    normalizadas para minúsculas.
    """
    mapping: dict[str, tuple[int, str]] = {}
    raw_lines = text.splitlines()
    if len(raw_lines) > _MAX_LINES:
        raise ValidationError(f"export excede o limite de {_MAX_LINES} linhas")
    for index, raw in enumerate(raw_lines, start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split(None, 1)
        key = parts[0].lower()
        value = parts[1].strip() if len(parts) > 1 else ""
        mapping.setdefault(key, (index, value))
    return mapping


def _classify_change(key: str, old: str | None, new: str | None) -> str:
    """Classifica uma mudança como melhoria, regressao ou neutra."""
    if old is None:
        return "nova"
    if new is None:
        return "removida"
    if old == new:
        return "neutra"
    rule = _SECURITY_KEYS.get(key)
    if rule is not None:
        old_lower = old.lower()
        new_lower = new.lower()
        if new_lower in rule["seguro"] and old_lower in rule["inseguro"]:
            return "melhoria"
        if new_lower in rule["inseguro"] and old_lower in rule["seguro"]:
            return "regressao"
        return "neutra"
    if key in _NUMERIC_TIGHTER_IS_BETTER:
        try:
            old_num = int(old)
            new_num = int(new)
        except ValueError:
            return "neutra"
        if new_num < old_num:
            return "melhoria"
        if new_num > old_num:
            return "regressao"
        return "neutra"
    if key == "port":
        return "neutra"
    return "neutra"


def sshd_config_drift_report(current_text: Any, baseline_text: Any) -> dict[str, Any]:
    """Compara sshd_config atual com baseline e lista mudanças.

    Recebe o ``sshd_config`` atual e o baseline (textos). Cada
    chave alterada, adicionada ou removida vira um item em
    ``changes`` com ``classification``; mudanças em chaves de
    segurança geram achados de severidade alta (regressão) ou
    informação (melhoria).
    """
    current_text = _require_text(current_text, "o sshd_config atual")
    baseline_text = _require_text(baseline_text, "o baseline do sshd_config")
    current = _parse_sshd_config(current_text)
    baseline = _parse_sshd_config(baseline_text)
    changes: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for key in sorted(set(current) | set(baseline)):
        old = baseline.get(key)
        new = current.get(key)
        old_value = old[1] if old else None
        new_value = new[1] if new else None
        if old_value == new_value:
            continue
        classification = _classify_change(key, old_value, new_value)
        changes.append({
            "key": key,
            "old_value": old_value,
            "new_value": new_value,
            "old_line": old[0] if old else None,
            "new_line": new[0] if new else None,
            "classification": classification,
        })
        if key in _SECURITY_KEYS and classification == "regressao":
            findings.append({
                "severity": "alta",
                "check": "sshd_drift_regression",
                "detail": f"{key} mudou de {old_value!r} para {new_value!r} (regressão de segurança).",
                "key": key,
            })
        elif key in _SECURITY_KEYS and classification == "melhoria":
            findings.append({
                "severity": "info",
                "check": "sshd_drift_improvement",
                "detail": f"{key} mudou de {old_value!r} para {new_value!r} (melhoria de segurança).",
                "key": key,
            })
        elif classification == "regressao":
            findings.append({
                "severity": "media",
                "check": "sshd_drift_regression",
                "detail": f"{key} mudou de {old_value!r} para {new_value!r}.",
                "key": key,
            })
    counts = {"melhoria": 0, "regressao": 0, "neutra": 0, "nova": 0, "removida": 0}
    for change in changes:
        counts[change["classification"]] += 1
    return {
        "source": "sshd_config",
        "changes": changes,
        "findings": findings,
        "counts": counts,
        "total_changes": len(changes),
        "drift": len(changes) > 0,
        "risk_score": min(100, sum(10 if item["severity"] == "alta" else 5 if item["severity"] == "media" else 0 for item in findings)),
    }
