"""Auditoria offline de artefatos Kubernetes exportados (catálogo, área 10).

Cobre os itens **G-0476 a G-0500**. Toda a entrada é fornecida pelo operador:
texto/mapeamento/JSON/YAML já exportado. Não há rede, SDK, cluster, arquivos
de configuração do usuário nem leitura de valores de Secrets: este módulo
nunca abre socket, nunca chama ``kubectl`` e nunca retorna ``data`` ou
``stringData`` de um Secret.

Como o projeto não depende de PyYAML, ``parse_manifests`` implementa um
subconjunto pequeno e determinístico de YAML suficiente para manifests:
documentos separados por ``---``, mapas e listas por indentação, itens de
lista que são mapas, coleções fluxo (``{}``/``[]``), escalares citados,
blocos literais/dobrados e comentários. Âncoras, aliases, tags e chaves
duplicadas são rejeitados com :class:`ManifestParseError` contendo número de
linha — é assim que os fixtures malformados de G-0500 são validados.

As funções são puras: recebem dados, devolvem dicionários prontos para
serializar em JSON. Nenhuma API pública existente é alterada.
"""

from __future__ import annotations

import difflib
import json
import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .errors import ValidationError

__all__ = [
    "ManifestParseError",
    "parse_manifests",
    "iter_workloads",
    "audit_security_context",
    "find_host_usage",
    "audit_service_account_tokens",
    "validate_resources",
    "compare_resources_with_metrics",
    "analyze_probes",
    "find_unpinned_images",
    "helm_release_report",
    "compare_helm_charts",
    "kustomize_report",
    "argo_inventory",
    "argo_sync_report",
    "flux_events_report",
    "validate_gatekeeper",
    "kyverno_report",
    "crd_catalog",
    "compare_crds",
    "ingress_report",
    "tls_secret_inventory",
    "secret_rotation_report",
    "etcd_config_audit",
    "service_dependencies",
    "correlate_metrics_events",
    "collection_checklist",
]

MAX_YAML_LINES = 100_000
MAX_YAML_DEPTH = 64

_KV = re.compile(r"^([^:]+):(?:(.*))?$")
_INT = re.compile(r"^[+-]?(?:0|[1-9][0-9]*)$")
_FLOAT = re.compile(
    r"^[+-]?(?:(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?|[0-9]+[eE][+-]?[0-9]+)$"
)
_CPU = re.compile(r"^([+-]?[0-9]+(?:\.[0-9]+)?)(m|u|n)?$")
_MEM_BINARY = re.compile(r"^([+-]?[0-9]+(?:\.[0-9]+)?)(Ki|Mi|Gi|Ti|Pi|Ei)$")
_MEM_DECIMAL = re.compile(r"^([+-]?[0-9]+(?:\.[0-9]+)?)(K|M|G|T|P|E|k)$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_IMAGE_DIGEST = re.compile(r"^(.*?)@(sha256:[0-9a-f]{64})$")
_SENSITIVE_KEY = re.compile(
    r"password|passwd|secret|token|credential|api[_-]?key|private|cert[_-]?key|tls[._-]?key|auth",
    re.I,
)
_VALUE_REF = re.compile(r"\.Values\.([A-Za-z0-9_][A-Za-z0-9_.\-]*)")
_LOG_TIME = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")


class ManifestParseError(ValidationError):
    """Erro estrutural em YAML/manifesto, com número de linha e motivo."""

    def __init__(self, line: int, reason: str) -> None:
        super().__init__(f"linha {line}: {reason}")
        self.line = line
        self.reason = reason


# ---------------------------------------------------------------------------
# Leitor de YAML (subconjunto) e normalização de manifests
# ---------------------------------------------------------------------------


def _decode(data: Any) -> str:
    if isinstance(data, (bytes, bytearray)):
        try:
            return bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ManifestParseError(0, "o texto exportado deve ser UTF-8") from exc
    if isinstance(data, str):
        return data.replace("\r\n", "\n").replace("\r", "\n")
    raise ValidationError("dados devem ser mapping, lista, JSON ou texto YAML")


def _strip_comment(line: str) -> str:
    quote: str | None = None
    depth = 0
    index = 0
    while index < len(line):
        char = line[index]
        if quote == "'":
            if char == "'":
                if index + 1 < len(line) and line[index + 1] == "'":
                    index += 2
                    continue
                quote = None
        elif quote == '"':
            if char == "\\":
                index += 2
                continue
            if char == '"':
                quote = None
        elif char in "'\"":
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == "#" and depth <= 0 and (index == 0 or line[index - 1].isspace()):
            return line[:index]
        index += 1
    return line


def _rows(text: str) -> list[tuple[int, str, int]]:
    rows: list[tuple[int, str, int]] = []
    for number, raw in enumerate(text.split("\n"), 1):
        if len(rows) >= MAX_YAML_LINES:
            raise ManifestParseError(number, f"muitas linhas (limite {MAX_YAML_LINES})")
        prefix = raw[: len(raw) - len(raw.lstrip(" \t"))]
        if "\t" in prefix:
            raise ManifestParseError(number, "tabe não é permitido na indentação")
        content = _strip_comment(raw).strip()
        if not content:
            continue
        if content.startswith("%"):
            raise ManifestParseError(number, "diretivas YAML não são suportadas")
        if content[0] in "&*!":
            raise ManifestParseError(
                number, "âncoras, aliases e tags YAML não são suportados"
            )
        rows.append((len(raw) - len(raw.lstrip(" ")), content, number))
    return rows


def _split_kv(content: str, line: int) -> tuple[str, str]:
    quote: str | None = None
    depth = 0
    index = 0
    while index < len(content):
        char = content[index]
        if quote == "'":
            if char == "'":
                if index + 1 < len(content) and content[index + 1] == "'":
                    index += 2
                    continue
                quote = None
        elif quote == '"':
            if char == "\\":
                index += 2
                continue
            if char == '"':
                quote = None
        elif char in "'\"":
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == ":" and depth == 0 and (
            index + 1 == len(content) or content[index + 1].isspace()
        ):
            key = content[:index].strip()
            if not key:
                raise ManifestParseError(line, "chave vazia antes de ':'")
            return key, content[index + 1 :].strip()
        index += 1
    raise ManifestParseError(line, "esperado 'chave: valor'")


def _scalar(text: str, line: int) -> Any:
    value = text.strip()
    if not value:
        return None
    if value[0] == '"':
        try:
            decoded = json.loads(value)
        except ValueError as exc:
            raise ManifestParseError(line, "string entre aspas duplas inválida") from exc
        if not isinstance(decoded, str):
            raise ManifestParseError(line, "string entre aspas duplas esperada")
        return decoded
    if value[0] == "'":
        if len(value) < 2 or not value.endswith("'"):
            raise ManifestParseError(line, "string entre aspas simples não fechada")
        return value[1:-1].replace("''", "'")
    if value[0] in "[{":
        return _flow(value, line)
    if value[0] in "&*!":
        raise ManifestParseError(
            line, "âncoras, aliases e tags YAML não são suportados"
        )
    lowered = value.lower()
    if lowered in ("null", "~", "none"):
        return None
    if lowered in ("true", "yes", "on"):
        return True
    if lowered in ("false", "no", "off"):
        return False
    if _INT.match(value):
        return int(value)
    if _FLOAT.match(value):
        return float(value)
    return value


def _flow(text: str, line: int) -> Any:
    """Parse de coleções fluxo aninhadas ({...} e [...])."""

    def skip(index: int) -> int:
        while index < len(text) and text[index].isspace():
            index += 1
        return index

    def token(index: int, *, colon: bool = False) -> tuple[Any, int]:
        index = skip(index)
        if index >= len(text):
            raise ManifestParseError(line, "coleção fluxo incompleta")
        if text[index] in "[{":
            return collection(index)
        if text[index] in "'\"":
            quote = text[index]
            start = index
            index += 1
            while index < len(text):
                if text[index] == "\\" and quote == '"':
                    index += 2
                    continue
                if text[index] == quote:
                    if quote == "'" and index + 1 < len(text) and text[index + 1] == "'":
                        index += 2
                        continue
                    index += 1
                    return _scalar(text[start:index], line), index
                index += 1
            raise ManifestParseError(line, "string não fechada na coleção fluxo")
        stop = ",]}:" if colon else ",]}"
        start = index
        while index < len(text) and text[index] not in stop:
            index += 1
        return _scalar(text[start:index], line), index

    def collection(index: int) -> tuple[Any, int]:
        opener = text[index]
        closer = "}" if opener == "{" else "]"
        result: Any = {} if opener == "{" else []
        index = skip(index + 1)
        while index < len(text) and text[index] != closer:
            if opener == "{":
                key, index = token(index, colon=True)
                index = skip(index)
                if index >= len(text) or text[index] != ":":
                    raise ManifestParseError(line, "':' esperado em mapa fluxo")
                value, index = token(index + 1)
                if not isinstance(key, (str, int, float, bool)) or key is None:
                    raise ManifestParseError(line, "chave de mapa fluxo inválida")
                key_text = str(key)
                if key_text in result:
                    raise ManifestParseError(line, f"chave duplicada: {key_text}")
                result[key_text] = value
            else:
                value, index = token(index)
                result.append(value)
            index = skip(index)
            if index < len(text) and text[index] == ",":
                index = skip(index + 1)
            elif index < len(text) and text[index] != closer:
                raise ManifestParseError(line, "',' esperado na coleção fluxo")
        if index >= len(text):
            raise ManifestParseError(line, f"coleção fluxo não fechada (esperado '{closer}')")
        return result, index + 1

    parsed, end = collection(0)
    if skip(end) != len(text):
        raise ManifestParseError(line, "texto após coleção fluxo")
    return parsed


def _parse_rows(rows: list[tuple[int, str, int]]) -> list[Any]:
    documents: list[Any] = []
    current: list[tuple[int, str, int]] = []
    for row in rows:
        if row[0] == 0 and row[1] in ("---", "..."):
            if current:
                documents.append(current)
                current = []
        else:
            current.append(row)
    if current:
        documents.append(current)

    parsed: list[Any] = []
    for doc_rows in documents:
        position = 0

        def parse_node(level: int, depth: int = 0) -> Any:
            nonlocal position
            if depth > MAX_YAML_DEPTH:
                raise ManifestParseError(doc_rows[position][2], "profundidade máxima excedida")
            if doc_rows[position][1].startswith("- ") or doc_rows[position][1] == "-":
                return parse_sequence(level, depth + 1)
            return parse_mapping(level, {}, depth + 1)

        def parse_mapping(
            level: int, seed: dict[str, Any], depth: int
        ) -> dict[str, Any]:
            nonlocal position
            if depth > MAX_YAML_DEPTH:
                raise ManifestParseError(doc_rows[position][2], "profundidade máxima excedida")
            node = dict(seed)
            while position < len(doc_rows):
                indent, content, number = doc_rows[position]
                if indent < level:
                    break
                if indent > level:
                    raise ManifestParseError(number, "indentação inesperada")
                if content.startswith("- ") or content == "-":
                    break
                key, value_text = _split_kv(content, number)
                if key in node:
                    raise ManifestParseError(number, f"chave duplicada: {key}")
                position += 1
                if not value_text:
                    if position < len(doc_rows) and (
                        doc_rows[position][0] > level
                        or (
                            doc_rows[position][0] == level
                            and (
                                doc_rows[position][1].startswith("- ")
                                or doc_rows[position][1] == "-"
                            )
                        )
                    ):
                        node[key] = parse_node(doc_rows[position][0], depth + 1)
                    else:
                        node[key] = None
                elif value_text[0] in "|>" and value_text in (
                    "|", "|-", "|+", ">", ">-", ">+"
                ):
                    node[key] = _block(level, value_text, depth)
                else:
                    node[key] = _scalar(value_text, number)
            return node

        def parse_sequence(level: int, depth: int) -> list[Any]:
            nonlocal position
            if depth > MAX_YAML_DEPTH:
                raise ManifestParseError(doc_rows[position][2], "profundidade máxima excedida")
            items: list[Any] = []
            while position < len(doc_rows):
                indent, content, number = doc_rows[position]
                if indent < level:
                    break
                if indent > level:
                    raise ManifestParseError(number, "indentação inesperada")
                if not (content.startswith("- ") or content == "-"):
                    break
                position += 1
                rest = content[2:].strip() if content.startswith("- ") else ""
                if not rest:
                    if position < len(doc_rows) and doc_rows[position][0] > level:
                        items.append(parse_node(doc_rows[position][0], depth + 1))
                    else:
                        items.append(None)
                    continue
                try:
                    key, value_text = _split_kv(rest, number)
                except ManifestParseError:
                    items.append(_scalar(rest, number))
                    continue
                item: dict[str, Any] = {}
                if not value_text:
                    if position < len(doc_rows) and doc_rows[position][0] > level:
                        item[key] = parse_node(doc_rows[position][0], depth + 1)
                    else:
                        item[key] = None
                else:
                    item[key] = _scalar(value_text, number)
                if position < len(doc_rows) and doc_rows[position][0] > level:
                    item = parse_mapping(doc_rows[position][0], item, depth + 1)
                items.append(item)
            return items

        def _block(level: int, marker: str, depth: int) -> str:
            nonlocal position
            collected: list[tuple[int, str]] = []
            while position < len(doc_rows) and doc_rows[position][0] > level:
                indent, content, _ = doc_rows[position]
                collected.append((indent, content))
                position += 1
            base = min((indent for indent, _ in collected), default=level + 1)
            lines = [" " * (indent - base) + content for indent, content in collected]
            if marker.startswith(">"):
                text = " ".join(part for part in lines if part)
            else:
                text = "\n".join(lines)
            if not marker.endswith("-"):
                text += "\n"
            return text

        parsed.append(parse_node(doc_rows[0][0]) if doc_rows else {})
    return parsed


def _flatten(docs: Iterable[Any]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for doc in docs:
        if isinstance(doc, list):
            result.extend(_flatten(doc))
        elif isinstance(doc, Mapping):
            items = doc.get("items")
            if str(doc.get("kind") or "") == "List" and isinstance(items, list):
                result.extend(_flatten(items))
            else:
                result.append(dict(doc))
        elif doc is not None:
            raise ValidationError("cada documento deve ser um objeto YAML/JSON")
    return result


def parse_manifests(data: Any) -> list[dict[str, Any]]:
    """Normalizar manifests exportados para uma lista de objetos.

    Aceita um objeto Python, uma lista de objetos, JSON em texto/bytes ou
    texto YAML (bytes UTF-8) com vários documentos. Erros de estrutura
    levantam :class:`ManifestParseError` com ``line`` e ``reason``.
    """
    if isinstance(data, (str, bytes, bytearray)):
        text = _decode(data)
        if text.lstrip().startswith(("{", "[")):
            try:
                decoded = json.loads(text)
            except ValueError:
                pass
            else:
                return _flatten([decoded])
        return _flatten(_parse_rows(_rows(text)))
    if isinstance(data, Mapping) or isinstance(data, (list, tuple)):
        return _flatten([data])
    raise ValidationError("manifests devem ser mapping, lista, JSON ou texto YAML")


# ---------------------------------------------------------------------------
# Helpers compartilhados
# ---------------------------------------------------------------------------


def _dig(obj: Any, *keys: str) -> Any:
    current = obj
    for key in keys:
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)
    return current


def _list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return []


def _name(obj: Mapping[str, Any]) -> str:
    meta = obj.get("metadata")
    if isinstance(meta, Mapping):
        name = meta.get("name")
        if isinstance(name, str):
            return name
    return ""


def _namespace(obj: Mapping[str, Any], default: str = "default") -> str:
    meta = obj.get("metadata")
    if isinstance(meta, Mapping):
        ns = meta.get("namespace")
        if isinstance(ns, str) and ns:
            return ns
    return default


def _ident(obj: Mapping[str, Any]) -> dict[str, str]:
    kind = str(obj.get("kind") or "")
    name = _name(obj)
    namespace = _namespace(obj)
    return {
        "kind": kind,
        "name": name,
        "namespace": namespace,
        "label": f"{namespace}/{kind.lower()}/{name}" if name else f"{namespace}/{kind.lower()}",
    }


def _finding(severity: str, resource: str, message: str, **extra: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "severity": severity,
        "resource": resource,
        "message": message,
    }
    result.update(extra)
    return result


def iter_workloads(data: Any) -> list[dict[str, Any]]:
    """Listar pods e workloads com seu ``spec`` de pod e containers.

    Inclui Pod, PodTemplate, Deployment, StatefulSet, DaemonSet, ReplicaSet,
    ReplicationController, Job e CronJob (além de objetos que tragam
    ``spec.template.spec``). Containers, initContainers e ephemeralContainers
    aparecem com o campo ``type``.
    """
    workloads: list[dict[str, Any]] = []
    for doc in parse_manifests(data):
        if not isinstance(doc, Mapping):
            continue
        kind = str(doc.get("kind") or "")
        spec = doc.get("spec") if isinstance(doc.get("spec"), Mapping) else {}
        if kind == "Pod":
            pod_spec = spec
        elif kind == "PodTemplate":
            pod_spec = _dig(doc, "template", "spec")
        elif kind == "CronJob":
            pod_spec = _dig(spec, "jobTemplate", "spec", "template", "spec")
        else:
            pod_spec = _dig(spec, "template", "spec")
        if not isinstance(pod_spec, Mapping):
            continue
        containers: list[dict[str, Any]] = []
        for kind_field in ("initContainers", "containers", "ephemeralContainers"):
            for container in _list(pod_spec.get(kind_field)):
                if isinstance(container, Mapping):
                    containers.append(
                        {
                            "name": str(container.get("name") or ""),
                            "type": kind_field,
                            "spec": container,
                        }
                    )
        info = _ident(doc)
        info.update(
            {
                "pod_spec": pod_spec,
                "containers": containers,
                "pod_security_context": pod_spec.get("securityContext")
                if isinstance(pod_spec.get("securityContext"), Mapping)
                else {},
            }
        )
        workloads.append(info)
    return workloads


def _cpu_millicores(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) * 1000
    if not isinstance(value, str):
        return None
    match = _CPU.fullmatch(value.strip())
    if not match:
        return None
    number = float(match.group(1))
    unit = match.group(2)
    if unit == "m":
        return number
    if unit == "u":
        return number / 1000
    if unit == "n":
        return number / 1_000_000
    return number * 1000


def _memory_bytes(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    match = _MEM_BINARY.fullmatch(text)
    if match:
        factor = {"Ki": 1024, "Mi": 1024**2, "Gi": 1024**3, "Ti": 1024**4, "Pi": 1024**5, "Ei": 1024**6}
        return float(match.group(1)) * factor[match.group(2)]
    match = _MEM_DECIMAL.fullmatch(text)
    if match:
        factor = {"K": 1000, "M": 1000**2, "G": 1000**3, "T": 1000**4, "P": 1000**5, "E": 1000**6, "k": 1000}
        return float(match.group(1)) * factor[match.group(2)]
    if _INT.match(text) or _FLOAT.match(text):
        return float(text)
    return None


def _quantity(value: Any, kind: str) -> float | None:
    return _cpu_millicores(value) if kind == "cpu" else _memory_bytes(value)


def _image_parts(image: Any) -> tuple[str, str | None, str | None]:
    if not isinstance(image, str) or not image:
        return "", None, None
    match = _IMAGE_DIGEST.fullmatch(image)
    if match:
        return match.group(1), match.group(2), None
    repository = image.rsplit("/", 1)[-1]
    tag = repository.split(":", 1)[1] if ":" in repository else None
    return image, None, tag


def _timestamp(value: Any) -> str:
    return str(value) if value is not None else ""


def _parse_time(value: Any) -> Any:
    """datetime de um timestamp ISO exportado (aceita 'Z' e frações)."""
    from datetime import datetime, timezone

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        match = _LOG_TIME.search(value)
        if match:
            return _parse_time(match.group(0))
        return None


# ---------------------------------------------------------------------------
# G-0476 a G-0482: segurança e configuração de workloads
# ---------------------------------------------------------------------------


def audit_security_context(data: Any) -> dict[str, Any]:
    """G-0476: auditar ``securityContext`` de pods e containers.

    Verifica ``runAsNonRoot``, ``allowPrivilegeEscalation``, ``privileged``,
    capabilities adicionadas/removidas, ``readOnlyRootFilesystem``,
    ``runAsUser`` e perfil seccomp. Valores ausentes são achados (não falha
    de parse), para que a exportação incompleta também apareça.
    """
    findings: list[dict[str, Any]] = []
    items: list[dict[str, Any]] = []
    for workload in iter_workloads(data):
        pod_sc = workload["pod_security_context"]
        entry: dict[str, Any] = {
            "resource": workload["label"],
            "kind": workload["kind"],
            "name": workload["name"],
            "namespace": workload["namespace"],
            "pod_security_context": dict(pod_sc),
            "containers": [],
            "issues": [],
        }
        container_count = 0
        for container in workload["containers"]:
            container_count += 1
            spec = container["spec"]
            sc = spec.get("securityContext")
            sc = dict(sc) if isinstance(sc, Mapping) else {}
            caps = sc.get("capabilities") if isinstance(sc.get("capabilities"), Mapping) else {}
            added = [str(value) for value in _list(caps.get("add"))]
            dropped = [str(value).upper() for value in _list(caps.get("drop"))]
            checks: list[tuple[str, str, str]] = []
            if sc.get("privileged") is True:
                checks.append(("high", "privileged", "container privilegiado"))
            if sc.get("runAsUser") == 0:
                checks.append(("high", "runAsUser", "runAsUser=0 (root)"))
            if sc.get("runAsNonRoot") is False:
                checks.append(("high", "runAsNonRoot", "runAsNonRoot=false"))
            elif sc.get("runAsNonRoot") is None and pod_sc.get("runAsNonRoot") is not True:
                checks.append(("medium", "runAsNonRoot", "runAsNonRoot não declarado"))
            if sc.get("allowPrivilegeEscalation") is True:
                checks.append(("high", "allowPrivilegeEscalation", "allowPrivilegeEscalation=true"))
            elif sc.get("allowPrivilegeEscalation") is None:
                checks.append(("medium", "allowPrivilegeEscalation", "allowPrivilegeEscalation não declarado"))
            if added:
                checks.append(
                    ("high", "capabilities.add", "capabilities adicionadas: " + ", ".join(added))
                )
            if "ALL" not in dropped:
                checks.append(("medium", "capabilities.drop", "capabilities.drop não inclui ALL"))
            if sc.get("readOnlyRootFilesystem") is not True:
                checks.append(("low", "readOnlyRootFilesystem", "readOnlyRootFilesystem não habilitado"))
            profile = sc.get("seccompProfile")
            if isinstance(profile, Mapping) and str(profile.get("type") or "") == "Unconfined":
                checks.append(("medium", "seccompProfile", "seccomp desabilitado (Unconfined)"))
            issues = [
                {"severity": severity, "field": field, "message": message}
                for severity, field, message in checks
            ]
            entry["containers"].append(
                {
                    "name": container["name"],
                    "type": container["type"],
                    "security_context": sc,
                    "status": "issues" if issues else "ok",
                    "issues": issues,
                }
            )
            for severity, field, message in checks:
                entry["issues"].append(message)
                findings.append(
                    _finding(
                        severity,
                        workload["label"],
                        message,
                        container=container["name"],
                        field=field,
                    )
                )
        items.append(entry)
    return {
        "items": items,
        "findings": findings,
        "counts": {
            "workloads": len(items),
            "containers": sum(len(item["containers"]) for item in items),
            "findings": len(findings),
            "by_severity": dict(Counter(item["severity"] for item in findings)),
        },
    }


def find_host_usage(data: Any) -> dict[str, Any]:
    """G-0477: listar ``hostNetwork``, ``hostPID``, ``hostIPC`` e ``hostPath``.

    ``hostPort`` também é relatado como uso de rede do host, pois publica a
    porta diretamente no nó.
    """
    items: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for workload in iter_workloads(data):
        spec = workload["pod_spec"]
        host_paths: list[dict[str, Any]] = []
        for volume in _list(spec.get("volumes")):
            if not isinstance(volume, Mapping):
                continue
            source = volume.get("hostPath")
            if isinstance(source, Mapping):
                host_paths.append(
                    {
                        "name": str(volume.get("name") or ""),
                        "path": str(source.get("path") or ""),
                        "type": str(source.get("type") or ""),
                    }
                )
        host_ports: list[dict[str, Any]] = []
        for container in workload["containers"]:
            for port in _list(container["spec"].get("ports")):
                if isinstance(port, Mapping) and port.get("hostPort") is not None:
                    host_ports.append(
                        {
                            "container": container["name"],
                            "container_port": port.get("containerPort"),
                            "host_port": port.get("hostPort"),
                        }
                    )
        flags = {
            "host_network": spec.get("hostNetwork") is True,
            "host_pid": spec.get("hostPID") is True,
            "host_ipc": spec.get("hostIPC") is True,
        }
        entry = {
            "resource": workload["label"],
            "kind": workload["kind"],
            "name": workload["name"],
            "namespace": workload["namespace"],
            **flags,
            "host_path": host_paths,
            "host_ports": host_ports,
            "issues": [],
        }
        for flag, label in (
            ("host_network", "hostNetwork"),
            ("host_pid", "hostPID"),
            ("host_ipc", "hostIPC"),
        ):
            if flags[flag]:
                entry["issues"].append(label)
                findings.append(_finding("high", workload["label"], f"{label}=true"))
        for path in host_paths:
            message = f"hostPath {path['path']} (volume {path['name']})"
            entry["issues"].append(message)
            findings.append(_finding("high", workload["label"], message))
        for port in host_ports:
            message = f"hostPort {port['host_port']} em {port['container']}"
            entry["issues"].append(message)
            findings.append(_finding("medium", workload["label"], message))
        items.append(entry)
    return {
        "items": items,
        "findings": findings,
        "counts": {
            "workloads": len(items),
            "with_host_flags": sum(
                1 for item in items if item["host_network"] or item["host_pid"] or item["host_ipc"]
            ),
            "host_paths": sum(len(item["host_path"]) for item in items),
            "findings": len(findings),
        },
    }


def audit_service_account_tokens(data: Any) -> dict[str, Any]:
    """G-0478: reconhecer volumes de service account e projetar seu escopo.

    O "escopo" declarado de cada volume é devolvido em ``scope``: conta de
    serviço, audiência, expiração e caminho montado. Nenhum token é lido —
    apenas os campos declarados no manifesto.
    """
    items: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for workload in iter_workloads(data):
        spec = workload["pod_spec"]
        service_account = str(spec.get("serviceAccountName") or "")
        automount = spec.get("automountServiceAccountToken")
        token_volumes: list[dict[str, Any]] = []
        for volume in _list(spec.get("volumes")):
            if not isinstance(volume, Mapping):
                continue
            sources: list[Mapping[str, Any]] = []
            kind = ""
            if isinstance(volume.get("serviceAccountToken"), Mapping):
                sources.append(volume["serviceAccountToken"])
                kind = "serviceAccountToken"
            projected = volume.get("projected")
            if isinstance(projected, Mapping):
                for source in _list(projected.get("sources")):
                    if isinstance(source, Mapping) and isinstance(source.get("serviceAccountToken"), Mapping):
                        sources.append(source["serviceAccountToken"])
                        kind = kind or "projected.serviceAccountToken"
            for source in sources:
                scope = {
                    "service_account": service_account or "default",
                    "namespace": workload["namespace"],
                    "audience": str(source.get("audience") or "") or None,
                    "expiration_seconds": source.get("expirationSeconds"),
                    "path": str(source.get("path") or ""),
                    "source": kind,
                }
                token_volumes.append(
                    {"name": str(volume.get("name") or ""), "scope": scope}
                )
                expiration = source.get("expirationSeconds")
                if isinstance(expiration, (int, float)) and not isinstance(expiration, bool):
                    if expiration > 86400:
                        findings.append(
                            _finding(
                                "medium",
                                workload["label"],
                                f"expirationSeconds={expiration} excede 24h no volume {volume.get('name')}",
                            )
                        )
        if not service_account or service_account == "default":
            findings.append(
                _finding("medium", workload["label"], "usa ServiceAccount padrão")
            )
        if automount is True:
            findings.append(
                _finding("low", workload["label"], "automountServiceAccountToken=true")
            )
        items.append(
            {
                "resource": workload["label"],
                "kind": workload["kind"],
                "name": workload["name"],
                "namespace": workload["namespace"],
                "service_account": service_account or "default",
                "automount_service_account_token": automount,
                "token_volumes": token_volumes,
                "findings": [
                    item["message"] for item in findings if item["resource"] == workload["label"]
                ],
            }
        )
    return {
        "items": items,
        "findings": findings,
        "counts": {
            "workloads": len(items),
            "token_volumes": sum(len(item["token_volumes"]) for item in items),
            "findings": len(findings),
        },
    }


def validate_resources(data: Any) -> dict[str, Any]:
    """G-0479: validar requests/limits de CPU e memória.

    Quantidades Kubernetes (``100m``, ``1.5``, ``512Mi``, ``2Gi``) são
    normalizadas para milicores e bytes. Um quantity inválido é achado, não
    exceção, para que o relatório liste todos os containers de uma vez.
    """
    items: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for workload in iter_workloads(data):
        for container in workload["containers"]:
            resources = container["spec"].get("resources")
            resources = dict(resources) if isinstance(resources, Mapping) else {}
            requests = resources.get("requests")
            limits = resources.get("limits")
            requests = dict(requests) if isinstance(requests, Mapping) else {}
            limits = dict(limits) if isinstance(limits, Mapping) else {}
            normalized: dict[str, dict[str, Any]] = {}
            issues: list[dict[str, str]] = []
            for side, raw in (("requests", requests), ("limits", limits)):
                normalized[side] = {}
                for resource in ("cpu", "memory"):
                    value = raw.get(resource)
                    parsed = _quantity(value, resource) if value is not None else None
                    normalized[side][resource] = {
                        "raw": value,
                        "normalized": parsed,
                        "unit": "millicores" if resource == "cpu" else "bytes",
                    }
                    if value is not None and parsed is None:
                        issues.append(
                            {"field": f"{side}.{resource}", "message": f"quantidade inválida: {value!r}"}
                        )
                    if value is None:
                        issues.append(
                            {"field": f"{side}.{resource}", "message": f"{side}.{resource} ausente"}
                        )
                    elif parsed is not None and parsed <= 0:
                        issues.append(
                            {"field": f"{side}.{resource}", "message": f"{side}.{resource} deve ser positivo"}
                        )
            for resource in ("cpu", "memory"):
                request = normalized["requests"][resource]["normalized"]
                limit = normalized["limits"][resource]["normalized"]
                if request is not None and limit is not None and request > limit:
                    issues.append(
                        {"field": resource, "message": f"request {request} excede limit {limit}"}
                    )
            item = {
                "resource": workload["label"],
                "container": container["name"],
                "type": container["type"],
                "requests": requests,
                "limits": limits,
                "normalized": normalized,
                "status": "issues" if issues else "ok",
                "issues": issues,
            }
            items.append(item)
            for issue in issues:
                findings.append(
                    _finding(
                        "medium" if "ausente" in issue["message"] else "high",
                        workload["label"],
                        issue["message"],
                        container=container["name"],
                        field=issue["field"],
                    )
                )
    valid = sum(1 for item in items if item["status"] == "ok")
    return {
        "items": items,
        "findings": findings,
        "counts": {
            "containers": len(items),
            "valid": valid,
            "with_issues": len(items) - valid,
            "findings": len(findings),
        },
    }


def _metric_stats(values: Iterable[Any]) -> dict[str, float | int | None]:
    cpu: list[float] = []
    memory: list[float] = []
    for value in values:
        if isinstance(value, Mapping):
            moment = value.get("timestamp") or value.get("time") or value.get("date")
            cpu_value = value.get("cpu", value.get("cpu_usage", value.get("cpu_usage_millicores")))
            memory_value = value.get(
                "memory", value.get("memory_usage", value.get("memory_usage_bytes"))
            )
        elif isinstance(value, (list, tuple)) and len(value) >= 2:
            moment, raw = value[0], value[1]
            cpu_value = memory_value = None
            metric = str(moment)
            if "memory" in metric or "mem" in metric:
                memory_value = raw
            elif "cpu" in metric:
                cpu_value = raw
        else:
            continue
        del moment
        cpu_number = _cpu_millicores(cpu_value) if cpu_value is not None else None
        memory_number = _memory_bytes(memory_value) if memory_value is not None else None
        if cpu_number is not None:
            cpu.append(cpu_number)
        if memory_number is not None:
            memory.append(memory_number)
    return {
        "samples": len(cpu) + len(memory),
        "cpu_peak_millicores": max(cpu) if cpu else None,
        "cpu_avg_millicores": sum(cpu) / len(cpu) if cpu else None,
        "memory_peak_bytes": max(memory) if memory else None,
        "memory_avg_bytes": sum(memory) / len(memory) if memory else None,
    }


def _metrics_index(metrics: Any) -> dict[str, dict[str, Any]]:
    """Indexar métricas exportadas por identificadores de workload/container.

    Aceita uma resposta Prometheus ``data.result`` (séries com labels e
    ``values``), um mapeamento ``identificador -> amostras`` ou uma lista de
    séries. Nada é consultado em tempo de execução.
    """
    index: dict[str, dict[str, Any]] = {}
    series: list[tuple[list[str], list[Any]]] = []
    if isinstance(metrics, Mapping):
        data = _dig(metrics, "data", "result")
        if isinstance(data, list):
            for result in data:
                if not isinstance(result, Mapping):
                    continue
                labels = result.get("metric")
                keys: list[str] = []
                name = ""
                if isinstance(labels, Mapping):
                    name = str(labels.get("__name__") or labels.get("metric") or "")
                    label_map = {
                        str(key): str(value)
                        for key, value in labels.items()
                        if isinstance(value, str)
                    }
                    namespace = label_map.get("namespace", "")
                    for label in ("resource", "pod", "deployment", "container"):
                        value = label_map.get(label)
                        if value:
                            keys.append(value)
                            if namespace:
                                keys.append(f"{namespace}/{value}")
                    pod = label_map.get("pod") or label_map.get("deployment") or ""
                    container = label_map.get("container") or ""
                    if pod and container:
                        keys.append(f"{pod}/{container}")
                        if namespace:
                            keys.append(f"{namespace}/{pod}/{container}")
                values = result.get("values", result.get("history", []))
                samples: list[Any] = []
                for sample in _list(values):
                    if isinstance(sample, (list, tuple)) and len(sample) >= 2:
                        moment, raw = sample[0], sample[1]
                        if "memory" in name:
                            samples.append({"timestamp": moment, "memory": raw})
                        elif "cpu" in name:
                            samples.append({"timestamp": moment, "cpu": raw})
                        else:
                            samples.append({"timestamp": moment, "value": raw})
                    else:
                        samples.append(sample)
                series.append((keys, samples))
        else:
            for key, value in metrics.items():
                if isinstance(value, Mapping):
                    samples = value.get("samples", value.get("values", []))
                    samples = _list(samples)
                    if not samples:
                        samples = [value]
                else:
                    samples = _list(value)
                series.append(([str(key)], samples))
    elif isinstance(metrics, list):
        for item in metrics:
            if isinstance(item, Mapping):
                keys = []
                for label in ("resource", "pod", "deployment", "container", "name"):
                    value = item.get(label)
                    if isinstance(value, str) and value:
                        keys.append(value)
                values = item.get("samples", item.get("values", []))
                series.append((keys or [""], _list(values)))
    else:
        raise ValidationError("métricas devem ser mapping ou lista exportada")
    for keys, values in series:
        stats = _metric_stats(values)
        for key in keys:
            if not key:
                continue
            previous = index.get(key)
            if previous is None:
                index[key] = dict(stats)
                continue
            for field in (
                "cpu_peak_millicores",
                "cpu_avg_millicores",
                "memory_peak_bytes",
                "memory_avg_bytes",
            ):
                current = previous.get(field)
                incoming = stats.get(field)
                if isinstance(current, (int, float)) and isinstance(incoming, (int, float)):
                    previous[field] = max(current, incoming)
                elif incoming is not None:
                    previous[field] = incoming
            previous["samples"] = int(previous.get("samples") or 0) + int(stats["samples"])
    return index


def _match_metric(index: Mapping[str, Any], workload: Mapping[str, Any], container: Mapping[str, Any]) -> dict[str, Any] | None:
    candidates = (
        f"{workload['namespace']}/{workload['name']}/{container['name']}",
        f"{workload['name']}/{container['name']}",
        workload["label"],
        f"{workload['kind'].lower()}/{workload['name']}",
        workload["name"],
        container["name"],
    )
    for candidate in candidates:
        if candidate in index:
            return index[candidate]
    return None


def compare_resources_with_metrics(data: Any, metrics: Any) -> dict[str, Any]:
    """G-0480: comparar requests/limits com métricas históricas exportadas.

    ``metrics`` pode ser uma resposta Prometheus já exportada, um mapeamento
    por identificador ou uma lista de séries. Razões ``usage/request`` e
    ``usage/limit`` acima de 1 indicam estrangulamento; request muito acima
    do pico indica superprovisionamento.
    """
    index = _metrics_index(metrics)
    validated = validate_resources(data)
    by_key = {
        (item["resource"], item["container"]): item for item in validated["items"]
    }
    items: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for workload in iter_workloads(data):
        for container in workload["containers"]:
            resource_item = by_key.get((workload["label"], container["name"]))
            if resource_item is None:
                continue
            stats = _match_metric(index, workload, container)
            normalized = resource_item["normalized"]
            cpu_request = normalized["requests"]["cpu"]["normalized"]
            cpu_limit = normalized["limits"]["cpu"]["normalized"]
            mem_request = normalized["requests"]["memory"]["normalized"]
            mem_limit = normalized["limits"]["memory"]["normalized"]
            ratios: dict[str, float | None] = {}
            for name, peak, declared in (
                ("cpu_to_request", stats.get("cpu_peak_millicores") if stats else None, cpu_request),
                ("cpu_to_limit", stats.get("cpu_peak_millicores") if stats else None, cpu_limit),
                ("memory_to_request", stats.get("memory_peak_bytes") if stats else None, mem_request),
                ("memory_to_limit", stats.get("memory_peak_bytes") if stats else None, mem_limit),
            ):
                ratios[name] = (
                    round(peak / declared, 3)
                    if isinstance(peak, (int, float)) and isinstance(declared, (int, float)) and declared > 0
                    else None
                )
            issues: list[str] = []
            if stats is None:
                issues.append("sem métricas para este container")
            else:
                if ratios["cpu_to_request"] is not None and ratios["cpu_to_request"] > 1:
                    issues.append("pico de CPU acima do request")
                if ratios["memory_to_request"] is not None and ratios["memory_to_request"] > 1:
                    issues.append("pico de memória acima do request")
                if ratios["cpu_to_limit"] is not None and ratios["cpu_to_limit"] > 0.9:
                    issues.append("pico de CPU próximo ao limit")
                if ratios["memory_to_limit"] is not None and ratios["memory_to_limit"] > 0.9:
                    issues.append("pico de memória próximo ao limit")
                peak_cpu = stats.get("cpu_peak_millicores")
                if isinstance(peak_cpu, (int, float)) and isinstance(cpu_request, (int, float)):
                    if peak_cpu > 0 and cpu_request > 3 * peak_cpu:
                        issues.append("request de CPU muito acima do pico observado")
            item = {
                "resource": workload["label"],
                "container": container["name"],
                "type": container["type"],
                "metrics": stats,
                "ratios": ratios,
                "status": "issues" if issues else "ok",
                "issues": issues,
            }
            items.append(item)
            for issue in issues:
                findings.append(
                    _finding(
                        "medium",
                        workload["label"],
                        issue,
                        container=container["name"],
                    )
                )
    return {
        "items": items,
        "findings": findings,
        "counts": {
            "containers": len(items),
            "with_metrics": sum(1 for item in items if item["metrics"] is not None),
            "findings": len(findings),
        },
    }


def analyze_probes(data: Any) -> dict[str, Any]:
    """G-0481: analisar liveness, readiness e startup probes por tipo/parâmetros."""
    items: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for workload in iter_workloads(data):
        for container in workload["containers"]:
            spec = container["spec"]
            probes: dict[str, Any] = {}
            for field in ("livenessProbe", "readinessProbe", "startupProbe"):
                probe = spec.get(field)
                if not isinstance(probe, Mapping):
                    probes[field.removesuffix("Probe")] = None
                    continue
                probe_type = next(
                    (name for name in ("httpGet", "exec", "tcpSocket", "grpc") if name in probe),
                    "unknown",
                )
                handler = probe.get(probe_type)
                params: dict[str, Any] = {}
                if isinstance(handler, Mapping):
                    for key in ("path", "port", "command", "host", "scheme", "service", "httpHeaders"):
                        if key in handler:
                            params[key] = handler[key]
                info = {
                    "type": probe_type,
                    "params": params,
                    "initial_delay_seconds": probe.get("initialDelaySeconds"),
                    "period_seconds": probe.get("periodSeconds"),
                    "timeout_seconds": probe.get("timeoutSeconds"),
                    "failure_threshold": probe.get("failureThreshold"),
                    "success_threshold": probe.get("successThreshold"),
                    "termination_grace_period_seconds": probe.get("terminationGracePeriodSeconds"),
                    "issues": [],
                }
                if probe_type == "unknown":
                    info["issues"].append("handler de probe desconhecido")
                if probe_type == "httpGet" and not params.get("path"):
                    info["issues"].append("httpGet sem path declarado")
                if probe_type == "exec" and not params.get("command"):
                    info["issues"].append("exec sem command declarado")
                timeout = probe.get("timeoutSeconds")
                period = probe.get("periodSeconds")
                if (
                    isinstance(timeout, (int, float))
                    and isinstance(period, (int, float))
                    and timeout >= period
                ):
                    info["issues"].append("timeoutSeconds >= periodSeconds")
                if probe.get("successThreshold") == 0:
                    info["issues"].append("successThreshold=0 é inválido")
                probes[field.removesuffix("Probe")] = info
                for issue in info["issues"]:
                    findings.append(
                        _finding(
                            "medium",
                            workload["label"],
                            f"{field}: {issue}",
                            container=container["name"],
                            probe=field,
                        )
                    )
            if probes["readiness"] is None:
                findings.append(
                    _finding(
                        "low",
                        workload["label"],
                        "readinessProbe ausente",
                        container=container["name"],
                    )
                )
            items.append(
                {
                    "resource": workload["label"],
                    "container": container["name"],
                    "type": container["type"],
                    "probes": probes,
                }
            )
    return {
        "items": items,
        "findings": findings,
        "counts": {
            "containers": len(items),
            "liveness": sum(1 for item in items if item["probes"]["liveness"]),
            "readiness": sum(1 for item in items if item["probes"]["readiness"]),
            "startup": sum(1 for item in items if item["probes"]["startup"]),
            "findings": len(findings),
        },
    }


def find_unpinned_images(data: Any) -> dict[str, Any]:
    """G-0482: detectar imagens sem digest fixado em workloads implantados."""
    items: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for workload in iter_workloads(data):
        for container in workload["containers"]:
            image = container["spec"].get("image")
            repository, digest, tag = _image_parts(image)
            if digest and _DIGEST.fullmatch(digest):
                status = "pinned"
                issues: list[str] = []
            elif not image:
                status = "invalid"
                issues = ["imagem não declarada"]
            else:
                status = "unpinned"
                issues = ["imagem sem digest sha256"]
                if tag in (None, "latest"):
                    issues.append("tag mutável ou ausente")
            item = {
                "resource": workload["label"],
                "container": container["name"],
                "type": container["type"],
                "image": image if isinstance(image, str) else None,
                "repository": repository,
                "digest": digest,
                "tag": tag,
                "status": status,
                "issues": issues,
            }
            items.append(item)
            for issue in issues:
                findings.append(
                    _finding(
                        "high" if "sem digest" in issue else "medium",
                        workload["label"],
                        issue,
                        container=container["name"],
                    )
                )
    return {
        "items": items,
        "findings": findings,
        "counts": {
            "images": len(items),
            "pinned": sum(1 for item in items if item["status"] == "pinned"),
            "unpinned": sum(1 for item in items if item["status"] == "unpinned"),
            "invalid": sum(1 for item in items if item["status"] == "invalid"),
            "findings": len(findings),
        },
    }


# ---------------------------------------------------------------------------
# G-0483 a G-0492: cadeia de entrega e políticas
# ---------------------------------------------------------------------------


def _safe_values(value: Any, prefix: str = "", depth: int = 0) -> tuple[Any, list[str]]:
    """Copiar valores declarados, removendo chaves sensíveis e conteúdos."""
    redacted: list[str] = []
    if depth > 8:
        return "<truncated>", redacted
    if isinstance(value, Mapping):
        clean: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            path = f"{prefix}.{name}" if prefix else name
            if name in ("data", "stringData") or _SENSITIVE_KEY.search(name):
                redacted.append(path)
                continue
            clean[name], nested = _safe_values(item, path, depth + 1)
            redacted.extend(nested)
        return clean, redacted
    if isinstance(value, list):
        result: list[Any] = []
        for index, item in enumerate(value):
            copied, nested = _safe_values(item, f"{prefix}[{index}]", depth + 1)
            result.append(copied)
            redacted.extend(nested)
        return result, redacted
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value, redacted
    return "<unsupported>", redacted


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (Mapping, list, tuple)):
        try:
            return json.dumps(value, ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError):
            return str(value)
    return str(value) if value is not None else ""


def _release_list(export: Any) -> list[Mapping[str, Any]]:
    if isinstance(export, Mapping):
        for key in ("releases", "items", "applications"):
            if isinstance(export.get(key), list):
                return [item for item in export[key] if isinstance(item, Mapping)]
        return [export]
    if isinstance(export, list):
        return [item for item in export if isinstance(item, Mapping)]
    raise ValidationError("exportação Helm deve ser mapping ou lista")


def helm_release_report(export: Any) -> dict[str, Any]:
    """G-0483: reconstruir valores não secretos usados em releases Helm.

    A exportação pode trazer ``config``/``values``, ``manifest`` e metadados
    da release. Chaves sensíveis (senha, token, secret, credential, apiKey,
    chave privada, data/stringData) nunca entram no resultado: apenas seus
    caminhos aparecem em ``redacted_keys``.
    """
    releases: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for release in _release_list(export):
        metadata = release.get("metadata")
        metadata = dict(metadata) if isinstance(metadata, Mapping) else {}
        name = str(release.get("name") or metadata.get("name") or "")
        namespace = str(
            release.get("namespace") or metadata.get("namespace") or "default"
        )
        chart = str(release.get("chart") or _dig(release, "chart", "metadata", "name") or "")
        chart_version = str(
            release.get("chart_version")
            or release.get("chartVersion")
            or _dig(release, "chart", "metadata", "version")
            or ""
        )
        raw_values = release.get("values", release.get("config", {}))
        values, redacted = _safe_values(raw_values if isinstance(raw_values, Mapping) else {})
        manifest = release.get("manifest", release.get("manifests", ""))
        text = _as_text(manifest)
        referenced = sorted(set(_VALUE_REF.findall(text)))
        declared_keys = set(values.keys())
        unresolved = [ref for ref in referenced if ref.split(".")[0] not in declared_keys]
        secret_objects = 0
        try:
            docs = parse_manifests(manifest) if isinstance(manifest, (str, bytes, list)) else []
            secret_objects = sum(1 for doc in docs if str(doc.get("kind") or "") == "Secret")
        except ValidationError:
            pass
        item = {
            "name": name,
            "namespace": namespace,
            "chart": chart,
            "chart_version": chart_version,
            "revision": release.get("revision", metadata.get("revision")),
            "status": str(release.get("status") or _dig(release, "info", "status") or ""),
            "declared_values": values,
            "redacted_keys": redacted,
            "referenced_values": referenced,
            "unresolved_values": unresolved,
            "secret_objects": secret_objects,
        }
        releases.append(item)
        for ref in unresolved:
            findings.append(
                _finding(
                    "low",
                    f"{namespace}/helm/{name}" if name else "helm/release",
                    f"valor .Values.{ref} referenciado, mas não declarado",
                )
            )
        for path in redacted:
            findings.append(
                _finding(
                    "info",
                    f"{namespace}/helm/{name}" if name else "helm/release",
                    f"valor sensível {path} omitido do relatório",
                )
            )
    return {
        "releases": releases,
        "findings": findings,
        "counts": {
            "releases": len(releases),
            "declared_values": sum(len(item["declared_values"]) for item in releases),
            "redacted": sum(len(item["redacted_keys"]) for item in releases),
            "findings": len(findings),
        },
    }


def _chart(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValidationError("chart deve ser um mapping exportado")
    templates = value.get("templates")
    if isinstance(templates, Mapping):
        rendered = {str(key): _as_text(item) for key, item in templates.items()}
    elif isinstance(templates, list):
        rendered = {}
        for item in templates:
            if isinstance(item, Mapping):
                rendered[str(item.get("name") or item.get("path") or "")] = _as_text(
                    item.get("content", item.get("body", ""))
                )
    else:
        rendered = {
            key: _as_text(item)
            for key, item in value.items()
            if key not in ("name", "version", "values", "metadata", "apiVersion", "kind")
            and isinstance(item, (str, Mapping, list))
        }
    values, _ = _safe_values(value.get("values", {}))
    return {
        "name": str(value.get("name") or _dig(value, "metadata", "name") or ""),
        "version": str(value.get("version") or _dig(value, "metadata", "version") or ""),
        "templates": rendered,
        "values": values if isinstance(values, Mapping) else {},
    }


def compare_helm_charts(old: Any, new: Any) -> dict[str, Any]:
    """G-0484: comparar charts Helm entre versões e mostrar mudanças."""
    before, after = _chart(old), _chart(new)
    changes: list[dict[str, Any]] = []
    for field in ("name", "version"):
        if before[field] != after[field]:
            changes.append(
                {
                    "type": "metadata",
                    "path": field,
                    "old": before[field],
                    "new": after[field],
                    "detail": f"{field}: {before[field]!r} -> {after[field]!r}",
                }
            )
    old_templates, new_templates = before["templates"], after["templates"]
    for path in sorted(set(old_templates) | set(new_templates)):
        if path not in new_templates:
            changes.append({"type": "removed", "path": path, "detail": "template removido"})
        elif path not in old_templates:
            changes.append({"type": "added", "path": path, "detail": "template adicionado"})
        elif old_templates[path] != new_templates[path]:
            diff = list(
                difflib.unified_diff(
                    old_templates[path].splitlines(),
                    new_templates[path].splitlines(),
                    fromfile=f"old/{path}",
                    tofile=f"new/{path}",
                    lineterm="",
                )
            )
            changes.append(
                {
                    "type": "changed",
                    "path": path,
                    "detail": "template alterado",
                    "diff": diff[:200],
                }
            )
    old_values, new_values = before["values"], after["values"]
    for key in sorted(set(old_values) | set(new_values)):
        if key not in new_values:
            changes.append({"type": "value_removed", "path": f"values.{key}", "detail": "valor removido"})
        elif key not in old_values:
            changes.append({"type": "value_added", "path": f"values.{key}", "detail": "valor adicionado"})
        elif old_values[key] != new_values[key]:
            changes.append({"type": "value_changed", "path": f"values.{key}", "detail": "valor alterado"})
    return {
        "old": {"name": before["name"], "version": before["version"]},
        "new": {"name": after["name"], "version": after["version"]},
        "changes": changes,
        "counts": {
            "templates_old": len(old_templates),
            "templates_new": len(new_templates),
            "changes": len(changes),
            "added": sum(1 for change in changes if change["type"] == "added"),
            "removed": sum(1 for change in changes if change["type"] == "removed"),
            "changed": sum(1 for change in changes if change["type"] == "changed"),
        },
    }


def _kustomizations(project: Any) -> list[tuple[str, Mapping[str, Any], Mapping[str, Any]]]:
    """Devolver (origem, kustomization, arquivos fornecidos)."""
    files: dict[str, Any] = {}
    if isinstance(project, Mapping):
        kustomize_keys = (
            "resources",
            "patches",
            "patchesStrategicMerge",
            "patchesJson6902",
            "bases",
            "components",
            "images",
        )
        if any(key in project for key in kustomize_keys) or str(project.get("kind") or "") == "Kustomization":
            return [("inline", project, files)]
        for key, value in project.items():
            if isinstance(value, (str, Mapping, list)):
                files[str(key)] = value
        found: list[tuple[str, Mapping[str, Any], Mapping[str, Any]]] = []
        for path, value in files.items():
            try:
                docs = parse_manifests(value)
            except ValidationError:
                continue
            for doc in docs:
                if str(doc.get("kind") or "") == "Kustomization" or any(
                    key in doc for key in kustomize_keys
                ):
                    found.append((path, doc, files))
        return found
    if isinstance(project, list):
        return [("inline", item, files) for item in project if isinstance(item, Mapping)]
    raise ValidationError("projeto Kustomize deve ser mapping ou lista")


def kustomize_report(project: Any) -> dict[str, Any]:
    """G-0485: interpretar overlays Kustomize e a origem declarada dos patches.

    Apenas arquivos presentes no próprio ``project`` são lidos; uma referência
    a arquivo não fornecido é marcada como ``content_supplied=False``.
    """
    overlays: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for source, doc, files in _kustomizations(project):
        patches: list[dict[str, Any]] = []
        groups = (
            ("patches", "patch"),
            ("patchesStrategicMerge", "strategicMerge"),
            ("patchesJson6902", "json6902"),
        )
        for field, flavor in groups:
            for patch in _list(doc.get(field)):
                path = ""
                target: Any = None
                operations: list[Any] = []
                patch_kind = flavor
                if isinstance(patch, Mapping):
                    path = str(patch.get("path") or "")
                    target = patch.get("target")
                    operations = _list(patch.get("patch"))
                    patch_kind = flavor
                elif isinstance(patch, str):
                    path = patch
                folder = source.rpartition("/")[0]
                resolved = path if path in files else f"{folder}/{path}" if folder else path
                supplied = resolved in files
                if supplied:
                    try:
                        patch_docs = parse_manifests(files[resolved])
                        if patch_docs:
                            target = target or _dig(patch_docs[0], "metadata", "name")
                            patch_kind = str(patch_docs[0].get("kind") or flavor)
                    except ValidationError:
                        supplied = False
                if not path and operations:
                    path = "<inline>"
                    supplied = True
                entry = {
                    "flavor": flavor,
                    "kind": patch_kind,
                    "path": path,
                    "target": target,
                    "origin": source,
                    "resolved_path": resolved if supplied else "",
                    "content_supplied": supplied,
                    "operations": operations if flavor == "json6902" else [],
                }
                patches.append(entry)
                if not supplied:
                    findings.append(
                        _finding(
                            "low",
                            source,
                            f"conteúdo do patch {path or '<sem caminho>'} não foi fornecido",
                        )
                    )
        resources = [
            item if isinstance(item, str) else str(item.get("path", item))
            for item in _list(doc.get("resources"))
        ]
        overlays.append(
            {
                "source": source,
                "namespace": doc.get("namespace"),
                "name_prefix": doc.get("namePrefix"),
                "resources": resources,
                "bases": [
                    item if isinstance(item, str) else str(item.get("path", item))
                    for item in _list(doc.get("bases"))
                ],
                "components": [str(item) for item in _list(doc.get("components"))],
                "images": [
                    item.get("name") if isinstance(item, Mapping) else str(item)
                    for item in _list(doc.get("images"))
                ],
                "patches": patches,
            }
        )
        if not resources and not _list(doc.get("bases")):
            findings.append(_finding("low", source, "overlay sem resources/bases declarados"))
    return {
        "overlays": overlays,
        "findings": findings,
        "counts": {
            "overlays": len(overlays),
            "patches": sum(len(item["patches"]) for item in overlays),
            "patches_without_content": sum(
                1
                for item in overlays
                for patch in item["patches"]
                if not patch["content_supplied"]
            ),
            "findings": len(findings),
        },
    }


def _app_list(export: Any) -> list[Mapping[str, Any]]:
    if isinstance(export, Mapping):
        for key in ("items", "applications", "apps"):
            if isinstance(export.get(key), list):
                return [item for item in export[key] if isinstance(item, Mapping)]
        return [export]
    if isinstance(export, list):
        return [item for item in export if isinstance(item, Mapping)]
    raise ValidationError("inventário Argo CD deve ser mapping ou lista")


def argo_inventory(export: Any) -> dict[str, Any]:
    """G-0486: mapear aplicações Argo CD aos repositórios declarados."""
    applications: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for app in _app_list(export):
        ident = _ident(app)
        app_spec = app.get("spec")
        app_spec = app_spec if isinstance(app_spec, Mapping) else {}
        source = app_spec.get("source")
        source = source if isinstance(source, Mapping) else {}
        destination = _dig(app, "spec", "destination")
        status = _dig(app, "status", "sync", "status")
        health = _dig(app, "status", "health", "status")
        item = {
            "resource": ident["label"],
            "name": ident["name"],
            "namespace": ident["namespace"],
            "repo": str(source.get("repoURL") or source.get("repo") or ""),
            "path": str(source.get("path") or ""),
            "target_revision": str(source.get("targetRevision") or ""),
            "chart": str(source.get("chart") or ""),
            "destination_namespace": str(destination.get("namespace") or "")
            if isinstance(destination, Mapping)
            else "",
            "destination_server": str(destination.get("server") or "")
            if isinstance(destination, Mapping)
            else "",
            "sync_status": str(status or ""),
            "health_status": str(health or ""),
            "revision": str(_dig(app, "status", "sync", "revision") or ""),
        }
        applications.append(item)
        if not item["repo"]:
            findings.append(_finding("medium", ident["label"], "aplicação sem repoURL declarado"))
        if status and str(status).lower() not in ("synced", "successful"):
            findings.append(
                _finding("low", ident["label"], f"sync status={status}", health=item["health_status"])
            )
    grouped: dict[str, list[str]] = defaultdict(list)
    for item in applications:
        if item["repo"]:
            grouped[item["repo"]].append(
                f"{item['namespace']}/{item['name']}" if item["name"] else item["namespace"]
            )
    repositories = [
        {"repo": repo, "applications": sorted(names), "count": len(names)}
        for repo, names in sorted(grouped.items())
    ]
    return {
        "applications": applications,
        "repositories": repositories,
        "findings": findings,
        "counts": {
            "applications": len(applications),
            "repositories": len(repositories),
            "findings": len(findings),
        },
    }


def _log_entries(logs: Any) -> list[Mapping[str, Any]]:
    entries: list[Mapping[str, Any]] = []
    raw_lines: list[str] = []
    if isinstance(logs, str):
        raw_lines = logs.splitlines()
    elif isinstance(logs, (list, tuple)):
        for item in logs:
            if isinstance(item, Mapping):
                entries.append(item)
            elif isinstance(item, str):
                raw_lines.append(item)
    elif isinstance(logs, Mapping):
        for key in ("items", "logs", "events", "records"):
            if isinstance(logs.get(key), list):
                return _log_entries(logs[key])
        entries.append(logs)
    else:
        raise ValidationError("logs devem ser texto, lista ou mapping exportado")
    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{"):
            try:
                decoded = json.loads(stripped)
            except ValueError:
                decoded = None
            if isinstance(decoded, Mapping):
                entries.append(decoded)
                continue
        fields: dict[str, Any] = {}
        for match in re.finditer(r"(\w[\w.-]*)=(\"[^\"]*\"|\S+)", stripped):
            key, value = match.group(1), match.group(2).strip('"')
            fields[key] = value
        if not fields:
            fields["message"] = stripped
        time_match = _LOG_TIME.search(stripped)
        if time_match and not fields.get("time"):
            fields["time"] = time_match.group(0)
        fields["message"] = fields.get("msg", fields.get("message", stripped))
        entries.append(fields)
    return entries


def _status_from_text(text: str) -> str:
    lowered = text.lower()
    if any(word in lowered for word in ("outofsync", "out of sync")):
        return "out-of-sync"
    if any(word in lowered for word in ("failed", "error", "failure", "denied")):
        return "failed"
    if any(word in lowered for word in ("succeeded", "successful", "synced", "healthy")):
        return "succeeded"
    if any(word in lowered for word in ("started", "running", "progressing", "pending")):
        return "running"
    return "unknown"


def argo_sync_report(logs: Any) -> dict[str, Any]:
    """G-0487: agrupar sincronizações Argo CD a partir de logs exportados."""
    syncs: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for entry in _log_entries(logs):
        text = _as_text(entry.get("message") or entry.get("msg") or "")
        status = str(
            entry.get("status")
            or entry.get("syncStatus")
            or entry.get("result")
            or _status_from_text(text)
        )
        app = str(
            entry.get("app")
            or entry.get("application")
            or entry.get("appName")
            or entry.get("applicationName")
            or _dig(entry, "metadata", "labels", "app.kubernetes.io/name")
            or ""
        )
        namespace = str(entry.get("namespace") or "")
        item = {
            "app": app,
            "namespace": namespace,
            "status": status,
            "timestamp": _timestamp(
                entry.get("timestamp") or entry.get("time") or entry.get("ts")
            ),
            "revision": str(entry.get("revision") or ""),
            "message": text[:500],
        }
        syncs.append(item)
        if status.lower() in ("failed", "error", "out-of-sync"):
            findings.append(
                _finding(
                    "high",
                    f"{namespace}/argo/{app}" if app else "argo/sync",
                    f"sincronização {status}: {text[:200]}",
                )
            )
    by_app: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in syncs:
        by_app[item["app"] or "<desconhecida>"].append(item)
    return {
        "syncs": syncs,
        "by_app": {key: value for key, value in sorted(by_app.items())},
        "counts": {
            "entries": len(syncs),
            "by_status": dict(Counter(item["status"] for item in syncs)),
            "findings": len(findings),
        },
        "findings": findings,
    }


def flux_events_report(events: Any) -> dict[str, Any]:
    """G-0488: relacionar eventos Flux CD a reconciliações de recursos."""
    items: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    entries = _log_entries(events)
    for entry in entries:
        involved = entry.get("involvedObject")
        involved = involved if isinstance(involved, Mapping) else {}
        kind = str(involved.get("kind") or entry.get("kind") or "")
        name = str(involved.get("name") or entry.get("name") or "")
        namespace = str(involved.get("namespace") or entry.get("namespace") or "")
        reason = str(entry.get("reason") or "")
        message = str(entry.get("message") or entry.get("msg") or "")
        event_type = str(entry.get("type") or "")
        lowered = f"{reason} {message}".lower()
        result = (
            "failed"
            if any(word in lowered for word in ("failed", "error", "failure"))
            else "succeeded"
            if any(word in lowered for word in ("succeeded", "reconciled", "success"))
            else "info"
        )
        item = {
            "resource": f"{namespace}/{kind.lower()}/{name}" if name else f"{namespace}/{kind.lower()}",
            "kind": kind,
            "name": name,
            "namespace": namespace,
            "reason": reason,
            "result": result,
            "type": event_type,
            "timestamp": _timestamp(
                entry.get("lastTimestamp") or entry.get("eventTime") or entry.get("time")
            ),
            "message": message[:500],
            "component": str(entry.get("reportingComponent") or ""),
        }
        items.append(item)
        if result == "failed" or event_type.lower() == "warning":
            findings.append(
                _finding("high", item["resource"], f"razão {reason or 'evento'}: {message[:200]}")
            )
    by_resource: dict[str, dict[str, Any]] = {}
    for item in items:
        group = by_resource.setdefault(
            item["resource"],
            {"resource": item["resource"], "events": 0, "succeeded": 0, "failed": 0, "last": ""},
        )
        group["events"] += 1
        if item["result"] in ("succeeded", "failed"):
            group[item["result"]] += 1
        group["last"] = max(group["last"], item["timestamp"])
    return {
        "events": items,
        "by_resource": by_resource,
        "findings": findings,
        "counts": {
            "events": len(items),
            "resources": len(by_resource),
            "failed": sum(1 for item in items if item["result"] == "failed"),
            "findings": len(findings),
        },
    }


def _param_list(parameters: Any, key: str) -> list[Any]:
    if not isinstance(parameters, Mapping):
        return []
    value = parameters.get(key)
    if value is None:
        return []
    return _list(value) if not isinstance(value, (str, Mapping)) else [value]


def _path_value(obj: Any, path: str) -> tuple[bool, Any]:
    current = obj
    for part in path.split("."):
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return False, None
    return True, current


def _constraint_eval(constraint: Mapping[str, Any], obj: Mapping[str, Any]) -> tuple[bool, bool, list[str]]:
    """Avaliar o subconjunto declarativo suportado de uma constraint.

    Devolve ``(aplicável, regra_suportada, violações)``. Rego arbitrário não
    é avaliado e aparece em ``unevaluated`` no resultado público.
    """
    spec = constraint.get("spec")
    spec = spec if isinstance(spec, Mapping) else {}
    match = spec.get("match")
    match = match if isinstance(match, Mapping) else {}
    kinds = _list(match.get("kinds"))
    if kinds:
        names = {
            str(item.get("kind")).lower()
            for item in kinds
            if isinstance(item, Mapping) and item.get("kind")
        }
        if names and str(obj.get("kind") or "").lower() not in names:
            return False, True, []
    namespaces = _list(match.get("namespaces"))
    if namespaces and _namespace(obj) not in {str(item) for item in namespaces}:
        return False, True, []
    excluded = _list(match.get("excludeNamespaces"))
    if _namespace(obj) in {str(item) for item in excluded}:
        return False, True, []
    parameters = spec.get("parameters")
    violations: list[str] = []
    supported = False
    if isinstance(parameters, Mapping):
        required = parameters.get("requiredLabels", parameters.get("labels"))
        if isinstance(required, Mapping) or isinstance(required, list):
            supported = True
            labels = _dig(obj, "metadata", "labels")
            labels = labels if isinstance(labels, Mapping) else {}
            entries: list[tuple[str, Any]] = []
            if isinstance(required, Mapping):
                entries = list(required.items())
            else:
                for item in required:
                    if isinstance(item, Mapping) and item.get("key"):
                        entries.append((str(item["key"]), item.get("value", item.get("allowedValues"))))
            for key, expected in entries:
                actual = labels.get(key)
                if actual is None:
                    violations.append(f"label obrigatória ausente: {key}")
                elif expected is not None:
                    allowed = {str(value) for value in _list(expected)}
                    if allowed and str(actual) not in allowed:
                        violations.append(f"label {key}={actual} não permitida")
        repos = _param_list(parameters, "allowedRepos") or _param_list(parameters, "repos")
        if repos:
            supported = True
            prefixes = [str(item) for item in repos if isinstance(item, (str, int, float))]
            for workload in iter_workloads([obj]):
                for container in workload["containers"]:
                    image = str(container["spec"].get("image") or "")
                    if prefixes and not any(image.startswith(prefix) for prefix in prefixes):
                        violations.append(f"imagem fora dos repositórios permitidos: {image}")
        for field in ("deniedFields", "forbiddenFields"):
            paths = _param_list(parameters, field)
            if paths:
                supported = True
                for path in paths:
                    present, value = _path_value(obj, str(path))
                    if present and value is not None:
                        violations.append(f"campo proibido presente: {path}")
        max_replicas = parameters.get("maxReplicas")
        if isinstance(max_replicas, (int, float)) and not isinstance(max_replicas, bool):
            supported = True
            replicas = _dig(obj, "spec", "replicas")
            if isinstance(replicas, (int, float)) and replicas > max_replicas:
                violations.append(f"replicas={replicas} excede maxReplicas={max_replicas}")
    return True, supported, violations


def validate_gatekeeper(policies: Any, objects: Any) -> dict[str, Any]:
    """G-0489: validar constraints Gatekeeper importadas.

    O subconjunto suportado cobre ``spec.match`` e parâmetros declarativos
    (``requiredLabels``, ``allowedRepos``, ``deniedFields``/``forbiddenFields``
    e ``maxReplicas``). Rego arbitrário **não** é executado: constraints sem
    parâmetro reconhecido aparecem em ``unevaluated``.
    """
    docs = parse_manifests(policies)
    targets = parse_manifests(objects)
    templates = {
        str(_dig(doc, "spec", "crd", "spec", "names", "kind") or "")
        for doc in docs
        if str(doc.get("kind") or "") == "ConstraintTemplate"
    }
    templates.discard("")
    constraints: list[dict[str, Any]] = []
    violations: list[dict[str, Any]] = []
    unevaluated: list[str] = []
    for doc in docs:
        kind = str(doc.get("kind") or "")
        spec = doc.get("spec")
        looks_like_constraint = isinstance(spec, Mapping) and (
            "match" in spec or "parameters" in spec
        )
        if not (kind in templates or looks_like_constraint):
            continue
        if not isinstance(spec, Mapping):
            continue
        ident = _ident(doc)
        entry = {
            "resource": ident["label"],
            "kind": kind,
            "name": ident["name"],
            "evaluated": 0,
            "violations": [],
        }
        for obj in targets:
            if not isinstance(obj, Mapping):
                continue
            applicable, supported, problems = _constraint_eval(doc, obj)
            if not applicable:
                continue
            if not supported:
                if ident["label"] not in unevaluated:
                    unevaluated.append(ident["label"])
                continue
            entry["evaluated"] += 1
            for problem in problems:
                target_ident = _ident(obj)
                violation = {
                    "constraint": ident["label"],
                    "resource": target_ident["label"],
                    "message": problem,
                }
                entry["violations"].append(violation)
                violations.append(violation)
        constraints.append(entry)
    findings = [
        _finding("high", item["resource"], item["message"], constraint=item["constraint"])
        for item in violations
    ]
    return {
        "constraints": constraints,
        "violations": violations,
        "unevaluated": unevaluated,
        "findings": findings,
        "counts": {
            "constraints": len(constraints),
            "objects": len(targets),
            "evaluated": sum(item["evaluated"] for item in constraints),
            "violations": len(violations),
            "unevaluated": len(unevaluated),
        },
    }


def kyverno_report(results: Any) -> dict[str, Any]:
    """G-0490: agrupar resultados Kyverno por policy e namespace."""
    entries: list[Mapping[str, Any]] = []
    if isinstance(results, Mapping):
        raw = results.get("results")
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, Mapping):
                    if "policy" in item or "policyName" in item:
                        entries.append(item)
                    else:
                        report = dict(results)
                        report.update(item)
                        entries.append(report)
        else:
            entries.append(results)
    elif isinstance(results, list):
        for item in results:
            if not isinstance(item, Mapping):
                continue
            nested = item.get("results")
            if isinstance(nested, list):
                for child in nested:
                    if isinstance(child, Mapping):
                        combined = dict(child)
                        combined.setdefault("policy", item.get("policyName", item.get("policy")))
                        entries.append(combined)
            else:
                entries.append(item)
    else:
        raise ValidationError("resultados Kyverno devem ser mapping ou lista")
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    findings: list[dict[str, Any]] = []
    for entry in entries:
        policy = str(
            entry.get("policy") or entry.get("policyName") or _dig(entry, "spec", "policy") or ""
        )
        namespace = str(
            entry.get("namespace")
            or _dig(entry, "resource", "namespace")
            or _dig(entry, "resourceDescription", "namespace")
            or "cluster"
        )
        key = (policy, namespace)
        group = groups.setdefault(
            key,
            {"policy": policy, "namespace": namespace, "results": 0, "pass": 0, "fail": 0, "warn": 0, "error": 0, "skip": 0, "violations": []},
        )
        status = str(entry.get("result") or entry.get("status") or "unknown").lower()
        if status in group:
            group[status] += 1
        group["results"] += 1
        resource = entry.get("resource")
        resource_label = (
            f"{_dig(resource, 'namespace')}/{_dig(resource, 'kind')}/{_dig(resource, 'name')}"
            if isinstance(resource, Mapping)
            else str(entry.get("resourceName") or "")
        )
        item = {
            "rule": str(entry.get("rule") or entry.get("ruleName") or ""),
            "status": status,
            "resource": resource_label,
            "severity": str(entry.get("severity") or ""),
            "message": str(entry.get("message") or "")[:500],
        }
        if status in ("fail", "error"):
            group["violations"].append(item)
            findings.append(
                _finding(
                    "high" if status == "fail" else "medium",
                    f"{namespace}/kyverno/{policy}",
                    item["message"] or f"resultado {status}",
                    rule=item["rule"],
                )
            )
    grouped = [groups[key] for key in sorted(groups)]
    return {
        "groups": grouped,
        "findings": findings,
        "counts": {
            "results": len(entries),
            "policies": len({item["policy"] for item in grouped}),
            "violations": len(findings),
        },
    }


def crd_catalog(data: Any) -> dict[str, Any]:
    """G-0491: catalogar CRDs, versões servidas/armazenadas e schema."""
    crds: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for doc in parse_manifests(data):
        if str(doc.get("kind") or "") != "CustomResourceDefinition":
            continue
        spec = doc.get("spec")
        spec = spec if isinstance(spec, Mapping) else {}
        group = str(spec.get("group") or "")
        names = spec.get("names")
        kind = str(names.get("kind") or "") if isinstance(names, Mapping) else ""
        plural = str(names.get("plural") or "") if isinstance(names, Mapping) else ""
        versions: list[dict[str, Any]] = []
        for version in _list(spec.get("versions")):
            if not isinstance(version, Mapping):
                continue
            schema = _dig(version, "schema", "openAPIV3Schema")
            versions.append(
                {
                    "name": str(version.get("name") or ""),
                    "served": version.get("served") is True,
                    "storage": version.get("storage") is True,
                    "deprecated": version.get("deprecated") is True,
                    "has_schema": isinstance(schema, Mapping),
                }
            )
        served = [item["name"] for item in versions if item["served"]]
        storage = [item["name"] for item in versions if item["storage"]]
        issues: list[str] = []
        if not served:
            issues.append("nenhuma versão servida")
        if len(storage) != 1:
            issues.append(f"esperada uma versão de armazenamento, encontradas {len(storage)}")
        if any(not item["has_schema"] for item in versions):
            issues.append("versão sem openAPIV3Schema declarado")
        label = f"{group}/{plural}" if group else (plural or "crd")
        crds.append(
            {
                "resource": label,
                "group": group,
                "kind": kind,
                "plural": plural,
                "conversion": str(spec.get("conversion") or "None"),
                "versions": versions,
                "served_versions": served,
                "storage_version": storage[0] if len(storage) == 1 else None,
                "issues": issues,
            }
        )
        for issue in issues:
            findings.append(_finding("medium", label, issue))
    return {
        "crds": crds,
        "findings": findings,
        "counts": {
            "crds": len(crds),
            "versions": sum(len(item["versions"]) for item in crds),
            "findings": len(findings),
        },
    }


def _schema_changes(old: Any, new: Any, prefix: str = "", depth: int = 0) -> list[dict[str, str]]:
    changes: list[dict[str, str]] = []
    if depth > 8 or not isinstance(old, Mapping) or not isinstance(new, Mapping):
        return changes
    old_required = {str(item) for item in _list(old.get("required"))}
    new_required = {str(item) for item in _list(new.get("required"))}
    for field in sorted(new_required - old_required):
        changes.append(
            {
                "type": "incompatible",
                "path": f"{prefix}.{field}" if prefix else field,
                "detail": "campo obrigatório adicionado",
            }
        )
    for field in sorted(old_required - new_required):
        changes.append(
            {
                "type": "compatible",
                "path": f"{prefix}.{field}" if prefix else field,
                "detail": "campo obrigatório removido",
            }
        )
    old_props = old.get("properties")
    new_props = new.get("properties")
    old_props = old_props if isinstance(old_props, Mapping) else {}
    new_props = new_props if isinstance(new_props, Mapping) else {}
    for field in sorted(set(old_props) - set(new_props)):
        path = f"{prefix}.{field}" if prefix else str(field)
        changes.append({"type": "incompatible", "path": path, "detail": "propriedade removida"})
    for field in sorted(set(new_props) - set(old_props)):
        path = f"{prefix}.{field}" if prefix else str(field)
        changes.append({"type": "compatible", "path": path, "detail": "propriedade adicionada"})
    for field in sorted(set(old_props) & set(new_props)):
        path = f"{prefix}.{field}" if prefix else str(field)
        before, after = old_props[field], new_props[field]
        if isinstance(before, Mapping) and isinstance(after, Mapping):
            if before.get("type") != after.get("type"):
                changes.append(
                    {
                        "type": "incompatible",
                        "path": path,
                        "detail": f"tipo alterado: {before.get('type')} -> {after.get('type')}",
                    }
                )
            old_enum = {str(item) for item in _list(before.get("enum"))}
            new_enum = {str(item) for item in _list(after.get("enum"))}
            if old_enum and old_enum - new_enum:
                changes.append(
                    {
                        "type": "incompatible",
                        "path": path,
                        "detail": "valores enum removidos: " + ", ".join(sorted(old_enum - new_enum)),
                    }
                )
            changes.extend(_schema_changes(before, after, path, depth + 1))
    return changes


def compare_crds(old: Any, new: Any) -> dict[str, Any]:
    """G-0492: detectar alterações incompatíveis de schema entre CRDs."""
    before = crd_catalog(old)["crds"]
    after = crd_catalog(new)["crds"]
    old_map = {(item["group"], item["kind"]): item for item in before}
    new_map = {(item["group"], item["kind"]): item for item in after}
    crds: list[dict[str, Any]] = []
    incompatible: list[dict[str, Any]] = []
    for key in sorted(set(old_map) | set(new_map)):
        group, kind = key
        label = f"{group}/{kind}" if group else kind
        changes: list[dict[str, str]] = []
        previous, current = old_map.get(key), new_map.get(key)
        if previous is None:
            changes.append({"type": "compatible", "path": label, "detail": "CRD adicionado"})
        elif current is None:
            changes.append({"type": "incompatible", "path": label, "detail": "CRD removido"})
        else:
            old_versions = {item["name"]: item for item in previous["versions"]}
            new_versions = {item["name"]: item for item in current["versions"]}
            for name in sorted(set(old_versions) - set(new_versions)):
                changes.append({"type": "incompatible", "path": f"{label}/{name}", "detail": "versão removida"})
            for name in sorted(set(new_versions) - set(old_versions)):
                changes.append({"type": "compatible", "path": f"{label}/{name}", "detail": "versão adicionada"})
            for name in sorted(set(old_versions) & set(new_versions)):
                was, now = old_versions[name], new_versions[name]
                for flag in ("served", "storage"):
                    if was[flag] != now[flag]:
                        changes.append(
                            {
                                "type": "incompatible",
                                "path": f"{label}/{name}/{flag}",
                                "detail": f"{flag}: {was[flag]} -> {now[flag]}",
                            }
                        )
            old_docs = parse_manifests(old)
            new_docs = parse_manifests(new)
            for version in sorted(set(old_versions) & set(new_versions)):
                def schema(doc_list: list[dict[str, Any]]) -> Any:
                    for doc in doc_list:
                        if doc.get("kind") != "CustomResourceDefinition":
                            continue
                        spec = doc.get("spec")
                        if not isinstance(spec, Mapping) or str(spec.get("group") or "") != group:
                            continue
                        names = spec.get("names")
                        if not isinstance(names, Mapping) or str(names.get("kind") or "") != kind:
                            continue
                        for item in _list(spec.get("versions")):
                            if isinstance(item, Mapping) and str(item.get("name") or "") == version:
                                return _dig(item, "schema", "openAPIV3Schema")
                    return None

                changes.extend(_schema_changes(schema(old_docs), schema(new_docs), f"{label}/{version}"))
        entry_changes = [
            change for change in changes if change["type"] == "incompatible"
        ]
        entry = {
            "group": group,
            "kind": kind,
            "changes": changes,
            "incompatible": entry_changes,
        }
        crds.append(entry)
        for change in entry_changes:
            incompatible.append({"group": group, "kind": kind, **change})
    return {
        "crds": crds,
        "incompatible": incompatible,
        "counts": {
            "crds": len(crds),
            "changes": sum(len(item["changes"]) for item in crds),
            "incompatible": len(incompatible),
        },
    }


# ---------------------------------------------------------------------------
# G-0493 a G-0500: exposição, segredos, etcd, dependências e coleta
# ---------------------------------------------------------------------------


def ingress_report(data: Any) -> dict[str, Any]:
    """G-0493: inventariar Ingress/Gateway API por host e backend declarados."""
    hosts: dict[str, list[dict[str, Any]]] = defaultdict(list)
    gateways: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for doc in parse_manifests(data):
        if not isinstance(doc, Mapping):
            continue
        ident = _ident(doc)
        kind = ident["kind"]
        spec = doc.get("spec")
        spec = spec if isinstance(spec, Mapping) else {}
        if kind == "Ingress":
            tls_hosts: set[str] = set()
            tls_secrets: list[str] = []
            for tls in _list(spec.get("tls")):
                if isinstance(tls, Mapping):
                    tls_secrets.append(str(tls.get("secretName") or ""))
                    tls_hosts.update(str(host) for host in _list(tls.get("hosts")) if host)
            rules = _list(spec.get("rules"))
            if not rules:
                findings.append(_finding("low", ident["label"], "Ingress sem rules declaradas"))
            for rule in rules:
                if not isinstance(rule, Mapping):
                    continue
                host = str(rule.get("host") or "")
                http = rule.get("http")
                paths = _list(http.get("paths")) if isinstance(http, Mapping) else []
                for path in paths:
                    if not isinstance(path, Mapping):
                        continue
                    backend = path.get("backend")
                    backend = backend if isinstance(backend, Mapping) else {}
                    service = backend.get("service")
                    service = service if isinstance(service, Mapping) else {}
                    name = str(service.get("name") or backend.get("serviceName") or "")
                    port = _dig(service, "port", "number")
                    if port is None:
                        port = _dig(service, "port", "name")
                    if port is None:
                        port = backend.get("servicePort")
                    entry = {
                        "host": host,
                        "path": str(path.get("path") or "/"),
                        "path_type": str(path.get("pathType") or ""),
                        "service": name,
                        "port": port,
                        "tls": host in tls_hosts if host else False,
                        "tls_secret": ",".join(tls_secrets) if tls_secrets else "",
                        "source": ident["label"],
                    }
                    hosts[host].append(entry)
                    if not name:
                        findings.append(
                            _finding("medium", ident["label"], f"path {entry['path']} sem backend")
                        )
                    elif host and host not in tls_hosts and spec.get("tls") is not None:
                        findings.append(
                            _finding("medium", ident["label"], f"host {host} fora das entradas TLS")
                        )
        elif kind == "Gateway":
            listeners: list[dict[str, Any]] = []
            for listener in _list(spec.get("listeners")):
                if not isinstance(listener, Mapping):
                    continue
                listeners.append(
                    {
                        "name": str(listener.get("name") or ""),
                        "hostname": str(listener.get("hostname") or ""),
                        "port": listener.get("port"),
                        "protocol": str(listener.get("protocol") or ""),
                        "tls": listener.get("tls") is not None,
                    }
                )
            gateways.append(
                {
                    "resource": ident["label"],
                    "class": str(spec.get("gatewayClassName") or ""),
                    "listeners": listeners,
                }
            )
        elif kind in ("HTTPRoute", "GRPCRoute", "TCPRoute", "TLSRoute", "UDPRoute"):
            hostnames = [str(item) for item in _list(spec.get("hostnames"))]
            backends: list[dict[str, Any]] = []
            for rule in _list(spec.get("rules")):
                if not isinstance(rule, Mapping):
                    continue
                for backend in _list(rule.get("backendRefs")):
                    if isinstance(backend, Mapping):
                        backends.append(
                            {
                                "name": str(backend.get("name") or ""),
                                "namespace": str(backend.get("namespace") or ""),
                                "port": backend.get("port"),
                                "weight": backend.get("weight"),
                            }
                        )
            entry = {
                "resource": ident["label"],
                "kind": kind,
                "hostnames": hostnames,
                "parent_refs": [
                    str(item.get("name") or "")
                    for item in _list(spec.get("parentRefs"))
                    if isinstance(item, Mapping)
                ],
                "backends": backends,
            }
            routes.append(entry)
            for hostname in hostnames:
                for backend in backends:
                    hosts.setdefault(hostname, []).append(
                        {
                            "host": hostname,
                            "path": "/",
                            "path_type": kind,
                            "service": backend["name"],
                            "port": backend["port"],
                            "tls": False,
                            "tls_secret": "",
                            "source": ident["label"],
                        }
                    )
            if not backends:
                findings.append(_finding("low", ident["label"], "rota sem backendRefs declarados"))
    host_list = [
        {
            "host": host or "<sem host>",
            "entries": entries,
            "services": sorted({item["service"] for item in entries if item["service"]}),
            "tls": all(item["tls"] for item in entries if item["host"] == host),
        }
        for host, entries in sorted(hosts.items())
    ]
    return {
        "hosts": host_list,
        "gateways": gateways,
        "routes": routes,
        "findings": findings,
        "counts": {
            "hosts": len(host_list),
            "entries": sum(len(item["entries"]) for item in host_list),
            "gateways": len(gateways),
            "routes": len(routes),
            "findings": len(findings),
        },
    }


def _tls_expiry(meta: Mapping[str, Any]) -> str:
    annotations = meta.get("annotations")
    if not isinstance(annotations, Mapping):
        return ""
    for key, value in annotations.items():
        lowered = str(key).lower()
        if any(word in lowered for word in ("expir", "notafter", "validuntil")):
            return str(value)
    return ""


def tls_secret_inventory(data: Any) -> dict[str, Any]:
    """G-0494: inventariar Secrets TLS referenciados, sem ler valores privados.

    O resultado traz apenas nomes, tipo, referências, chaves presentes em
    ``data`` (sem conteúdo) e expiração declarada em anotação. Nenhum valor
    de certificado, chave privada ou senha é devolvido.
    """
    docs = parse_manifests(data)
    references: list[dict[str, str]] = []
    for doc in docs:
        if not isinstance(doc, Mapping):
            continue
        ident = _ident(doc)
        spec = doc.get("spec")
        spec = spec if isinstance(spec, Mapping) else {}
        for tls in _list(spec.get("tls")):
            if isinstance(tls, Mapping) and tls.get("secretName"):
                references.append(
                    {
                        "secret": str(tls["secretName"]),
                        "namespace": ident["namespace"],
                        "source": ident["label"],
                        "host": ",".join(str(item) for item in _list(tls.get("hosts"))),
                    }
                )
        for listener in _list(spec.get("listeners")):
            if not isinstance(listener, Mapping):
                continue
            tls = listener.get("tls")
            if not isinstance(tls, Mapping):
                continue
            for ref in _list(tls.get("certificateRefs")):
                if isinstance(ref, Mapping) and ref.get("name"):
                    references.append(
                        {
                            "secret": str(ref["name"]),
                            "namespace": ident["namespace"],
                            "source": ident["label"],
                            "host": str(listener.get("hostname") or ""),
                        }
                    )
    secrets: dict[tuple[str, str], dict[str, Any]] = {}
    for doc in docs:
        if not isinstance(doc, Mapping) or str(doc.get("kind") or "") != "Secret":
            continue
        ident = _ident(doc)
        meta = doc.get("metadata")
        meta = meta if isinstance(meta, Mapping) else {}
        secret_type = str(doc.get("type") or "Opaque")
        data_field = doc.get("data")
        keys = sorted(str(key) for key in data_field) if isinstance(data_field, Mapping) else []
        key = (ident["namespace"], ident["name"])
        secrets[key] = {
            "resource": ident["label"],
            "name": ident["name"],
            "namespace": ident["namespace"],
            "type": secret_type,
            "data_keys": keys,
            "values_excluded": True,
            "declared_expiry": _tls_expiry(meta),
            "referenced_by": [],
        }
    findings: list[dict[str, Any]] = []
    for ref in references:
        key = (ref["namespace"], ref["secret"])
        if key in secrets:
            secrets[key]["referenced_by"].append(ref["source"])
        else:
            findings.append(
                _finding(
                    "medium",
                    f"{ref['namespace']}/Secret/{ref['secret']}",
                    f"Secret TLS referenciado por {ref['source']}, mas não exportado",
                )
            )
    for secret in secrets.values():
        if secret["declared_expiry"]:
            moment = _parse_time(secret["declared_expiry"])
            if moment is not None:
                from datetime import datetime, timezone

                now = moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
                if now < datetime.now(timezone.utc):
                    findings.append(
                        _finding("high", secret["resource"], "certificado expirado conforme anotação")
                    )
    return {
        "secrets": [secrets[key] for key in sorted(secrets)],
        "references": references,
        "findings": findings,
        "counts": {
            "secrets": len(secrets),
            "references": len(references),
            "findings": len(findings),
        },
    }


def secret_rotation_report(data: Any) -> dict[str, Any]:
    """G-0495: registrar metadados de rotação de Secrets, sem conteúdo secreto.

    Lê somente ``metadata`` (creationTimestamp, annotations, labels). Chaves
    ``data`` e ``stringData`` são substituídas pela lista de nomes; valores
    nunca entram no resultado.
    """
    from datetime import datetime, timezone

    items: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc)
    for doc in parse_manifests(data):
        if not isinstance(doc, Mapping) or str(doc.get("kind") or "") != "Secret":
            continue
        ident = _ident(doc)
        meta = doc.get("metadata")
        meta = meta if isinstance(meta, Mapping) else {}
        annotations = meta.get("annotations")
        annotations = annotations if isinstance(annotations, Mapping) else {}
        created = _parse_time(meta.get("creationTimestamp"))
        rotation_value = ""
        rotation_key = ""
        interval: float | None = None
        for key, value in annotations.items():
            lowered = str(key).lower()
            if any(word in lowered for word in ("rotat", "last-updated", "lastupdated")):
                if not rotation_key:
                    rotation_key, rotation_value = str(key), str(value)
            if any(word in lowered for word in ("interval", "ttl", "rotation-days", "max-age")):
                try:
                    interval = float(str(value))
                except ValueError:
                    interval = None
        rotated = _parse_time(rotation_value) if rotation_value else None
        effective = rotated or created
        age_days = round((now - effective.astimezone(timezone.utc)).total_seconds() / 86400, 2) if effective else None
        if effective and effective.tzinfo is None:
            age_days = round((now - effective.replace(tzinfo=timezone.utc)).total_seconds() / 86400, 2)
        raw_data = doc.get("data")
        raw_string = doc.get("stringData")
        item = {
            "resource": ident["label"],
            "name": ident["name"],
            "namespace": ident["namespace"],
            "created": _timestamp(meta.get("creationTimestamp")),
            "rotation_key": rotation_key,
            "last_rotated": rotation_value,
            "rotation_interval_days": interval,
            "age_days": age_days,
            "overdue": bool(interval is not None and age_days is not None and age_days > interval),
            "data_keys": sorted(str(key) for key in raw_data) if isinstance(raw_data, Mapping) else [],
            "string_data_keys": sorted(str(key) for key in raw_string)
            if isinstance(raw_string, Mapping)
            else [],
            "values_excluded": True,
        }
        items.append(item)
        if not rotation_key:
            findings.append(_finding("low", ident["label"], "sem metadado de rotação declarado"))
        if item["overdue"]:
            findings.append(
                _finding("high", ident["label"], f"rotação atrasada ({age_days} dias)")
            )
    return {
        "items": items,
        "findings": findings,
        "counts": {
            "secrets": len(items),
            "with_rotation_metadata": sum(1 for item in items if item["rotation_key"]),
            "overdue": sum(1 for item in items if item["overdue"]),
            "findings": len(findings),
        },
    }


def _etcd_text(export: Any) -> str:
    """Texto declarado da exportação, ignorando ``data``/``stringData`` de Secrets."""
    chunks: list[str] = []
    if isinstance(export, Mapping):
        secret_export = str(export.get("kind") or "") == "Secret"
        for key, value in export.items():
            if secret_export and str(key) in ("data", "stringData"):
                continue
            if isinstance(value, str):
                chunks.append(value)
            elif isinstance(value, (list, tuple)):
                chunks.extend(str(item) for item in value)
            elif isinstance(value, Mapping):
                chunks.append(_as_text(value))
        try:
            for doc in parse_manifests(export):
                if str(doc.get("kind") or "") == "Secret":
                    continue
                data = doc.get("data")
                if isinstance(data, Mapping):
                    chunks.extend(str(item) for item in data.values() if isinstance(item, str))
                for container in _list(_dig(doc, "spec", "template", "spec", "containers")):
                    if isinstance(container, Mapping):
                        chunks.extend(str(item) for item in _list(container.get("args")))
        except ValidationError:
            pass
    elif isinstance(export, (list, tuple)):
        chunks.extend(str(item) for item in export if isinstance(item, str))
    elif isinstance(export, str):
        chunks.append(export)
    else:
        raise ValidationError("configuração etcd deve ser mapping, lista ou texto")
    return "\n".join(chunks)


def etcd_config_audit(export: Any) -> dict[str, Any]:
    """G-0496: avaliar backup e criptografia declarados em configuração etcd."""
    text = _etcd_text(export)
    lowered = text.lower()
    encryption_flags = [
        flag
        for flag in (
            "--encryption-provider-config",
            "encryption-provider-config",
            "encryptionconfiguration",
            "--experimental-encryption-provider-config",
        )
        if flag in lowered
    ]
    encryption_providers = [
        provider
        for provider in ("aescbc", "secretbox", "kms", "aesgcm")
        if provider in lowered
    ]
    backup_flags = [
        flag
        for flag in (
            "snapshot save",
            "snapshot-schedule",
            "etcd-backup",
            "backup cronjob",
            "--backup",
        )
        if flag in lowered
    ]
    checks = [
        {
            "id": "encryption-at-rest",
            "status": "declared" if encryption_flags or encryption_providers else "missing",
            "detail": "flags: "
            + (", ".join(encryption_flags + encryption_providers) or "nenhum"),
        },
        {
            "id": "backup-snapshots",
            "status": "declared" if backup_flags else "missing",
            "detail": "flags: " + (", ".join(backup_flags) or "nenhum"),
        },
    ]
    findings = [
        _finding("high" if check["id"] == "encryption-at-rest" else "medium", "etcd", check["id"])
        for check in checks
        if check["status"] == "missing"
    ]
    return {
        "declared": {
            "encryption_flags": encryption_flags,
            "encryption_providers": encryption_providers,
            "backup_flags": backup_flags,
        },
        "checks": checks,
        "findings": findings,
        "counts": {
            "checks": len(checks),
            "declared": sum(1 for check in checks if check["status"] == "declared"),
            "findings": len(findings),
        },
    }


def _service_evidence(text: str, name: str) -> bool:
    if not name:
        return False
    return re.search(r"(?<![A-Za-z0-9_-])" + re.escape(name) + r"(?![A-Za-z0-9_-])", text) is not None


def service_dependencies(data: Any, discovery: Any = None) -> dict[str, Any]:
    """G-0497: reconstruir dependências serviço←workload a partir de manifests.

    ``discovery`` é um inventário exportado opcional (nomes de serviços,
    endpoints ou FQDNs). Nenhuma resolução DNS é feita.
    """
    docs = parse_manifests(data)
    services: dict[tuple[str, str], dict[str, Any]] = {}
    for doc in docs:
        if not isinstance(doc, Mapping) or str(doc.get("kind") or "") != "Service":
            continue
        ident = _ident(doc)
        spec = doc.get("spec")
        spec = spec if isinstance(spec, Mapping) else {}
        selector = spec.get("selector")
        services[(ident["namespace"], ident["name"])] = {
            "resource": ident["label"],
            "name": ident["name"],
            "namespace": ident["namespace"],
            "selector": dict(selector) if isinstance(selector, Mapping) else {},
            "ports": [
                {
                    "name": str(item.get("name") or "") if isinstance(item, Mapping) else "",
                    "port": item.get("port") if isinstance(item, Mapping) else item,
                }
                for item in _list(spec.get("ports"))
            ],
        }
    if discovery is not None:
        if isinstance(discovery, Mapping):
            candidates: list[Any] = []
            for key, value in discovery.items():
                if isinstance(value, list):
                    candidates.extend(value)
                elif isinstance(value, str):
                    candidates.append(value)
                elif isinstance(value, Mapping):
                    candidates.append(value)
                if key not in ("items", "services", "endpoints") and isinstance(key, str):
                    candidates.append(key)
        elif isinstance(discovery, (list, tuple)):
            candidates = list(discovery)
        else:
            raise ValidationError("discovery deve ser mapping ou lista exportada")
        for item in candidates:
            if isinstance(item, Mapping):
                name = str(item.get("name") or "")
                namespace = str(item.get("namespace") or "default")
                target = str(item.get("target") or "")
            elif isinstance(item, str):
                parts = item.split(".")
                name = parts[0]
                namespace = parts[1] if len(parts) > 1 and parts[1] != "svc" else "default"
                target = item
            else:
                continue
            if name:
                services.setdefault(
                    (namespace, name),
                    {
                        "resource": f"{namespace}/service/{name}",
                        "name": name,
                        "namespace": namespace,
                        "selector": {},
                        "ports": [],
                        "discovered": target,
                    },
                )
    edges: dict[tuple[str, str], dict[str, Any]] = {}
    unresolved: list[str] = []
    for workload in iter_workloads(docs):
        spec = workload["pod_spec"]
        texts: list[str] = []
        for container in workload["containers"]:
            container_spec = container["spec"]
            for env in _list(container_spec.get("env")):
                if isinstance(env, Mapping):
                    if isinstance(env.get("value"), str):
                        texts.append(env["value"])
                    value_from = env.get("valueFrom")
                    if isinstance(value_from, Mapping):
                        for ref in ("configMapKeyRef", "secretKeyRef"):
                            source = value_from.get(ref)
                            if isinstance(source, Mapping) and source.get("name"):
                                texts.append(str(source["name"]))
            texts.extend(str(item) for item in _list(container_spec.get("args")))
            texts.extend(str(item) for item in _list(container_spec.get("command")))
        for env in _list(spec.get("env")):
            if isinstance(env, Mapping) and isinstance(env.get("value"), str):
                texts.append(env["value"])
        source = workload["label"]
        template_meta = _dig(workload, "pod_spec", "metadata", "labels")
        template_meta = template_meta if isinstance(template_meta, Mapping) else {}
        for service in services.values():
            evidence: list[dict[str, str]] = []
            for text in texts:
                if _service_evidence(text, service["name"]) or (
                    service["name"] in text and ".svc" in text
                ):
                    evidence.append({"field": "env/args", "value": text[:200]})
            selector = service["selector"]
            if selector and all(
                str(template_meta.get(key)) == str(value) for key, value in selector.items()
            ):
                evidence.append({"field": "selector", "value": str(selector)})
            if evidence:
                key = (source, service["resource"])
                if key in edges:
                    edges[key]["evidence"].extend(evidence)
                else:
                    edges[key] = {
                        "source": source,
                        "target": service["resource"],
                        "kind": "Service",
                        "evidence": evidence,
                    }
        for text in texts:
            if ".svc" in text:
                candidate = text.split(".", 1)[0]
                if candidate and not any(
                    service["name"] == candidate for service in services.values()
                ):
                    unresolved.append(candidate)
    edge_list = [edges[key] for key in sorted(edges)]
    findings = [
        _finding("low", "desconhecido", f"dependência não inventariada: {name}")
        for name in sorted(set(unresolved))
    ]
    return {
        "services": [services[key] for key in sorted(services)],
        "edges": edge_list,
        "unresolved": sorted(set(unresolved)),
        "findings": findings,
        "counts": {
            "services": len(services),
            "workloads": len(iter_workloads(docs)),
            "edges": len(edge_list),
            "unresolved": len(set(unresolved)),
        },
    }


def _timed_series(metrics: Any) -> dict[str, list[tuple[Any, float | None, float | None]]]:
    result: dict[str, list[tuple[Any, float | None, float | None]]] = defaultdict(list)
    if isinstance(metrics, Mapping):
        prom = _dig(metrics, "data", "result")
        if isinstance(prom, list):
            for series in prom:
                if not isinstance(series, Mapping):
                    continue
                labels = series.get("metric")
                labels = labels if isinstance(labels, Mapping) else {}
                name = str(labels.get("__name__") or labels.get("metric") or "")
                field = "memory" if "memory" in name else "cpu" if "cpu" in name else ""
                key = str(labels.get("pod") or labels.get("resource") or labels.get("container") or "")
                for sample in _list(series.get("values")):
                    if not isinstance(sample, (list, tuple)) or len(sample) < 2:
                        continue
                    moment = _parse_time(sample[0])
                    if moment is None:
                        continue
                    cpu = _cpu_millicores(sample[1]) if field == "cpu" else None
                    memory = _memory_bytes(sample[1]) if field == "memory" else None
                    result[key].append((moment, cpu, memory))
        else:
            for key, values in metrics.items():
                for sample in _list(values) if not isinstance(values, Mapping) else [values]:
                    if not isinstance(sample, Mapping):
                        continue
                    moment = _parse_time(sample.get("timestamp") or sample.get("time"))
                    if moment is None:
                        continue
                    cpu = _cpu_millicores(
                        sample.get("cpu", sample.get("cpu_usage", sample.get("cpu_usage_millicores")))
                    )
                    memory = _memory_bytes(
                        sample.get("memory", sample.get("memory_usage", sample.get("memory_usage_bytes")))
                    )
                    result[str(key)].append((moment, cpu, memory))
    elif isinstance(metrics, list):
        for series in metrics:
            if not isinstance(series, Mapping):
                continue
            key = str(series.get("resource") or series.get("pod") or series.get("name") or "")
            values = series.get("samples", series.get("values", []))
            for sample in _list(values):
                if not isinstance(sample, Mapping):
                    continue
                moment = _parse_time(sample.get("timestamp") or sample.get("time"))
                if moment is None:
                    continue
                result[key].append(
                    (
                        moment,
                        _cpu_millicores(sample.get("cpu")),
                        _memory_bytes(sample.get("memory")),
                    )
                )
    else:
        raise ValidationError("métricas devem ser mapping ou lista exportada")
    return {key: sorted(value, key=lambda sample: sample[0]) for key, value in result.items()}


def correlate_metrics_events(metrics: Any, events: Any, window_minutes: int = 15) -> dict[str, Any]:
    """G-0498: correlacionar saturação de métricas com eventos de mudança.

    Para cada evento, compara o pico dentro da janela (padrão: 15 minutos)
    com a linha de base imediatamente anterior. Nenhuma métrica é coletada
    em tempo de execução.
    """
    from datetime import timedelta

    series = _timed_series(metrics)
    correlations: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    window = timedelta(minutes=max(1, int(window_minutes)))
    for event in _log_entries(events):
        moment = _parse_time(event.get("timestamp") or event.get("time") or event.get("ts"))
        resource = str(
            event.get("resource")
            or event.get("pod")
            or event.get("name")
            or _dig(event, "involvedObject", "name")
            or ""
        )
        samples = series.get(resource, [])
        if moment is None or not samples:
            correlations.append(
                {
                    "event": {key: _as_text(value) for key, value in event.items()},
                    "resource": resource,
                    "samples": 0,
                    "correlated": False,
                }
            )
            continue
        inside = [
            sample
            for sample in samples
            if moment - window <= sample[0] <= moment + window
        ]
        before = [sample for sample in samples if moment - window * 4 <= sample[0] < moment - window]
        def peak(rows: list[Any], position: int) -> float | None:
            values = [row[position] for row in rows if isinstance(row[position], (int, float))]
            return max(values) if values else None

        def trough(rows: list[Any], position: int) -> float | None:
            values = [row[position] for row in rows if isinstance(row[position], (int, float))]
            return min(values) if values else None

        cpu_peak, cpu_base = peak(inside, 1), peak(before, 1)
        mem_peak, mem_base = peak(inside, 2), peak(before, 2)
        if cpu_base is None:
            cpu_base = trough(inside, 1)
        if mem_base is None:
            mem_base = trough(inside, 2)
        cpu_ratio = (
            round(cpu_peak / cpu_base, 3)
            if cpu_peak is not None and cpu_base not in (None, 0)
            else None
        )
        memory_ratio = (
            round(mem_peak / mem_base, 3)
            if mem_peak is not None and mem_base not in (None, 0)
            else None
        )
        correlated = any(
            value is not None and value >= 1.5
            for value in (cpu_ratio, memory_ratio)
        )
        item = {
            "event": {key: _as_text(value) for key, value in event.items()},
            "resource": resource,
            "samples": len(inside),
            "baseline_samples": len(before),
            "cpu_peak_millicores": cpu_peak,
            "cpu_baseline_millicores": cpu_base,
            "cpu_ratio": cpu_ratio,
            "memory_peak_bytes": mem_peak,
            "memory_baseline_bytes": mem_base,
            "memory_ratio": memory_ratio,
            "correlated": correlated,
        }
        correlations.append(item)
        if correlated:
            findings.append(
                _finding(
                    "high",
                    resource or "cluster",
                    "pico de métrica após evento de mudança",
                    cpu_ratio=cpu_ratio,
                    memory_ratio=memory_ratio,
                )
            )
    return {
        "correlations": correlations,
        "findings": findings,
        "counts": {
            "events": len(correlations),
            "correlated": sum(1 for item in correlations if item.get("correlated")),
            "findings": len(findings),
        },
    }


def collection_checklist(data: Any) -> dict[str, Any]:
    """G-0499: gerar checklist de coleta Kubernetes a partir do export.

    Os itens obrigatórios do catálogo — namespaces, audit logs e versões de
    API — são sempre avaliados. Itens complementares (RBAC, NetworkPolicy,
    CRDs, métricas, Helm, segredos) aparecem quando há informação no export.
    """
    if not isinstance(data, Mapping):
        raise ValidationError("exportação de coleta deve ser um mapping")
    manifests_raw = data.get("manifests", data.get("objects", []))
    try:
        docs = parse_manifests(manifests_raw) if manifests_raw else []
    except ValidationError:
        docs = []
    kinds = {str(doc.get("kind") or "") for doc in docs if isinstance(doc, Mapping)}
    api_versions = set()
    for doc in docs:
        if isinstance(doc, Mapping) and doc.get("apiVersion"):
            api_versions.add(str(doc["apiVersion"]))
    for key in ("api_versions", "apiVersions", "api_resources"):
        if isinstance(data.get(key), (list, tuple)):
            api_versions.update(str(item) for item in data[key])
    namespace_list = data.get("namespaces", data.get("namespace_list"))
    namespaces = (
        {str(item) for item in namespace_list}
        if isinstance(namespace_list, (list, tuple))
        else set()
    )
    namespaces.update(
        _name(doc)
        for doc in docs
        if isinstance(doc, Mapping) and str(doc.get("kind") or "") == "Namespace"
    )
    audit = data.get("audit_logs", data.get("auditLog", data.get("audit_events")))
    audit_count = len(audit) if isinstance(audit, (list, tuple, Mapping)) else 0
    checks: list[tuple[str, str, bool, str, str]] = [
        (
            "namespaces",
            "Inventário de namespaces exportado",
            bool(namespaces),
            f"{len(namespaces)} namespace(s) declarado(s)",
            "Exporte `kubectl get namespaces -o yaml` ou equivalente.",
        ),
        (
            "audit_logs",
            "Audit logs exportados",
            audit_count > 0,
            f"{audit_count} registro(s) de auditoria",
            "Exporte os eventos de auditoria com verb, resource e namespace.",
        ),
        (
            "api_versions",
            "Versões de API inventariadas",
            bool(api_versions),
            f"{len(api_versions)} apiVersion(s) observada(s)",
            "Exporte `kubectl api-resources` e `kubectl api-versions`.",
        ),
        (
            "workloads",
            "Manifests de workloads presentes",
            bool(kinds & {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}),
            "tipos: " + (", ".join(sorted(kinds)) or "nenhum"),
            "Exporte os manifests dos workloads e seus pods.",
        ),
        (
            "rbac",
            "RBAC exportado",
            bool(
                kinds & {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"}
            )
            or isinstance(data.get("rbac"), (list, Mapping)),
            "objetos RBAC presentes" if kinds else "sem RBAC",
            "Exporte Roles, ClusterRoles e bindings para revisão.",
        ),
        (
            "network_policies",
            "NetworkPolicies exportadas",
            "NetworkPolicy" in kinds,
            "NetworkPolicy presente" if "NetworkPolicy" in kinds else "ausente",
            "Exporte policies para identificar namespaces sem cobertura.",
        ),
        (
            "events",
            "Eventos do cluster exportados",
            "Event" in kinds or isinstance(data.get("events"), (list, Mapping)),
            "eventos presentes" if "Event" in kinds else "ausentes",
            "Exporte eventos para correlacionar mudanças e saturação.",
        ),
        (
            "crds",
            "CRDs exportados",
            "CustomResourceDefinition" in kinds,
            "CRDs presentes" if "CustomResourceDefinition" in kinds else "ausentes",
            "Exporte CRDs para catalogar versões servidas e armazenadas.",
        ),
        (
            "metrics",
            "Métricas históricas exportadas",
            isinstance(data.get("metrics"), (list, Mapping)),
            "métricas presentes" if data.get("metrics") is not None else "ausentes",
            "Exporte séries de CPU/memória para comparar com requests/limits.",
        ),
        (
            "secrets_metadata",
            "Metadados de Secrets (sem valores)",
            isinstance(data.get("secrets_metadata"), (list, Mapping)) or "Secret" in kinds,
            "metadados presentes" if ("Secret" in kinds or data.get("secrets_metadata")) else "ausentes",
            "Exporte apenas metadata e chaves de Secrets, nunca os valores.",
        ),
    ]
    items = [
        {
            "id": identifier,
            "title": title,
            "status": "present" if present else "missing",
            "detail": detail,
            "recommendation": recommendation,
        }
        for identifier, title, present, detail, recommendation in checks
    ]
    findings = [
        _finding("medium", "coleta", item["title"], recommendation=item["recommendation"])
        for item in items
        if item["id"] in ("namespaces", "audit_logs", "api_versions")
        and item["status"] == "missing"
    ]
    return {
        "items": items,
        "findings": findings,
        "counts": {
            "items": len(items),
            "present": sum(1 for item in items if item["status"] == "present"),
            "missing": sum(1 for item in items if item["status"] == "missing"),
            "findings": len(findings),
        },
    }



