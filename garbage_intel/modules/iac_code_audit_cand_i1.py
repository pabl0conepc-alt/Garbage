"""Auditoria de IaC e de segredos em repositórios (grupo I, lote I02).

Analisa arquivos exportados pelo operador: estados Terraform/OpenTofu,
templates Bicep/ARM/Packer, compositions Crossplane, Vagrantfiles,
cookbooks Chef, manifests Puppet, states Salt, values Helm, repositórios
exportados (chaves, tokens, URLs de banco, hashes, arquivos .env,
manifests Kubernetes, segredos Base64) e inventários/exports de
cofre (Vault, KeePass, Bitwarden, Docker Swarm, Ansible Vault), além de
importar achados GitGuardian.

Tudo aqui é offline e só biblioteca padrão: os arquivos entram como
estruturas ou texto já fornecidos pelo operador; nenhuma função faz
requisição de rede nem executa conteúdo de entrada. A entrada nunca é
mutada.

Limitação LGPD: este módulo só analisa material fornecido pelo operador.
Não correlaciona pessoas, não busca dados pessoais e não faz doxxing.
Valores de segredos, senhas, chaves e tokens nunca são devolvidos: no
máximo o tipo, a localização, a idade/escopo/entropia e o hash SHA-256
do valor.
"""

from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import io
import json
import math
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Iterable

from ..errors import ValidationError

__all__ = [
    "audit_terraform_state",
    "audit_terraform_lock",
    "audit_bicep_templates",
    "audit_arm_templates",
    "audit_crossplane_compositions",
    "audit_opentofu_state",
    "audit_packer_templates",
    "audit_vagrantfiles",
    "audit_chef_cookbooks",
    "audit_puppet_manifests",
    "audit_salt_states",
    "audit_helm_values",
    "import_gitguardian_results",
    "audit_aws_keys_in_repo",
    "audit_private_keys_in_repo",
    "audit_jwt_tokens_in_repo",
    "audit_slack_tokens_in_repo",
    "audit_github_tokens_in_repo",
    "audit_database_urls_in_repo",
    "audit_password_hashes_in_repo",
    "audit_env_files",
    "audit_kubernetes_secret_manifests",
    "audit_vault_exports",
    "audit_keepass_exports",
    "audit_bitwarden_exports",
    "audit_secret_age",
    "audit_secret_scope",
    "audit_secret_entropy",
    "audit_base64_secrets",
    "audit_docker_secrets",
    "audit_terraform_variables",
    "audit_ansible_vault_usage",
]

_MAX_INPUT_BYTES = 32 * 1024 * 1024
_MAX_FINDINGS = 100_000
_MAX_TEXT = 4096

# Nomes de atributos/chaves que indicam dado sensível.
_SENSITIVE_NAMES = (
    "password", "passwd", "pwd", "senha", "secret", "token", "api_key",
    "apikey", "access_key", "secret_key", "private_key", "client_secret",
    "auth", "credential", "connection_string", "connectionstring",
)
_SENSITIVE_RE = re.compile(
    r"(?i)(password|passwd|pwd|senha|secret|token|api[_-]?key|access[_-]?key"
    r"|private[_-]?key|client[_-]?secret|credential)"
)


def _clean(text: Any, limit: int = _MAX_TEXT) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(text or ""))[:limit]


def _to_int(value: Any) -> int | None:
    """Inteiro de ``value`` ou None quando não for número."""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _as_text(data: Any) -> str:
    """Entrada de texto/bytes como str, com limite de tamanho."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        raw = bytes(data)
        if len(raw) > _MAX_INPUT_BYTES:
            raise ValidationError("entrada maior que o limite de 32 MiB")
        return raw.decode("utf-8", "replace")
    if isinstance(data, str):
        if len(data.encode("utf-8", "replace")) > _MAX_INPUT_BYTES:
            raise ValidationError("entrada maior que o limite de 32 MiB")
        return data
    raise ValidationError("entrada deve ser texto, bytes ou estrutura JSON")


def _load_json(data: Any) -> Any:
    """JSON aceito como dict/list, texto JSON ou bytes JSON."""
    if isinstance(data, (dict, list)):
        return data
    text = _as_text(data)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"JSON inválido: {exc}") from exc


def _hash_secret(value: Any) -> str:
    """Hash SHA-256 de um valor sensível (o valor nunca é devolvido)."""
    if value is None:
        return ""
    return hashlib.sha256(str(value).encode("utf-8", "replace")).hexdigest()


def _finding(
    tool: str,
    rule_id: Any,
    severity: Any,
    title: Any,
    message: Any = "",
    *,
    resource: Any = "",
    file: Any = "",
    line: Any = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Um achado normalizado, com as chaves sempre presentes."""
    out: dict[str, Any] = {
        "tool": tool,
        "rule_id": _clean(rule_id, 200),
        "severity": str(severity) if severity in ("critical", "high", "medium", "low", "info", "unknown") else "unknown",
        "title": _clean(title, 500),
        "message": _clean(message),
        "resource": _clean(resource, 500),
        "file": _clean(file, 1000),
        "line": _to_int(line),
    }
    if extra:
        out["extra"] = extra
    return out


def _summarize(tool: str, findings: list[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    """Envelope padrão: total, contagem por severidade e achados."""
    counts = Counter(item["severity"] for item in findings)
    out: dict[str, Any] = {
        "tool": tool,
        "total": len(findings),
        "by_severity": {
            label: counts.get(label, 0)
            for label in ("critical", "high", "medium", "low", "info", "unknown")
        },
        "findings": findings,
    }
    out.update(extra)
    return out


def _repo_files(source: Any) -> list[tuple[str, str]]:
    """Normaliza um repositório exportado para [(caminho, texto)].

    Aceita dict ``{caminho: conteúdo}``, lista de dicts com ``path`` e
    ``content``/``text``, lista de tuplas ``(caminho, conteúdo)`` ou um
    único texto (um arquivo sem nome).
    """
    files: list[tuple[str, str]] = []
    if isinstance(source, dict):
        for path, content in source.items():
            files.append((str(path), _content_text(content)))
    elif isinstance(source, (list, tuple)):
        for item in source:
            if isinstance(item, dict):
                path = item.get("path") or item.get("file") or item.get("name") or ""
                content = item.get("content", item.get("text", ""))
                files.append((str(path), _content_text(content)))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                files.append((str(item[0]), _content_text(item[1])))
            else:
                raise ValidationError("item de repositório deve ser dict ou tupla (caminho, conteúdo)")
    elif isinstance(source, (str, bytes, bytearray)):
        files.append(("", _as_text(source)))
    else:
        raise ValidationError("repositório deve ser dict, lista ou texto")
    if len(files) > 100_000:
        raise ValidationError("mais de 100000 arquivos no repositório")
    return files


def _content_text(content: Any) -> str:
    """Conteúdo de arquivo (str/bytes/None) como texto."""
    if content is None:
        return ""
    if isinstance(content, (bytes, bytearray, memoryview)):
        return bytes(content).decode("utf-8", "replace")
    return str(content)


def _is_sensitive_name(name: Any) -> bool:
    """Se um nome de atributo/chave indica dado sensível."""
    text = str(name or "").lower().replace("-", "_")
    return any(token in text for token in _SENSITIVE_NAMES)


def _parse_date(value: Any) -> datetime | None:
    """Data ISO 8601 (com ou sem fuso) como datetime, ou None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _entropy_bits(text: str) -> float:
    """Entropia de Shannon (bits por caractere) de ``text``."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _scan_patterns(
    source: Any,
    tool: str,
    patterns: tuple[tuple[str, str, str], ...],
) -> dict[str, Any]:
    """Varre um repositório com regexes (kind, padrão, severidade).

    Devolve achados com arquivo, linha e hash do valor — o valor nunca
    é devolvido, e a linha é devolvida com o trecho casado redigido.
    """
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            for kind, pattern, severity in patterns:
                for match in re.finditer(pattern, line):
                    value = match.group(1) if match.lastindex else match.group(0)
                    key = (path, kind, _hash_secret(value))
                    if key in seen:
                        continue
                    seen.add(key)
                    redacted = line[: match.start()] + "***" + line[match.end():]
                    findings.append(_finding(
                        tool, kind, severity,
                        f"{kind} em {path or 'arquivo'}:{lineno}",
                        f"linha redigida: {_clean(redacted.strip(), 300)}",
                        file=path,
                        line=lineno,
                        extra={"secret_type": kind,
                               "secret_hash": _hash_secret(value)},
                    ))
    return _summarize(tool, findings, files_scanned=len(_repo_files(source)))


def _walk_sensitive(obj: Any, path: str, findings: list[dict[str, Any]],
                    tool: str, rule: str, severity: str,
                    *, skip_values: bool = False) -> None:
    """Percorre dicts/listas e registra atributos de nome sensível com valor literal."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            child = f"{path}.{key}" if path else str(key)
            if _is_sensitive_name(key) and isinstance(value, str) and value.strip():
                findings.append(_finding(
                    tool, rule, severity,
                    f"valor sensível em {child}",
                    "valor omitido por segurança; só o hash é registrado",
                    resource=child,
                    extra={"attribute": _clean(key, 200),
                           "value_hash": _hash_secret(value),
                           "path": _clean(child, 500)},
                ))
            elif isinstance(value, (dict, list)):
                _walk_sensitive(value, child, findings, tool, rule, severity)
    elif isinstance(obj, list):
        for index, value in enumerate(obj):
            _walk_sensitive(value, f"{path}[{index}]", findings, tool, rule, severity)


# ---------------------------------------------------------------------------
# IaC: Terraform / OpenTofu


def audit_terraform_state(data: Any) -> dict[str, Any]:
    """Detecta segredos em texto claro em arquivos de estado Terraform.

    Aceita o tfstate exportado (dict, texto ou bytes JSON). Percorre
    ``resources[].instances[].attributes`` e ``outputs`` e sinaliza
    atributos de nome sensível com valor literal. Só o hash do valor é
    registrado, nunca o valor.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("estado Terraform deve ser um objeto JSON")
    findings: list[dict[str, Any]] = []
    for resource in parsed.get("resources") or []:
        if not isinstance(resource, dict):
            continue
        address = ".".join(part for part in (resource.get("type"), resource.get("name")) if part)
        for instance in resource.get("instances") or []:
            if not isinstance(instance, dict):
                continue
            attributes = instance.get("attributes") if isinstance(instance.get("attributes"), dict) else {}
            before: list[dict[str, Any]] = []
            _walk_sensitive(attributes, address, before, "terraform-state",
                            "plaintext_secret", "high")
            findings.extend(before)
    for name, output in (parsed.get("outputs") or {}).items():
        if not isinstance(output, dict):
            continue
        value = output.get("value")
        if output.get("sensitive") is not True and _is_sensitive_name(name) and isinstance(value, str) and value.strip():
            findings.append(_finding(
                "terraform-state", "sensitive_output", "medium",
                f"output {name} expõe valor sensível sem marcação sensitive",
                "valor omitido por segurança; só o hash é registrado",
                resource=str(name),
                extra={"value_hash": _hash_secret(value)},
            ))
    return _summarize("terraform-state", findings,
                      terraform_version=_clean(parsed.get("terraform_version"), 50),
                      serial=_to_int(parsed.get("serial")))


def audit_terraform_lock(data: Any) -> dict[str, Any]:
    """Sinaliza lockfiles Terraform sem hashes de provider.

    Aceita o texto de um ``.terraform.lock.hcl``. Cada bloco
    ``provider`` sem ``hashes = [...]`` vira um achado, pois sem hashes
    o lock não garante a integridade do provider baixado.
    """
    text = _as_text(data)
    findings: list[dict[str, Any]] = []
    provider_re = re.compile(r'provider\s+"([^"]+)"\s*\{(.*?)\n\}', re.DOTALL)
    for match in provider_re.finditer(text):
        name, body = match.group(1), match.group(2)
        line_no = text.count("\n", 0, match.start()) + 1
        if "hashes" not in body:
            findings.append(_finding(
                "terraform-lock", "missing_provider_hashes", "medium",
                f"provider {name} sem hashes no lockfile",
                "bloco provider sem a lista 'hashes'; a integridade do download não é verificada",
                resource=name,
                line=line_no,
            ))
        else:
            hashes = re.search(r"hashes\s*=\s*\[(.*?)\]", body, re.DOTALL)
            if hashes and not re.search(r'"h1:[^"]+"', hashes.group(1)):
                findings.append(_finding(
                    "terraform-lock", "missing_h1_hash", "low",
                    f"provider {name} sem hash h1 no lockfile",
                    "lista de hashes sem entrada 'h1:'; prefira hashes h1",
                    resource=name,
                    line=line_no,
                ))
    return _summarize("terraform-lock", findings,
                      providers_checked=len(provider_re.findall(text)))


def audit_bicep_templates(source: Any) -> dict[str, Any]:
    """Detecta templates Bicep com saídas sensíveis.

    Aceita texto Bicep (ou repositório exportado). Sinaliza ``output``
    que expõe valor sensível ou resultado de ``listKeys``/``list*`` e
    parâmetros sensíveis sem o decorador ``@secure()``.
    """
    findings: list[dict[str, Any]] = []
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            output = re.match(r"output\s+(\w+)\s+\w+\s*=\s*(.+)$", stripped)
            if output and (_is_sensitive_name(output.group(1))
                          or re.search(r"(?i)list\w+\s*\(", output.group(2))):
                findings.append(_finding(
                    "bicep", "sensitive_output", "high",
                    f"output {output.group(1)} expõe valor sensível",
                    "a saída pode vazar segredo no histórico de deployment",
                    file=path, line=lineno,
                    extra={"output": _clean(output.group(1), 200)},
                ))
            param = re.match(r"param\s+(\w+)\s+\w+", stripped)
            if param and _is_sensitive_name(param.group(1)):
                start = max(0, lineno - 3)
                context = "\n".join(content.splitlines()[start:lineno])
                if "@secure()" not in context:
                    findings.append(_finding(
                        "bicep", "unsecured_param", "medium",
                        f"parâmetro {param.group(1)} sem @secure()",
                        "parâmetro sensível sem o decorador @secure() fica visível em logs",
                        file=path, line=lineno,
                        extra={"param": _clean(param.group(1), 200)},
                    ))
    return _summarize("bicep", findings)


def audit_arm_templates(data: Any) -> dict[str, Any]:
    """Sinaliza templates ARM com segredos em parâmetros.

    Aceita o JSON de um template ARM exportado. Sinaliza parâmetros com
    ``defaultValue`` literal em nome sensível, parâmetros sensíveis sem
    ``"type": "secureString"``/``"secureObject"`` e outputs que usam
    funções ``list*``.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("template ARM deve ser um objeto JSON")
    findings: list[dict[str, Any]] = []
    parameters = parsed.get("parameters") if isinstance(parsed.get("parameters"), dict) else {}
    for name, definition in parameters.items():
        if not isinstance(definition, dict):
            continue
        ptype = str(definition.get("type") or "").lower()
        default = definition.get("defaultValue")
        if _is_sensitive_name(name) and isinstance(default, str) and default.strip():
            findings.append(_finding(
                "arm-template", "secret_default_value", "high",
                f"parâmetro {name} com valor padrão em texto claro",
                "valor omitido por segurança; só o hash é registrado",
                resource=str(name),
                extra={"value_hash": _hash_secret(default),
                       "type": _clean(definition.get("type"), 100)},
            ))
        elif _is_sensitive_name(name) and ptype not in ("securestring", "secureobject"):
            findings.append(_finding(
                "arm-template", "unsecured_param_type", "medium",
                f"parâmetro {name} não é secureString/secureObject",
                "parâmetro sensível declarado como tipo comum fica visível",
                resource=str(name),
                extra={"type": _clean(definition.get("type"), 100)},
            ))
    outputs = parsed.get("outputs") if isinstance(parsed.get("outputs"), dict) else {}
    for name, definition in outputs.items():
        if not isinstance(definition, dict):
            continue
        value = definition.get("value")
        if isinstance(value, str) and re.search(r"(?i)list\w+\s*\(", value):
            findings.append(_finding(
                "arm-template", "list_function_output", "high",
                f"output {name} usa função list* e pode expor segredo",
                "outputs com listKeys/list* vazam credenciais no deployment",
                resource=str(name),
            ))
    return _summarize("arm-template", findings)


def audit_crossplane_compositions(source: Any) -> dict[str, Any]:
    """Detecta compositions Crossplane com credenciais embutidas.

    Aceita manifests YAML exportados (texto ou repositório). Sinaliza
    chaves sensíveis com valor literal em ``connectionDetails``,
    ``patches`` e demais campos, e ``data`` Base64 de Secret embutido.
    O valor nunca é devolvido, só o hash.
    """
    findings: list[dict[str, Any]] = []
    for path, content in _repo_files(source):
        in_secret = False
        for lineno, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            if re.match(r"(?i)kind:\s*Secret\b", stripped):
                in_secret = True
            match = re.match(r"(?i)([\w.\-/]+)\s*:\s*(.+)$", stripped)
            if not match:
                continue
            key, value = match.group(1), match.group(2).strip().strip("'\"")
            if not _is_sensitive_name(key) or not value or value.startswith(("{{", "$", "!", "[")):
                continue
            findings.append(_finding(
                "crossplane", "embedded_credential", "high",
                f"credencial embutida na chave {key}",
                "valor omitido por segurança; só o hash é registrado",
                file=path, line=lineno,
                extra={"key": _clean(key, 200), "value_hash": _hash_secret(value),
                       "in_secret_manifest": in_secret},
            ))
    return _summarize("crossplane", findings)


def audit_opentofu_state(data: Any, managed: Any = None) -> dict[str, Any]:
    """Sinaliza recursos órfãos em estado OpenTofu exportado.

    Aceita o estado (dict, texto ou bytes JSON) e, opcionalmente, a
    lista de endereços gerenciados pela configuração (``managed``).
    Recursos presentes no estado e ausentes em ``managed`` são órfãos.
    Sem ``managed``, sinaliza instâncias ``deposed`` ou ``tainted``.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("estado OpenTofu deve ser um objeto JSON")
    managed_set: set[str] | None = None
    if managed is not None:
        if isinstance(managed, (list, tuple, set)):
            managed_set = {str(item) for item in managed}
        else:
            raise ValidationError("managed deve ser lista de endereços")
    findings: list[dict[str, Any]] = []
    total = 0
    for resource in parsed.get("resources") or []:
        if not isinstance(resource, dict):
            continue
        total += 1
        address = ".".join(part for part in (resource.get("module"), resource.get("type"), resource.get("name")) if part)
        instances = resource.get("instances") or []
        if managed_set is not None and address not in managed_set:
            findings.append(_finding(
                "opentofu-state", "orphan_resource", "medium",
                f"recurso órfão no estado: {address}",
                "presente no estado e ausente na configuração gerenciada",
                resource=address,
            ))
            continue
        for instance in instances:
            if not isinstance(instance, dict):
                continue
            status = instance.get("status")
            if status in ("tainted", "deposed"):
                findings.append(_finding(
                    "opentofu-state", f"{status}_instance", "medium",
                    f"instância {status} em {address}",
                    f"instância {status} pode indicar recurso fora do controle da configuração",
                    resource=address,
                ))
    return _summarize("opentofu-state", findings, resources_checked=total)


def audit_packer_templates(source: Any) -> dict[str, Any]:
    """Detecta templates Packer com credenciais embutidas.

    Aceita texto HCL/JSON de templates Packer (ou repositório). Sinaliza
    variáveis sensíveis com ``default`` literal, variáveis sensíveis sem
    ``sensitive = true`` e provisioners com senha literal. Valores nunca
    são devolvidos, só o hash.
    """
    findings: list[dict[str, Any]] = []
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            var = re.match(r'''(?i)variable\s+"([^"]+)"''', stripped)
            if var and _is_sensitive_name(var.group(1)):
                window = "\n".join(content.splitlines()[lineno - 1:lineno + 6])
                default = re.search(r'''(?i)default\s*=\s*"([^"]+)"''', window)
                if default and default.group(1):
                    findings.append(_finding(
                        "packer", "secret_default_value", "high",
                        f"variável {var.group(1)} com default em texto claro",
                        "valor omitido por segurança; só o hash é registrado",
                        file=path, line=lineno,
                        extra={"variable": _clean(var.group(1), 200),
                               "value_hash": _hash_secret(default.group(1))},
                    ))
                elif "sensitive" not in window.lower():
                    findings.append(_finding(
                        "packer", "unmarked_sensitive_variable", "medium",
                        f"variável {var.group(1)} sem sensitive = true",
                        "variável sensível sem marcação pode vazar em logs",
                        file=path, line=lineno,
                        extra={"variable": _clean(var.group(1), 200)},
                    ))
            if _SENSITIVE_RE.search(stripped) and re.search(r'''(?i)=\s*"[^"$][^"]{3,}"''', stripped):
                value = re.search(r'''(?i)=\s*"([^"]+)"''', stripped)
                if value and not value.group(1).startswith(("{{", "${")):
                    findings.append(_finding(
                        "packer", "literal_credential", "high",
                        "credencial literal em template Packer",
                        "valor omitido por segurança; só o hash é registrado",
                        file=path, line=lineno,
                        extra={"value_hash": _hash_secret(value.group(1))},
                    ))
    return _summarize("packer", findings)


def audit_vagrantfiles(source: Any, trusted_boxes: Any = None) -> dict[str, Any]:
    """Sinaliza Vagrantfiles com box não verificada.

    Aceita Vagrantfiles exportados (texto ou repositório) e, opcionalmente,
    a lista de boxes confiáveis (``trusted_boxes``). Sinaliza ``box_url``
    em HTTP, ``box_download_insecure = true``, box sem versão fixada e
    box fora da lista de confiáveis (quando fornecida).
    """
    trusted: set[str] = set()
    if trusted_boxes is not None:
        if isinstance(trusted_boxes, (list, tuple, set)):
            trusted = {str(item) for item in trusted_boxes}
        else:
            raise ValidationError("trusted_boxes deve ser lista de nomes")
    findings: list[dict[str, Any]] = []
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            box = re.search(r'''(?i)config\.vm\.box\s*=\s*["']([^"']+)["']''', stripped)
            if box:
                name = box.group(1)
                window = "\n".join(content.splitlines()[lineno - 1:lineno + 5])
                if trusted and name not in trusted:
                    findings.append(_finding(
                        "vagrantfile", "untrusted_box", "medium",
                        f"box {name} fora da lista de confiáveis",
                        "box sem verificação na lista do operador",
                        file=path, line=lineno,
                        extra={"box": _clean(name, 300)},
                    ))
                if "box_version" not in window:
                    findings.append(_finding(
                        "vagrantfile", "unpinned_box_version", "low",
                        f"box {name} sem versão fixada",
                        "sem box_version, a box pode mudar entre provisionamentos",
                        file=path, line=lineno,
                        extra={"box": _clean(name, 300)},
                    ))
            url = re.search(r'''(?i)box_url\s*=\s*["'](http://[^"']+)["']''', stripped)
            if url:
                findings.append(_finding(
                    "vagrantfile", "insecure_box_url", "high",
                    "box_url em HTTP sem TLS",
                    "download da box sem criptografia permite adulteração",
                    file=path, line=lineno,
                    extra={"url_host": _clean(re.sub(r"^https?://", "", url.group(1)).split("/")[0], 300)},
                ))
            if re.search(r"(?i)box_download_insecure\s*=\s*true", stripped):
                findings.append(_finding(
                    "vagrantfile", "insecure_download", "high",
                    "box_download_insecure = true",
                    "download inseguro da box desativa a verificação TLS",
                    file=path, line=lineno,
                ))
    return _summarize("vagrantfile", findings)


def audit_chef_cookbooks(source: Any) -> dict[str, Any]:
    """Detecta cookbooks Chef com segredos em atributos.

    Aceita cookbooks exportados (texto ou repositório). Sinaliza
    atribuições de chaves sensíveis com valor literal em atributos
    (``default[...]``/``node[...]``) e em receitas. Valores nunca são
    devolvidos, só o hash.
    """
    findings: list[dict[str, Any]] = []
    pattern = re.compile(
        r"""(?i)(?:default|node|override|force_default|normal)\s*\[['"]([^'"]+)['"]\](?:\s*\[['"]([^'"]+)['"]\])*\s*=\s*['"]([^'"]+)['"]"""
    )
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            for match in pattern.finditer(line):
                keys = [match.group(1)] + [g for g in (match.group(2),) if g]
                value = match.group(3)
                if any(_is_sensitive_name(key) for key in keys) and value:
                    findings.append(_finding(
                        "chef", "secret_in_attribute", "high",
                        f"segredo em atributo Chef: {'.'.join(keys)}",
                        "valor omitido por segurança; só o hash é registrado",
                        file=path, line=lineno,
                        extra={"attribute": _clean(".".join(keys), 300),
                               "value_hash": _hash_secret(value)},
                    ))
    return _summarize("chef", findings)


def audit_puppet_manifests(source: Any) -> dict[str, Any]:
    """Sinaliza manifests Puppet com senhas em texto claro.

    Aceita manifests exportados (texto ou repositório). Sinaliza
    atribuições ``password => 'literal'`` e chaves sensíveis com valor
    literal em recursos. Valores nunca são devolvidos, só o hash.
    """
    findings: list[dict[str, Any]] = []
    pattern = re.compile(
        r"""(?i)(password|secret|token|api[_-]?key)\s*=>\s*['"]([^'"]+)['"]"""
    )
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            for match in pattern.finditer(line):
                value = match.group(2)
                if value and not value.startswith(("$", "Sensitive(")):
                    findings.append(_finding(
                        "puppet", "plaintext_password", "high",
                        f"senha em texto claro no atributo {match.group(1)}",
                        "valor omitido por segurança; só o hash é registrado; prefira Sensitive() ou Hiera eyaml",
                        file=path, line=lineno,
                        extra={"attribute": _clean(match.group(1), 100),
                               "value_hash": _hash_secret(value)},
                    ))
    return _summarize("puppet", findings)


def audit_salt_states(source: Any) -> dict[str, Any]:
    """Detecta states Salt com pilares sem criptografia.

    Aceita states/pillars exportados (texto ou repositório). Sinaliza
    chaves sensíveis com valor literal em arquivos ``.sls`` sem uso de
    ``gpg``/``pillar.get`` e sem referência a ``!gpg``. Valores nunca
    são devolvidos, só o hash.
    """
    findings: list[dict[str, Any]] = []
    for path, content in _repo_files(source):
        has_gpg = "!gpg" in content or "gpg:" in content
        for lineno, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#") or has_gpg and "!gpg" in line:
                continue
            match = re.match(r"(?i)([\w.\-/]+)\s*:\s*['\"]?([^'\"#\s][^'\"#]*)['\"]?\s*$", stripped)
            if not match:
                continue
            key, value = match.group(1), match.group(2).strip()
            if _is_sensitive_name(key) and value and not value.startswith(("{{", "pillar.get", "$")):
                findings.append(_finding(
                    "salt", "plaintext_pillar_secret", "high",
                    f"segredo em texto claro na chave {key}",
                    "valor omitido por segurança; só o hash é registrado; prefira pillar criptografado com gpg",
                    file=path, line=lineno,
                    extra={"key": _clean(key, 200), "value_hash": _hash_secret(value)},
                ))
    return _summarize("salt", findings)


def audit_helm_values(source: Any) -> dict[str, Any]:
    """Sinaliza values Helm com segredos em texto claro.

    Aceita arquivos ``values.yaml`` exportados (texto ou repositório).
    Sinaliza chaves sensíveis com valor literal. Valores nunca são
    devolvidos, só o hash.
    """
    findings: list[dict[str, Any]] = []
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            match = re.match(r"(?i)([\w.\-/]+)\s*:\s*['\"]?([^'\"#\s][^'\"#]*)['\"]?\s*(?:#.*)?$", stripped)
            if not match:
                continue
            key, value = match.group(1), match.group(2).strip()
            if _is_sensitive_name(key) and value and value.lower() not in ("true", "false", "null", "~", ""):
                findings.append(_finding(
                    "helm-values", "plaintext_secret", "high",
                    f"segredo em texto claro na chave {key}",
                    "valor omitido por segurança; só o hash é registrado; prefira External Secrets ou Sealed Secrets",
                    file=path, line=lineno,
                    extra={"key": _clean(key, 200), "value_hash": _hash_secret(value)},
                ))
    return _summarize("helm-values", findings)


# ---------------------------------------------------------------------------
# Importação GitGuardian e varredura de segredos em repositório


def import_gitguardian_results(data: Any) -> dict[str, Any]:
    """Importa achados GitGuardian e normaliza segredo e repositório.

    Aceita o JSON do GitGuardian (``incidents`` ou lista) como dict,
    texto ou bytes. Cada incidente traz detector, repositório, validade
    e ocorrência. O valor do segredo nunca é devolvido: só o hash, quando
    o export trouxer o valor (o GitGuardian normalmente só traz hash).
    """
    parsed = _load_json(data)
    if isinstance(parsed, dict) and (parsed.get("detector_name") or parsed.get("detector")):
        parsed = [parsed]
    findings = []
    for item in _iter_records(parsed, "incidents", "results"):
        if not isinstance(item, dict):
            continue
        occurrences = item.get("occurrences") if isinstance(item.get("occurrences"), list) else []
        first = occurrences[0] if occurrences and isinstance(occurrences[0], dict) else {}
        secret_value = item.get("secret") or item.get("secret_value")
        findings.append(_finding(
            "gitguardian", item.get("detector_name") or item.get("detector"),
            "high" if item.get("validity") in ("valid", True) else "medium",
            f"segredo {item.get('detector_name') or 'desconhecido'} em {item.get('repository') or ''}",
            _clean(item.get("status") or item.get("message") or ""),
            file=first.get("filepath") or first.get("filename"),
            line=first.get("line") or first.get("line_number"),
            extra={"detector": _clean(item.get("detector_name"), 200),
                   "validity": _clean(item.get("validity"), 50),
                   "status": _clean(item.get("status"), 50),
                   "repository": _clean(item.get("repository"), 300),
                   "secret_hash": _hash_secret(secret_value) if secret_value
                   else _clean(item.get("secret_hash") or item.get("secret_sha"), 200),
                   "occurrences": len(occurrences),
                   "date": _clean(item.get("date") or item.get("created_at"), 100)},
        ))
    return _summarize("gitguardian", findings)


def _iter_records(data: Any, *keys: str) -> Iterable[dict[str, Any]]:
    """Itens dict de uma lista, ignorando itens que não são dict."""
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict):
        items = []
        for key in keys:
            value = data.get(key)
            if isinstance(value, list):
                items = value
                break
    else:
        items = []
    if len(items) > _MAX_FINDINGS:
        raise ValidationError(f"mais de {_MAX_FINDINGS} registros na entrada")
    for item in items:
        if isinstance(item, dict):
            yield item


def audit_aws_keys_in_repo(source: Any) -> dict[str, Any]:
    """Detecta chaves AWS em repositórios exportados.

    Varre o repositório por access keys (``AKIA...``) e secret keys
    (``aws_secret_access_key = ...``). Só o hash do valor é registrado.
    """
    return _scan_patterns(source, "aws-keys", (
        ("aws_access_key", r"AKIA[0-9A-Z]{16}", "high"),
        ("aws_secret_key", r"(?i)aws_secret_access_key['\"\s:=]+([A-Za-z0-9/+=]{40})", "high"),
    ))


def audit_private_keys_in_repo(source: Any) -> dict[str, Any]:
    """Sinaliza chaves privadas em repositórios exportados.

    Varre o repositório por marcadores ``BEGIN ... PRIVATE KEY`` e por
    arquivos de chave (``.pem``/``id_rsa``) com conteúdo de chave. Só a
    presença é registrada, nunca o conteúdo.
    """
    findings = _scan_patterns(source, "private-keys", (
        ("private_key", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "high"),
    ))
    extra_findings: list[dict[str, Any]] = []
    for path, content in _repo_files(source):
        lower = path.lower()
        if (lower.endswith((".pem", ".key", ".p12", ".pfx")) or lower.endswith("id_rsa")
                or lower.endswith("id_ed25519")) and "PRIVATE KEY" in content:
            extra_findings.append(_finding(
                "private-keys", "private_key_file", "high",
                f"arquivo de chave privada commitado: {path}",
                "arquivo com material de chave privada; rotacione a chave",
                file=path,
                extra={"secret_type": "private_key_file"},
            ))
    merged = findings["findings"] + extra_findings
    return _summarize("private-keys", merged, files_scanned=findings.get("files_scanned", 0))


def audit_jwt_tokens_in_repo(source: Any) -> dict[str, Any]:
    """Detecta tokens JWT em repositórios exportados.

    Varre o repositório por tokens JWT (três segmentos Base64URL
    separados por ponto, o primeiro decodificando para JSON com
    ``alg``/``typ``). Só o hash do token é registrado.
    """
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    pattern = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            for match in pattern.finditer(line):
                token = match.group(0)
                key = (path, _hash_secret(token))
                if key in seen:
                    continue
                header = token.split(".")[0]
                try:
                    padded = header + "=" * (-len(header) % 4)
                    decoded = json.loads(base64.urlsafe_b64decode(padded).decode("utf-8", "replace"))
                    if not isinstance(decoded, dict) or "alg" not in decoded:
                        continue
                except (ValueError, binascii.Error, UnicodeDecodeError):
                    continue
                seen.add(key)
                findings.append(_finding(
                    "jwt-tokens", "jwt", "high",
                    f"token JWT em {path or 'arquivo'}:{lineno}",
                    "valor omitido por segurança; só o hash é registrado; rotacione o token",
                    file=path, line=lineno,
                    extra={"secret_type": "jwt", "secret_hash": _hash_secret(token),
                           "alg": _clean(decoded.get("alg"), 50)},
                ))
    return _summarize("jwt-tokens", findings, files_scanned=len(_repo_files(source)))


def audit_slack_tokens_in_repo(source: Any) -> dict[str, Any]:
    """Sinaliza tokens Slack em repositórios exportados.

    Varre o repositório por tokens ``xox[baprs]-...`` e webhooks
    ``hooks.slack.com``. Só o hash do valor é registrado.
    """
    return _scan_patterns(source, "slack-tokens", (
        ("slack_token", r"xox[baprs]-[A-Za-z0-9-]{10,}", "high"),
        ("slack_webhook", r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+", "high"),
    ))


def audit_github_tokens_in_repo(source: Any) -> dict[str, Any]:
    """Detecta tokens GitHub em repositórios exportados.

    Varre o repositório por PATs clássicos (``ghp_...`` e família) e
    fine-grained (``github_pat_...``). Só o hash do valor é registrado.
    """
    return _scan_patterns(source, "github-tokens", (
        ("github_token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}", "high"),
        ("github_pat", r"github_pat_[A-Za-z0-9_]{20,}", "high"),
    ))


def audit_database_urls_in_repo(source: Any) -> dict[str, Any]:
    """Sinaliza URLs de banco com credenciais em repositórios.

    Varre o repositório por URLs ``postgres://``, ``mysql://``,
    ``mongodb://`` e ``redis://`` com usuário e senha. Só o hash é
    registrado; host e esquema são mantidos para triagem.
    """
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    pattern = re.compile(
        r"(?i)(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|mssql)://"
        r"([^\s'\";:@]+):([^\s'\";@]+)@([^\s'\";/:]+)"
    )
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            for match in pattern.finditer(line):
                scheme, user, password, host = match.groups()
                key = (path, _hash_secret(match.group(0)))
                if key in seen:
                    continue
                seen.add(key)
                findings.append(_finding(
                    "database-urls", "database_url_with_credentials", "high",
                    f"URL de banco com credenciais em {path or 'arquivo'}:{lineno}",
                    "senha omitida por segurança; só o hash é registrado",
                    file=path, line=lineno,
                    extra={"scheme": scheme.lower(), "host": _clean(host, 300),
                           "user": _clean(user, 100),
                           "secret_hash": _hash_secret(match.group(0))},
                ))
    return _summarize("database-urls", findings, files_scanned=len(_repo_files(source)))


def audit_password_hashes_in_repo(source: Any) -> dict[str, Any]:
    """Detecta hashes de senha em repositórios exportados.

    Varre o repositório por hashes bcrypt (``$2a$``/``$2b$``/``$2y$``),
    Argon2 (``$argon2``), scrypt (``$scrypt$``), SHA-512 crypt
    (``$6$``) e MD5 crypt (``$1$``). Só o hash do valor é registrado
    (hash do hash), nunca o hash em si.
    """
    return _scan_patterns(source, "password-hashes", (
        ("bcrypt_hash", r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}", "medium"),
        ("argon2_hash", r"\$argon2(?:i|d|id)\$[^ \t'\";]{16,}", "medium"),
        ("scrypt_hash", r"\$scrypt\$[^ \t'\";]{16,}", "medium"),
        ("sha512_crypt", r"\$6\$[./A-Za-z0-9]{8,}\$[./A-Za-z0-9]{86}", "medium"),
        ("md5_crypt", r"\$1\$[./A-Za-z0-9]{8}\$[./A-Za-z0-9]{22}", "medium"),
    ))


def audit_env_files(source: Any) -> dict[str, Any]:
    """Sinaliza arquivos .env com segredos em repositórios exportados.

    Lista arquivos ``.env*`` commitados e as variáveis sensíveis que
    eles contêm. Só os nomes das variáveis são devolvidos, nunca os
    valores (nem mesmo o hash, para não expor o comprimento exato de
    segredos curtos via dicionário — apenas presença e contagem).
    """
    findings: list[dict[str, Any]] = []
    env_files = 0
    for path, content in _repo_files(source):
        base = path.rsplit("/", 1)[-1]
        if not (base == ".env" or base.startswith(".env.")):
            continue
        env_files += 1
        variables: list[str] = []
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            name = stripped.split("=", 1)[0].strip().removeprefix("export ").strip()
            if name and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
                variables.append(name)
        sensitive = [name for name in variables if _is_sensitive_name(name)]
        findings.append(_finding(
            "env-files", "env_file_committed", "high" if sensitive else "medium",
            f"arquivo .env commitado: {path}",
            f"{len(variables)} variáveis, {len(sensitive)} sensíveis",
            file=path,
            extra={"variables": variables[:100],
                   "sensitive_variables": sensitive[:100],
                   "variable_count": len(variables)},
        ))
    return _summarize("env-files", findings, env_files=env_files)


def audit_kubernetes_secret_manifests(source: Any) -> dict[str, Any]:
    """Detecta manifests de Secret sem criptografia em repositórios.

    Aceita manifests YAML exportados (texto ou repositório). Sinaliza
    ``kind: Secret`` com ``data``/``stringData`` em texto claro sem
    anotação de criptografia (Sealed Secrets, External Secrets ou
    Vault). Valores nunca são devolvidos, só o hash e a contagem de
    chaves.
    """
    findings: list[dict[str, Any]] = []
    for path, content in _repo_files(source):
        documents = re.split(r"(?m)^---\s*$", content)
        for doc in documents:
            if not re.search(r"(?im)^kind:\s*Secret\s*$", doc):
                continue
            name_match = re.search(r"(?im)^\s*name:\s*(\S+)", doc)
            name = name_match.group(1) if name_match else ""
            encrypted = bool(re.search(
                r"(?i)(sealedsecrets|externalsecrets|external-secrets|vault|"
                r"sealedsecret\.bitnami\.com|kubernetes\.io/change-cause)", doc))
            keys = re.findall(r"(?im)^\s{2,}([\w.\-/]+)\s*:", doc)
            data_keys = [k for k in keys if k not in ("name", "namespace", "labels", "annotations", "type")]
            if encrypted:
                continue
            severity = "high" if re.search(r"(?im)^\s*stringData\s*:", doc) else "medium"
            findings.append(_finding(
                "kubernetes-secrets", "unencrypted_secret_manifest", severity,
                f"Secret {name or '(sem nome)'} sem criptografia em {path or 'arquivo'}",
                "manifesto Secret com dados em claro e sem anotação de criptografia",
                file=path,
                extra={"secret_name": _clean(name, 300),
                       "keys": data_keys[:20],
                       "key_count": len(data_keys),
                       "has_string_data": bool(re.search(r"(?im)^\s*stringData\s*:", doc))},
            ))
    return _summarize("kubernetes-secrets", findings)


# ---------------------------------------------------------------------------
# Cofres e inventários de segredos


def audit_vault_exports(data: Any) -> dict[str, Any]:
    """Sinaliza exports Vault com políticas amplas.

    Aceita o export do Vault (dict com ``policies`` ou lista de
    políticas com ``name``, ``path`` e ``capabilities``). Sinaliza
    políticas com ``sudo``/``root``, capability ``*`` ou caminho
    ``*``/amplo demais (``sys/*``, ``secret/*`` com delete).
    """
    parsed = _load_json(data)
    findings = []
    for policy in _iter_records(parsed, "policies"):
        name = str(policy.get("name") or policy.get("policy") or "")
        for rule in policy.get("rules") or policy.get("paths") or []:
            if isinstance(rule, str):
                rule = {"path": rule, "capabilities": []}
            if not isinstance(rule, dict):
                continue
            caps = [str(c).lower() for c in (rule.get("capabilities") or [])]
            path = str(rule.get("path") or "")
            reasons: list[str] = []
            if "sudo" in caps or "root" in caps:
                reasons.append("capability sudo/root")
            if "*" in caps:
                reasons.append("capability *")
            if path in ("*", "sys/*", "secret/*", "auth/*"):
                reasons.append(f"caminho amplo {path}")
            if "delete" in caps and path.endswith("/*"):
                reasons.append("delete em caminho amplo")
            if reasons:
                findings.append(_finding(
                    "vault", "broad_policy", "high" if "sudo" in caps or "*" in caps else "medium",
                    f"política {name} ampla: {', '.join(reasons)}",
                    f"caminho {path} com capabilities {caps}",
                    resource=name,
                    extra={"policy": _clean(name, 200), "path": _clean(path, 500),
                           "capabilities": caps, "reasons": reasons},
                ))
    return _summarize("vault", findings)


def audit_keepass_exports(data: Any) -> dict[str, Any]:
    """Detecta exports KeePass com entradas sem expiração.

    Aceita o export KeePass em XML (``KeePassFile/Root/Group/Entry``) ou
    CSV (colunas ``Title,Username,Password,URL,Notes,Expires``). Sinaliza
    entradas sem data de expiração. Senhas nunca são devolvidas: só
    título, usuário e presença de senha.
    """
    text = _as_text(data) if isinstance(data, (str, bytes, bytearray)) else ""
    findings: list[dict[str, Any]] = []
    checked = 0
    if text.lstrip().startswith("<"):
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            raise ValidationError(f"XML KeePass inválido: {exc}") from exc
        for entry in root.iter("Entry"):
            checked += 1
            fields: dict[str, str] = {}
            for string in entry.iter("String"):
                key = string.findtext("Key") or ""
                value = string.findtext("Value") or ""
                fields[key] = value
            times = entry.find("Times")
            expires = times.findtext("ExpiryTime") if times is not None else None
            if not expires or expires.startswith("0001") or expires.lower() in ("never", "false"):
                findings.append(_finding(
                    "keepass", "no_expiry", "low",
                    f"entrada KeePass sem expiração: {fields.get('Title', '')}",
                    "entrada sem data de expiração não é rotacionada",
                    extra={"title": _clean(fields.get("Title"), 300),
                           "username": _clean(fields.get("UserName"), 300),
                           "has_password": bool(fields.get("Password")),
                           "url": _clean(fields.get("URL"), 500)},
                ))
    else:
        reader = csv.DictReader(io.StringIO(text))
        if reader.fieldnames is None:
            raise ValidationError("export KeePass CSV sem cabeçalho")
        for row in reader:
            checked += 1
            expires = (row.get("Expires") or row.get("ExpiryTime") or "").strip()
            if not expires or expires.lower() in ("never", "false", ""):
                findings.append(_finding(
                    "keepass", "no_expiry", "low",
                    f"entrada KeePass sem expiração: {row.get('Title', '')}",
                    "entrada sem data de expiração não é rotacionada",
                    extra={"title": _clean(row.get("Title"), 300),
                           "username": _clean(row.get("Username") or row.get("UserName"), 300),
                           "has_password": bool(row.get("Password")),
                           "url": _clean(row.get("URL"), 500)},
                ))
    return _summarize("keepass", findings, entries_checked=checked)


def audit_bitwarden_exports(data: Any) -> dict[str, Any]:
    """Sinaliza exports Bitwarden com itens compartilhados.

    Aceita o export Bitwarden JSON (``items`` com ``collectionIds``,
    ``organizationId``, ``folderId`` e ``login``). Sinaliza itens em
    coleções/organizações (compartilhados) e logins sem TOTP. Nenhum
    valor de senha ou TOTP é devolvido.
    """
    parsed = _load_json(data)
    if not isinstance(parsed, dict):
        raise ValidationError("export Bitwarden deve ser um objeto JSON")
    findings = []
    for item in _iter_records(parsed, "items"):
        shared = bool(item.get("collectionIds")) or bool(item.get("organizationId"))
        login = item.get("login") if isinstance(item.get("login"), dict) else {}
        if shared:
            findings.append(_finding(
                "bitwarden", "shared_item", "low",
                f"item compartilhado: {item.get('name')}",
                "item em coleção/organização é visível a outros membros",
                resource=str(item.get("name") or ""),
                extra={"item_id": _clean(item.get("id"), 200),
                       "collections": [str(c) for c in (item.get("collectionIds") or [])][:10],
                       "organization_id": _clean(item.get("organizationId"), 200),
                       "type": _to_int(item.get("type"))},
            ))
        if login and not login.get("totp"):
            findings.append(_finding(
                "bitwarden", "login_without_totp", "info",
                f"login sem TOTP: {item.get('name')}",
                "login sem segundo fator registrado no cofre",
                resource=str(item.get("name") or ""),
                extra={"item_id": _clean(item.get("id"), 200),
                       "username": _clean(login.get("username"), 300)},
            ))
    return _summarize("bitwarden", findings)


def _secret_inventory(data: Any) -> list[dict[str, Any]]:
    """Inventário de segredos como lista de dicts com ``name``."""
    parsed = _load_json(data)
    items: list[dict[str, Any]] = []
    if isinstance(parsed, dict):
        for key in ("secrets", "items", "inventory"):
            value = parsed.get(key)
            if isinstance(value, list):
                items = [item for item in value if isinstance(item, dict)]
                break
        else:
            if parsed.get("name"):
                items = [parsed]
    elif isinstance(parsed, list):
        items = [item for item in parsed if isinstance(item, dict)]
    else:
        raise ValidationError("inventário de segredos deve ser lista ou objeto JSON")
    return items


def audit_secret_age(data: Any, rotation_days: int = 90,
                     now: datetime | None = None) -> dict[str, Any]:
    """Lista segredos com idade acima do limite de rotação.

    Aceita o inventário de segredos (``name``, ``created_at``/
    ``last_rotated``) e o limite em dias (padrão 90). Sinaliza segredos
    sem data de rotação e segredos mais velhos que o limite. Valores
    nunca são devolvidos.
    """
    if rotation_days <= 0:
        raise ValidationError("rotation_days deve ser maior que zero")
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    findings = []
    checked = 0
    for item in _secret_inventory(data):
        checked += 1
        name = str(item.get("name") or item.get("id") or "")
        rotated = _parse_date(item.get("last_rotated") or item.get("rotated_at"))
        created = _parse_date(item.get("created_at") or item.get("created"))
        base = rotated or created
        if base is None:
            findings.append(_finding(
                "secret-age", "no_rotation_date", "medium",
                f"segredo {name} sem data de rotação",
                "sem created_at/last_rotated não é possível verificar a rotação",
                resource=name,
                extra={"rotation_days": rotation_days},
            ))
            continue
        age = (reference - base).days
        if age > rotation_days:
            findings.append(_finding(
                "secret-age", "rotation_overdue", "medium",
                f"segredo {name} sem rotação há {age} dias",
                f"limite de rotação: {rotation_days} dias",
                resource=name,
                extra={"age_days": age, "rotation_days": rotation_days,
                       "last_rotated": _clean(item.get("last_rotated") or item.get("created_at"), 100)},
            ))
    return _summarize("secret-age", findings, checked=checked,
                      rotation_days=rotation_days)


def audit_secret_scope(data: Any) -> dict[str, Any]:
    """Sinaliza segredos com escopo maior que o necessário.

    Aceita o inventário de segredos (``name``, ``scopes``/
    ``permissions``/``capabilities``). Sinaliza escopo ``*``, ``admin``,
    ``root``/``sudo`` e listas com mais de 10 permissões.
    """
    _BROAD = {"*", "admin", "root", "sudo", "all", "full_access", "owner", "superuser"}
    findings = []
    for item in _secret_inventory(data):
        name = str(item.get("name") or item.get("id") or "")
        scopes: list[str] = []
        for key in ("scopes", "permissions", "capabilities", "scope"):
            value = item.get(key)
            if isinstance(value, list):
                scopes = [str(v) for v in value]
                break
            if isinstance(value, str) and value:
                scopes = [value]
                break
        broad = [scope for scope in scopes if scope.lower() in _BROAD]
        if broad:
            findings.append(_finding(
                "secret-scope", "broad_scope", "high",
                f"segredo {name} com escopo amplo: {', '.join(broad)}",
                "escopo maior que o necessário amplia o impacto de um vazamento",
                resource=name,
                extra={"scopes": scopes[:50], "broad": broad},
            ))
        elif len(scopes) > 10:
            findings.append(_finding(
                "secret-scope", "too_many_scopes", "low",
                f"segredo {name} com {len(scopes)} permissões",
                "muitas permissões sugerem escopo maior que o necessário",
                resource=name,
                extra={"scopes": scopes[:50], "scope_count": len(scopes)},
            ))
    return _summarize("secret-scope", findings)


def audit_secret_entropy(data: Any, min_bits: float = 3.0) -> dict[str, Any]:
    """Detecta segredos com entropia baixa (fracos) em inventário.

    Aceita o inventário de segredos (``name``, ``value`` ou
    ``secret``). Calcula a entropia de Shannon do valor e sinaliza os
    abaixo de ``min_bits`` (padrão 3,0 bits/caractere) ou com menos de
    12 caracteres. O valor nunca é devolvido: só entropia, comprimento
    e hash.
    """
    if min_bits < 0:
        raise ValidationError("min_bits não pode ser negativo")
    findings = []
    for item in _secret_inventory(data):
        name = str(item.get("name") or item.get("id") or "")
        value = item.get("value")
        if value is None:
            value = item.get("secret")
        if not isinstance(value, str) or not value:
            continue
        entropy = _entropy_bits(value)
        reasons: list[str] = []
        if entropy < min_bits:
            reasons.append(f"entropia {entropy:.2f} < {min_bits}")
        if len(value) < 12:
            reasons.append(f"comprimento {len(value)} < 12")
        if reasons:
            findings.append(_finding(
                "secret-entropy", "weak_secret", "medium",
                f"segredo fraco: {name} ({'; '.join(reasons)})",
                "segredo com baixa entropia ou curto demais",
                resource=name,
                extra={"entropy_bits": round(entropy, 2),
                       "length": len(value),
                       "value_hash": _hash_secret(value)},
            ))
    return _summarize("secret-entropy", findings, min_bits=min_bits)


def audit_base64_secrets(source: Any) -> dict[str, Any]:
    """Sinaliza segredos codificados em Base64 em repositórios.

    Varre o repositório por strings Base64 longas (>= 24 caracteres)
    que decodificam para texto com marcador de segredo (``key``,
    ``token``, ``password``) ou com alta entropia. Só o hash do valor
    decodificado é registrado.
    """
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    pattern = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            for match in pattern.finditer(line):
                candidate = match.group(0)
                key = (path, lineno, _hash_secret(candidate))
                if key in seen:
                    continue
                try:
                    padded = candidate + "=" * (-len(candidate) % 4)
                    decoded = base64.b64decode(padded, validate=True)
                except (binascii.Error, ValueError):
                    continue
                try:
                    text = decoded.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                if not text.isprintable() or len(text) < 8:
                    continue
                lowered = text.lower()
                if re.search(r"(key|token|password|secret|passwd|credential)", lowered):
                    reason = "texto decodificado menciona segredo"
                elif _entropy_bits(text) >= 4.5 and len(text) >= 16:
                    reason = "texto decodificado com alta entropia"
                else:
                    continue
                seen.add(key)
                findings.append(_finding(
                    "base64-secrets", "base64_encoded_secret", "medium",
                    f"possível segredo Base64 em {path or 'arquivo'}:{lineno}",
                    reason + "; valor omitido por segurança, só o hash é registrado",
                    file=path, line=lineno,
                    extra={"decoded_hash": _hash_secret(text),
                           "decoded_length": len(text),
                           "reason": reason},
                ))
    return _summarize("base64-secrets", findings, files_scanned=len(_repo_files(source)))


def audit_docker_secrets(data: Any, rotation_days: int = 90,
                         now: datetime | None = None) -> dict[str, Any]:
    """Detecta segredos Docker Swarm sem rotação em exports.

    Aceita o export do Swarm (dict com ``secrets`` ou lista, cada um com
    ``name``/``ID`` e ``created_at``/``CreatedAt``) e o limite de rotação
    em dias (padrão 90). Sinaliza segredos sem data e segredos mais
    velhos que o limite.
    """
    if rotation_days <= 0:
        raise ValidationError("rotation_days deve ser maior que zero")
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    parsed = _load_json(data)
    items = _iter_records(parsed, "secrets") if isinstance(parsed, dict) else []
    if isinstance(parsed, list):
        items = [item for item in parsed if isinstance(item, dict)]
    findings = []
    checked = 0
    for item in items:
        checked += 1
        name = str(item.get("name") or item.get("Name") or item.get("ID") or item.get("id") or "")
        created = _parse_date(item.get("created_at") or item.get("CreatedAt") or item.get("created"))
        if created is None:
            findings.append(_finding(
                "docker-secrets", "no_creation_date", "medium",
                f"segredo Docker {name} sem data de criação",
                "sem data não é possível verificar a rotação",
                resource=name,
                extra={"rotation_days": rotation_days},
            ))
            continue
        age = (reference - created).days
        if age > rotation_days:
            findings.append(_finding(
                "docker-secrets", "rotation_overdue", "medium",
                f"segredo Docker {name} sem rotação há {age} dias",
                f"limite de rotação: {rotation_days} dias",
                resource=name,
                extra={"age_days": age, "rotation_days": rotation_days},
            ))
    return _summarize("docker-secrets", findings, checked=checked,
                      rotation_days=rotation_days)


def audit_terraform_variables(source: Any) -> dict[str, Any]:
    """Sinaliza variáveis Terraform com valores sensíveis em arquivos.

    Aceita arquivos ``.tfvars``/``.tf`` exportados (texto ou
    repositório). Sinaliza atribuições de nomes sensíveis com valor
    literal (não referência ``var.*``). Valores nunca são devolvidos,
    só o hash.
    """
    findings: list[dict[str, Any]] = []
    pattern = re.compile(r'''(?i)^\s*([\w.\-]+)\s*=\s*"([^"]+)"''')
    for path, content in _repo_files(source):
        for lineno, line in enumerate(content.splitlines(), 1):
            match = pattern.match(line)
            if not match:
                continue
            name, value = match.group(1), match.group(2)
            if _is_sensitive_name(name) and value and not value.startswith(("var.", "${", "data.")):
                findings.append(_finding(
                    "terraform-variables", "sensitive_variable_value", "high",
                    f"variável {name} com valor sensível em arquivo",
                    "valor omitido por segurança; só o hash é registrado; use variável sem valor ou Vault",
                    file=path, line=lineno,
                    extra={"variable": _clean(name, 200), "value_hash": _hash_secret(value)},
                ))
    return _summarize("terraform-variables", findings)


def audit_ansible_vault_usage(source: Any) -> dict[str, Any]:
    """Detecta arquivos Ansible sem Vault onde há segredo.

    Aceita playbooks/vars Ansible exportados (texto ou repositório).
    Sinaliza atribuições de chaves sensíveis com valor literal em
    arquivos sem nenhuma linha ``!vault`` e sem uso de
    ``ansible-vault``. Valores nunca são devolvidos, só o hash.
    """
    findings: list[dict[str, Any]] = []
    for path, content in _repo_files(source):
        if "!vault" in content:
            continue
        for lineno, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            match = re.match(r"(?i)([\w.\-/]+)\s*:\s*['\"]?([^'\"#\s][^'\"#]*)['\"]?\s*(?:#.*)?$", stripped)
            if not match:
                continue
            key, value = match.group(1), match.group(2).strip()
            if _is_sensitive_name(key) and value and not value.startswith(("{{", "$", "!vault")):
                findings.append(_finding(
                    "ansible-vault", "plaintext_secret_no_vault", "high",
                    f"segredo em texto claro sem Ansible Vault: {key}",
                    "valor omitido por segurança; só o hash é registrado; criptografe com ansible-vault",
                    file=path, line=lineno,
                    extra={"key": _clean(key, 200), "value_hash": _hash_secret(value)},
                ))
    return _summarize("ansible-vault", findings)
