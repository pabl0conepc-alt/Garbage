"""Leitura de objetos MISP: validação de tipos e templates (grupo F, lote F05).

Valida se o valor de um atributo MISP é compatível com o tipo declarado,
interpreta templates de objetos MISP (atributos obrigatórios e tipos) e
valida um objeto contra o seu template, apontando atributos ausentes,
desconhecidos e com tipo incompatível.

Tudo aqui é offline e só biblioteca padrão: templates e objetos entram como
dicts já fornecidos pelo operador; nenhuma função faz requisição de rede nem
executa conteúdo. A entrada nunca é mutada.

Limitação LGPD: este módulo só valida estruturas de CTI de fontes públicas
já fornecidas pelo operador. Não resolve pessoas, não busca dados pessoais
e não faz doxxing.
"""

from __future__ import annotations

import copy
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from ..errors import ValidationError

__all__ = [
    "misp_attribute_type_validate",
    "misp_object_template_parse",
    "misp_object_validate",
]

_MAX_VALUE_LENGTH = 10_000

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$")
_AS_RE = re.compile(r"^AS\d+$", re.IGNORECASE)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_CPE_RE = re.compile(r"^cpe:2\.3:[a-z0-9_.*\-:]+$", re.IGNORECASE)
_PORT_RE = re.compile(r"^\d{1,5}$")
_BTC_RE = re.compile(r"^(1|3|bc1)[A-Za-z0-9]{25,62}$")
_SSDEEP_RE = re.compile(r"^\d+:[A-Za-z0-9+/=]+:[A-Za-z0-9+/=]+$")

# Tipo -> (descrição do formato esperado, validador).
def _is_hex(value: str, length: int | None) -> bool:
    """Confere hexadecimal com comprimento exato (ou qualquer, se None)."""
    if not _HEX_RE.match(value):
        return False
    return length is None or len(value) == length


def _is_ip(value: str) -> bool:
    """Confere endereço IPv4 ou IPv6."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_domain(value: str) -> bool:
    """Confere domínio com pelo menos um ponto e TLD alfabético."""
    return bool(_DOMAIN_RE.match(value))


def _is_hostname(value: str) -> bool:
    """Confere hostname (rótulos alfanuméricos separados por ponto)."""
    return bool(_HOSTNAME_RE.match(value))


def _is_url(value: str) -> bool:
    """Confere URL com esquema http/https/ftp e host."""
    try:
        parsed = urlparse(value)
    except ValueError:
        return False
    return parsed.scheme.lower() in ("http", "https", "ftp") and bool(parsed.netloc)


def _is_email(value: str) -> bool:
    """Confere endereço de e-mail simples."""
    return bool(_EMAIL_RE.match(value))


def _is_filename(value: str) -> bool:
    """Confere nome de arquivo (sem separador de diretório nem NUL)."""
    if not value or "\x00" in value or "/" in value or "\\" in value:
        return False
    return len(value) <= 255


def _is_regkey(value: str) -> bool:
    """Confere chave de registro Windows (começa com hive conhecido)."""
    hives = ("HKEY_", "HKLM", "HKCU", "HKCR", "HKU", "HKCC")
    return value.startswith(hives) and len(value) > 4


def _is_port(value: str) -> bool:
    """Confere porta TCP/UDP (1-65535)."""
    if not _PORT_RE.match(value):
        return False
    return 1 <= int(value) <= 65535


def _is_cidr(value: str) -> bool:
    """Confere rede em notação CIDR."""
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _simple_validators() -> dict[str, Any]:
    """Validadores de tipos simples (sem componente composto)."""
    validators: dict[str, Any] = {
        "ip": _is_ip, "ip-src": _is_ip, "ip-dst": _is_ip,
        "ip-src|port": None, "ip-dst|port": None,
        "domain": _is_domain, "hostname": _is_hostname,
        "domain|ip": None,
        "url": _is_url, "uri": _is_url, "link": _is_url,
        "email": _is_email, "email-src": _is_email, "email-dst": _is_email,
        "email-subject": lambda v: bool(v.strip()),
        "filename": _is_filename, "filename|md5": None, "filename|sha1": None,
        "filename|sha256": None, "filename|sha512": None,
        "regkey": _is_regkey,
        "regkey|value": lambda v: _is_regkey(v.split("|")[0]) if "|" in v else False,
        "mutex": lambda v: bool(v.strip()) and len(v) <= 255,
        "user-agent": lambda v: bool(v.strip()),
        "vulnerability": lambda v: bool(_CVE_RE.match(v)),
        "cpe": lambda v: bool(_CPE_RE.match(v)),
        "mac-address": lambda v: bool(_MAC_RE.match(v)),
        "port": _is_port, "ip-port": _is_port,
        "AS".lower(): lambda v: bool(_AS_RE.match(v)),
        "btc": lambda v: bool(_BTC_RE.match(v)),
        "text": lambda v: bool(v.strip()),
        "comment": lambda v: bool(v.strip()),
        "md5": lambda v: _is_hex(v, 32),
        "sha1": lambda v: _is_hex(v, 40),
        "sha224": lambda v: _is_hex(v, 56),
        "sha256": lambda v: _is_hex(v, 64),
        "sha384": lambda v: _is_hex(v, 96),
        "sha512": lambda v: _is_hex(v, 128),
        "imphash": lambda v: _is_hex(v, 32),
        "authentihash": lambda v: _is_hex(v, 64),
        "pehash": lambda v: _is_hex(v, 40),
        "ssdeep": lambda v: bool(_SSDEEP_RE.match(v)),
        "tlsh": lambda v: bool(_HEX_RE.match(v)) and len(v) >= 35,
        "x509-fingerprint-sha1": lambda v: _is_hex(v.replace(":", ""), 40),
        "x509-fingerprint-sha256": lambda v: _is_hex(v.replace(":", ""), 64),
        "ip-range": _is_cidr,
    }
    return validators


def _validate_composite(attr_type: str, value: str) -> tuple[bool, str]:
    """Valida tipos compostos ``tipo1|tipo2`` (ex.: ``ip-dst|port``)."""
    parts = value.split("|")
    expected = attr_type.split("|")
    if len(parts) != len(expected):
        return False, (f"value must have {len(expected)} parts separated by '|'")
    validators = _simple_validators()
    for part_type, part_value in zip(expected, parts):
        validator = validators.get(part_type)
        if validator is None:
            return False, f"unsupported composite part type: {part_type}"
        if not validator(part_value):
            return False, f"part {part_type!r} has an invalid value: {part_value!r}"
    return True, ""


def misp_attribute_type_validate(attr_type: Any, value: Any) -> dict[str, Any]:
    """Valida se o valor de um atributo MISP é compatível com o tipo declarado.

    Cobre IPs, domínios, hostnames, URLs, e-mails, hashes (md5/sha1/sha256/
    sha512/...), nomes de arquivo, chaves de registro, portas, CVEs, CPEs,
    MACs, AS, carteiras BTC e tipos compostos (``ip-dst|port``,
    ``filename|sha256``, ``domain|ip``). Devolve ``valid``, ``type``,
    ``value`` e ``errors`` (lista vazia quando válido). Levanta
    :class:`ValidationError` se o tipo ou o valor não for texto.
    """
    if not isinstance(attr_type, str) or not attr_type.strip():
        raise ValidationError("attribute type must be a non-empty string")
    if not isinstance(value, str):
        raise ValidationError("attribute value must be a string")
    attr_type = attr_type.strip().lower()
    value = value.strip()
    errors: list[str] = []
    if not value:
        errors.append("value must not be empty")
        return {"valid": False, "type": attr_type, "value": value, "errors": errors}
    if len(value) > _MAX_VALUE_LENGTH:
        errors.append(f"value too long: max {_MAX_VALUE_LENGTH} characters")
        return {"valid": False, "type": attr_type, "value": value, "errors": errors}
    validators = _simple_validators()
    if "|" in attr_type:
        valid, message = _validate_composite(attr_type, value)
        if not valid:
            errors.append(message)
    elif attr_type in validators and validators[attr_type] is not None:
        if not validators[attr_type](value):
            errors.append(f"value {value!r} is not a valid {attr_type}")
    else:
        errors.append(f"unknown MISP attribute type: {attr_type}")
    return {"valid": not errors, "type": attr_type, "value": value,
            "errors": errors}


def misp_object_template_parse(template: Any) -> dict[str, Any]:
    """Interpreta um template de objeto MISP com atributos obrigatórios e tipos.

    ``template`` é um dict com ``name``, ``meta-category``, ``description`` e
    ``attributes`` (dict ``nome -> {misp-attribute, required, multiple,
    description}``). Aceita ainda ``required`` como lista de nomes no topo.
    Devolve ``name``, ``meta_category``, ``description``,
    ``required_attributes``, ``optional_attributes`` e ``attributes``
    (normalizados). Levanta :class:`ValidationError` se faltar ``name`` ou
    ``attributes`` ou se algum atributo não declarar ``misp-attribute``.
    """
    if not isinstance(template, dict):
        raise ValidationError("template must be a dict")
    name = str(template.get("name", "") or "").strip()
    if not name:
        raise ValidationError("template must have a non-empty 'name'")
    raw_attributes = template.get("attributes")
    if not isinstance(raw_attributes, dict) or not raw_attributes:
        raise ValidationError("template must have a non-empty 'attributes' mapping")
    top_required = template.get("required")
    top_required_set: set[str] = set()
    if top_required is not None:
        if not isinstance(top_required, (list, tuple)) or not all(
                isinstance(item, str) for item in top_required):
            raise ValidationError("template 'required' must be a list of strings")
        top_required_set = {item.strip() for item in top_required}
    attributes: dict[str, dict[str, Any]] = {}
    required: list[str] = []
    optional: list[str] = []
    for attr_name, spec in raw_attributes.items():
        if not isinstance(attr_name, str) or not attr_name.strip():
            raise ValidationError("template attribute names must be non-empty strings")
        if not isinstance(spec, dict):
            raise ValidationError(
                f"template attribute {attr_name!r} must be a dict")
        attr_type = str(spec.get("misp-attribute", "") or "").strip().lower()
        if not attr_type:
            raise ValidationError(
                f"template attribute {attr_name!r} must declare 'misp-attribute'")
        is_required = bool(spec.get("required", False)) or attr_name in top_required_set
        normalized = {
            "misp-attribute": attr_type,
            "required": is_required,
            "multiple": bool(spec.get("multiple", False)),
            "description": str(spec.get("description", "") or ""),
            "ui-priority": spec.get("ui-priority", 1),
            "disable_correlation": bool(spec.get("disable_correlation", False)),
        }
        attributes[attr_name] = normalized
        (required if is_required else optional).append(attr_name)
    return {"name": name,
            "meta_category": str(template.get("meta-category", "") or "").strip(),
            "description": str(template.get("description", "") or "").strip(),
            "version": str(template.get("version", "") or ""),
            "attributes": attributes,
            "required_attributes": sorted(required),
            "optional_attributes": sorted(optional)}


def _object_attributes(obj: dict[str, Any]) -> list[dict[str, Any]]:
    """Extrai os atributos de um objeto MISP (``Attribute`` ou ``attributes``)."""
    raw = obj.get("Attribute", obj.get("attributes", []))
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValidationError("object attributes must be a list")
    for item in raw:
        if not isinstance(item, dict):
            raise ValidationError("object attributes must be dicts")
    return list(raw)


def misp_object_validate(obj: Any, template: Any) -> dict[str, Any]:
    """Valida um objeto MISP contra seu template, apontando atributos ausentes.

    Confere: nome do objeto igual ao do template, atributos obrigatórios
    presentes, atributos desconhecidos (fora do template), atributo com
    ``multiple: false`` repetido e valor incompatível com o tipo declarado
    no template. Devolve ``valid``, ``errors``, ``missing``,
    ``unknown_relations`` e ``type_errors``. Levanta
    :class:`ValidationError` se o objeto ou o template não forem dicts.
    """
    if not isinstance(obj, dict):
        raise ValidationError("object must be a dict")
    parsed = misp_object_template_parse(template)
    errors: list[str] = []
    obj_name = str(obj.get("name", "") or "").strip()
    if obj_name and obj_name != parsed["name"]:
        errors.append(
            f"object name {obj_name!r} does not match template {parsed['name']!r}")
    attributes = _object_attributes(obj)
    present: dict[str, list[dict[str, Any]]] = {}
    unknown_relations: list[str] = []
    type_errors: list[dict[str, Any]] = []
    for attr in attributes:
        relation = str(attr.get("object_relation", "") or "").strip()
        if not relation:
            errors.append("attribute without 'object_relation'")
            continue
        spec = parsed["attributes"].get(relation)
        if spec is None:
            unknown_relations.append(relation)
            continue
        present.setdefault(relation, []).append(attr)
        if not spec["multiple"] and len(present[relation]) > 1:
            errors.append(
                f"attribute {relation!r} must not appear more than once")
        declared_type = str(attr.get("type", "") or "").strip().lower()
        if declared_type and declared_type != spec["misp-attribute"]:
            type_errors.append({
                "relation": relation,
                "declared": declared_type,
                "expected": spec["misp-attribute"],
                "message": f"attribute {relation!r} declares type "
                           f"{declared_type!r}, template expects "
                           f"{spec['misp-attribute']!r}",
            })
            continue
        value = attr.get("value")
        if not isinstance(value, str):
            type_errors.append({"relation": relation,
                                "declared": declared_type or spec["misp-attribute"],
                                "expected": spec["misp-attribute"],
                                "message": f"attribute {relation!r} value must be a string"})
            continue
        check = misp_attribute_type_validate(spec["misp-attribute"], value)
        if not check["valid"]:
            type_errors.append({"relation": relation,
                                "declared": spec["misp-attribute"],
                                "expected": spec["misp-attribute"],
                                "message": "; ".join(check["errors"])})
    missing = [name for name in parsed["required_attributes"] if name not in present]
    for name in missing:
        errors.append(f"missing required attribute: {name}")
    for relation in sorted(set(unknown_relations)):
        errors.append(f"unknown attribute relation: {relation}")
    for item in type_errors:
        errors.append(item["message"])
    return {"valid": not errors, "errors": errors, "missing": missing,
            "unknown_relations": sorted(set(unknown_relations)),
            "type_errors": type_errors}
