"""Importadores offline de SBOM: CycloneDX (JSON e XML) e SPDX (JSON,
tag-value e RDF/XML).

Os cinco adaptadores são independentes: cada um reconhece o seu próprio
formato e nenhum chama outro adaptador. Os três adaptadores SPDX convertem o
documento lido para um mapa de campos interno e compartilham apenas a
normalização final; CycloneDX JSON e XML têm normalizações próprias.

Nada é buscado na rede: os esquemas abaixo são declarações locais (um
subconjunto de JSON Schema suficiente para os campos que este módulo usa),
não referências a documentos remotos. O resultado é sempre um
:class:`SbomDocument` com uma tupla de :class:`Component`. Campos que não
têm coluna no modelo normalizado — inclusive campos desconhecidos — ficam em
``extra``, copiados, sem descartar informação.
"""

from __future__ import annotations

import copy
import json
import re
from collections import Counter
from dataclasses import dataclass, field, fields, replace
from typing import Any, Mapping
from xml.etree import ElementTree as ET

from .errors import ValidationError

# Alias público para quem trata erro de formato como erro do módulo.
SbomError = ValidationError

__all__ = [
    "Component",
    "SbomDocument",
    "ValidationError",
    "SbomError",
    "SUPPORTED_CYCLONEDX_VERSIONS",
    "SUPPORTED_SPDX_VERSIONS",
    "CYCLONEDX_JSON_SCHEMA",
    "CYCLONEDX_XML_SCHEMA",
    "SPDX_JSON_SCHEMA",
    "SPDX_TAG_VALUE_SCHEMA",
    "SPDX_RDF_SCHEMA",
    "import_cyclonedx_json",
    "import_cyclonedx_xml",
    "import_spdx_json",
    "import_spdx_tag_value",
    "import_spdx_rdf",
    "explain_document",
]

SUPPORTED_CYCLONEDX_VERSIONS = ("1.4", "1.5", "1.6", "1.7")
SUPPORTED_SPDX_VERSIONS = ("SPDX-2.2", "SPDX-2.3")

_RDF_NS = "http://www.w3.org/1999/02/22-rdf-syntax-ns#"
_CDX_NS_RE = re.compile(r"^http://cyclonedx\.org/schema/bom/([0-9.]+)/?$")
# Entity expansion is never needed by CycloneDX/SPDX and can be used as a
# local decompression bomb. Reject DTD/ENTITY declarations before parsing.
_XML_DTD = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)
MAX_XML_BYTES = 16 * 1024 * 1024
_HASH_ALIASES = {
    "SHA1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
    "BLAKE2B256": "BLAKE2B-256",
    "BLAKE2B384": "BLAKE2B-384",
    "BLAKE2B512": "BLAKE2B-512",
}
_NO_LICENSE = {"NOASSERTION", "NONE", "NOLICENSE"}
_NS_PREFIXES = {
    _RDF_NS: "rdf",
    "http://spdx.org/rdf/terms#": "spdx",
}

# Campos que passam a ter significado no modelo normalizado e, por isso, não
# são repetidos em ``extra``. Campos conhecidos mas não representados (type,
# bom-ref, downloadLocation, publisher, originator, annotations...) são
# preservados em ``extra``.
_CDX_JSON_FIELDS = {"name", "version", "purl", "hashes", "licenses", "supplier", "components"}
_SPDX_JSON_FIELDS = {
    "name", "SPDXID", "versionInfo", "purl", "checksums", "externalRefs",
    "licenseConcluded", "licenseDeclared", "licenseInfoFromFiles", "supplier", "originator",
}
_TAG_PACKAGE_FIELDS = {
    "PackageName", "SPDXID", "PackageVersion", "PackageChecksum", "ExternalRef",
    "PackageLicenseConcluded", "PackageLicenseDeclared", "PackageLicenseInfoFromFiles",
    "PackageSupplier", "PackageOriginator", "PackagePurl",
}
_TAG_DOCUMENT_FIELDS = {"SPDXVersion", "DocumentName", "SPDXID"}


@dataclass(frozen=True)
class Component:
    """Componente normalizado de um SBOM.

    ``hashes`` é uma tupla ordenada de pares ``(algoritmo, valor)`` com o
    algoritmo canônico (``SHA-256``, ``SHA-1``, ``MD5``, ...) e o valor em
    minúsculas; ``licenses`` é uma tupla de expressões/IDs SPDX sem duplicatas;
    ``extra`` guarda todo o resto, na forma original (JSON) ou normalizada
    (XML/RDF/tag-value).
    """

    name: str
    version: str
    purl: str
    hashes: tuple[tuple[str, str], ...]
    licenses: tuple[str, ...]
    supplier: str
    extra: dict[str, Any] = field(default_factory=dict)

    def __getitem__(self, key: str) -> Any:
        if key not in _field_names(self):
            raise KeyError(key)
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default) if key in _field_names(self) else default

    def as_dict(self) -> dict[str, Any]:
        """Cópia simples, serializável, do componente."""
        return {
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
            "hashes": [list(item) for item in self.hashes],
            "licenses": list(self.licenses),
            "supplier": self.supplier,
            "extra": copy.deepcopy(self.extra),
        }


@dataclass(frozen=True)
class SbomDocument:
    """Resultado de um adaptador.

    ``format`` é ``CycloneDX`` ou ``SPDX``; ``version`` é o ``specVersion`` ou
    o ``spdxVersion``; ``name`` é o nome do documento (em CycloneDX, o nome do
    componente descrito em ``metadata.component``, quando presente).
    """

    format: str
    version: str
    name: str
    components: tuple[Component, ...]
    extra: dict[str, Any] = field(default_factory=dict)

    def __getitem__(self, key: str) -> Any:
        aliases = {
            "bomFormat": "format", "specVersion": "version",
            "spdxVersion": "version", "documentName": "name",
        }
        key = aliases.get(key, key)
        if key not in _field_names(self):
            raise KeyError(key)
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def as_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "version": self.version,
            "name": self.name,
            "components": [item.as_dict() for item in self.components],
            "extra": copy.deepcopy(self.extra),
        }


def _field_names(instance: Any) -> set[str]:
    return {item.name for item in fields(instance)}


# ---------------------------------------------------------------------------
# Esquemas declarados e validação (somente stdlib)
# ---------------------------------------------------------------------------

_HASH_SCHEMA = {
    "type": "object",
    "required": ["alg", "content"],
    "properties": {"alg": {"type": "string"}, "content": {"type": "string", "minLength": 1}},
}
_LICENSE_CHOICE_SCHEMA = {
    "type": "object",
    "properties": {
        "license": {"type": "object", "properties": {"id": {"type": "string"}, "name": {"type": "string"}}},
        "expression": {"type": "string", "minLength": 1},
    },
}
_CDX_COMPONENT_SCHEMA: dict[str, Any] = {
    "type": "object",
    # O campo que o normalizador precisa é ``name``; ``type`` é validado
    # quando presente, mas sua ausência não impede a importação.
    "required": ["name"],
    "properties": {
        "type": {"type": "string"},
        "name": {"type": "string", "minLength": 1},
        "version": {"type": "string"},
        "purl": {"type": "string"},
        "hashes": {"type": "array", "items": _HASH_SCHEMA},
        "licenses": {"type": "array", "items": _LICENSE_CHOICE_SCHEMA},
        "supplier": {"type": "object", "properties": {"name": {"type": "string"}}},
    },
}
_CDX_COMPONENT_SCHEMA["properties"]["components"] = {"type": "array", "items": _CDX_COMPONENT_SCHEMA}

CYCLONEDX_JSON_SCHEMA: dict[str, Any] = {
    "$schema": "urn:garbage:sbom:cyclonedx-json:1",
    "type": "object",
    "required": ["bomFormat", "specVersion", "version"],
    "properties": {
        "bomFormat": {"type": "string", "enum": ["CycloneDX"]},
        "specVersion": {"type": "string", "enum": list(SUPPORTED_CYCLONEDX_VERSIONS)},
        "version": {"type": "integer", "minimum": 1},
        "serialNumber": {"type": "string"},
        "metadata": {
            "type": "object",
            "properties": {
                "component": _CDX_COMPONENT_SCHEMA,
                "components": {"type": "array", "items": _CDX_COMPONENT_SCHEMA},
            },
        },
        "components": {"type": "array", "items": _CDX_COMPONENT_SCHEMA},
    },
}

CYCLONEDX_XML_SCHEMA: dict[str, Any] = {
    "$schema": "urn:garbage:sbom:cyclonedx-xml:1",
    "root": "bom",
    "namespace_prefix": "http://cyclonedx.org/schema/bom/",
    "root_attributes_required": ("version",),
    "components_container": "components",
    "component": "component",
    "component_required": ("name",),
}

_SPDX_PACKAGE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["name", "SPDXID"],
    "properties": {
        "name": {"type": "string", "minLength": 1},
        "SPDXID": {"type": "string", "minLength": 1},
        "versionInfo": {"type": "string"},
        "supplier": {"type": "string"},
        "originator": {"type": "string"},
        "downloadLocation": {"type": "string"},
        "purl": {"type": "string"},
        "checksums": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["algorithm", "checksumValue"],
                "properties": {"algorithm": {"type": "string"}, "checksumValue": {"type": "string"}},
            },
        },
        "externalRefs": {"type": "array", "items": {"type": "object"}},
    },
}
SPDX_JSON_SCHEMA: dict[str, Any] = {
    "$schema": "urn:garbage:sbom:spdx-json:1",
    "type": "object",
    "required": ["spdxVersion", "dataLicense", "SPDXID", "name", "documentNamespace", "creationInfo"],
    "properties": {
        "spdxVersion": {"type": "string", "enum": list(SUPPORTED_SPDX_VERSIONS)},
        "dataLicense": {"type": "string", "minLength": 1},
        "SPDXID": {"type": "string", "minLength": 1},
        "name": {"type": "string", "minLength": 1},
        "documentNamespace": {"type": "string", "minLength": 1},
        "creationInfo": {
            "type": "object",
            "required": ["created", "creators"],
            "properties": {
                "created": {"type": "string", "minLength": 1},
                "creators": {"type": "array", "items": {"type": "string"}},
            },
        },
        "packages": {"type": "array", "items": _SPDX_PACKAGE_SCHEMA},
    },
}

SPDX_TAG_VALUE_SCHEMA: dict[str, Any] = {
    "$schema": "urn:garbage:sbom:spdx-tag-value:1",
    "document_required": ("SPDXVersion", "DataLicense", "SPDXID", "DocumentName"),
    "package_required": ("PackageName", "SPDXID"),
    "spdx_version_key": "SPDXVersion",
    "document_name_key": "DocumentName",
    "package_key": "PackageName",
}

SPDX_RDF_SCHEMA: dict[str, Any] = {
    "$schema": "urn:garbage:sbom:spdx-rdf:1",
    "root": "RDF",
    "root_namespace": _RDF_NS,
    "spec_version_property": "specVersion",
    "document_name_property": "name",
    "document_type": "SpdxDocument",
    "package_type": "Package",
    "package_required": ("name", "SPDXID"),
}


def _validate_schema(value: Any, schema: Mapping[str, Any], path: str = "document") -> None:
    """Aplica o subconjunto declarado de JSON Schema (sem I/O e sem network)."""
    expected = schema.get("type")
    if expected:
        def matches() -> bool:
            if expected == "object":
                return isinstance(value, dict)
            if expected == "array":
                return isinstance(value, (list, tuple))
            if expected == "string":
                return isinstance(value, str)
            if expected == "integer":
                return isinstance(value, int) and not isinstance(value, bool)
            return True

        if not matches():
            raise ValidationError(f"{path} must be {expected}")
    if "enum" in schema and value not in schema["enum"]:
        raise ValidationError(f"{path} must be one of: {', '.join(schema['enum'])}")
    if isinstance(value, str) and len(value.strip()) < schema.get("minLength", 0):
        raise ValidationError(f"{path} must not be empty")
    if isinstance(value, int) and not isinstance(value, bool) and "minimum" in schema:
        if value < schema["minimum"]:
            raise ValidationError(f"{path} must be at least {schema['minimum']}")
    if isinstance(value, dict):
        for key in schema.get("required", ()):
            if value.get(key) is None:
                raise ValidationError(f"{path}.{key} is required")
        for key, child_schema in schema.get("properties", {}).items():
            if key in value:
                _validate_schema(value[key], child_schema, f"{path}.{key}")
    if isinstance(value, (list, tuple)) and "items" in schema:
        for index, item in enumerate(value):
            _validate_schema(item, schema["items"], f"{path}[{index}]")


# ---------------------------------------------------------------------------
# Helpers de normalização
# ---------------------------------------------------------------------------

def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _first(value: Any) -> Any:
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def _as_text(data: Any, label: str) -> str:
    if isinstance(data, str):
        return data.lstrip("\ufeff")
    if isinstance(data, (bytes, bytearray)):
        try:
            return bytes(data).decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"{label} must be UTF-8") from exc
    raise ValidationError(f"{label} must be str, bytes or bytearray")


def _xml_root(data: Any, label: str) -> ET.Element:
    """Parse untrusted SBOM XML without DTDs, entities or unbounded input."""
    text = _as_text(data, label)
    if len(text.encode("utf-8")) > MAX_XML_BYTES:
        raise ValidationError(f"{label} exceeds {MAX_XML_BYTES} bytes")
    if _XML_DTD.search(text):
        raise ValidationError(f"{label} must not contain a DTD or entity declaration")
    try:
        return ET.fromstring(text)
    except ET.ParseError as exc:
        raise ValidationError(f"invalid {label}: {exc}") from exc


def _as_object(data: Any, label: str) -> dict[str, Any]:
    if isinstance(data, Mapping):
        return dict(data)
    if isinstance(data, (str, bytes, bytearray)):
        try:
            parsed = json.loads(data)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            raise ValidationError(f"invalid {label} JSON") from exc
        if not isinstance(parsed, dict):
            raise ValidationError(f"{label} must be a JSON object")
        return parsed
    raise ValidationError(f"{label} must be a JSON object, str, bytes or bytearray")


def _require(mapping: Mapping[str, Any], keys: tuple[str, ...], path: str) -> None:
    for key in keys:
        if key not in mapping or mapping[key] in (None, ""):
            raise ValidationError(f"{path}.{key} is required")


def _hash_pair(algorithm: Any, value: Any) -> tuple[str, str] | None:
    name = _text(algorithm).upper().replace("_", "-")
    name = name.rsplit("#", 1)[-1].rsplit("/", 1)[-1].removeprefix("CHECKSUMALGORITHM-")
    name = _HASH_ALIASES.get(name, name)
    digest = _text(value).lower()
    return (name, digest) if name and digest else None


def _license_id(value: Any) -> str:
    text = _text(value)
    if text.startswith("http://spdx.org/licenses/") or text.startswith("https://spdx.org/licenses/"):
        text = text.rsplit("/", 1)[-1]
    return text


def _license_values(values: Any) -> tuple[str, ...]:
    result: list[str] = []
    seen: set[str] = set()

    def add(item: Any) -> None:
        if isinstance(item, (list, tuple)):
            for nested in item:
                add(nested)
            return
        text = _license_id(item)
        if text and text.upper() not in _NO_LICENSE and text not in seen:
            seen.add(text)
            result.append(text)

    add(values)
    return tuple(result)


def _supplier(value: Any) -> str:
    if isinstance(value, Mapping):
        value = value.get("name")
    text = _text(value)
    if text.upper() == "NOASSERTION":
        return ""
    for prefix in ("Organization:", "Person:", "Tool:"):
        if text.lower().startswith(prefix.lower()):
            return text[len(prefix):].strip()
    return text


def _purl_from_refs(refs: Any) -> str:
    for ref in refs if isinstance(refs, (list, tuple)) else [refs]:
        if isinstance(ref, str):
            parts = ref.split(None, 2)
            if len(parts) == 3 and parts[0].upper() == "PACKAGE-MANAGER" and parts[1].lower() == "purl":
                return parts[2].strip()
        elif isinstance(ref, Mapping):
            category = _text(ref.get("referenceCategory") or ref.get("category")).upper()
            kind = _text(ref.get("referenceType") or ref.get("type")).lower()
            if category == "PACKAGE-MANAGER" and kind == "purl":
                locator = _text(ref.get("referenceLocator") or ref.get("locator"))
                if locator:
                    return locator
    return ""


def _component(
    name: Any,
    version: Any,
    purl: Any,
    hashes: list[tuple[str, str] | None],
    licenses: Any,
    supplier: Any,
    extra: Mapping[str, Any],
) -> Component:
    unique_hashes = {item for item in hashes if item}
    return Component(
        name=_text(name),
        version=_text(version),
        purl=_text(purl),
        hashes=tuple(sorted(unique_hashes)),
        licenses=_license_values(licenses),
        supplier=_supplier(supplier),
        extra=dict(sorted(copy.deepcopy(dict(extra)).items(), key=lambda pair: pair[0])),
    )


def _sorted_extra(values: Mapping[str, Any]) -> dict[str, Any]:
    return dict(sorted(copy.deepcopy(dict(values)).items(), key=lambda pair: pair[0]))


# ---------------------------------------------------------------------------
# CycloneDX JSON
# ---------------------------------------------------------------------------

def _component_from_cdx_json(raw: Mapping[str, Any], parent_ref: str = "") -> Component:
    extra = {key: copy.deepcopy(value) for key, value in raw.items() if key not in _CDX_JSON_FIELDS}
    supplier = raw.get("supplier")
    if isinstance(supplier, Mapping):
        remainder = {key: copy.deepcopy(value) for key, value in supplier.items() if key != "name"}
        if remainder:
            extra.setdefault("supplier", {}).update(remainder)
    if parent_ref:
        extra["parent_bom_ref"] = parent_ref
    licenses: list[Any] = []
    for choice in raw.get("licenses") or []:
        if not isinstance(choice, Mapping):
            continue
        if "expression" in choice:
            licenses.append(choice["expression"])
        if isinstance(choice.get("license"), Mapping):
            license_data = choice["license"]
            licenses.append(license_data.get("id") or license_data.get("name"))
    hashes = []
    for item in raw.get("hashes") or []:
        if isinstance(item, Mapping):
            hashes.append(_hash_pair(item.get("alg"), item.get("content")))
    return _component(
        raw.get("name"), raw.get("version"), raw.get("purl"), hashes, licenses,
        supplier or raw.get("publisher"), extra,
    )


def _flatten_cdx_json(
    raw_components: Any, components: list[Component], parent_ref: str = ""
) -> None:
    for raw in raw_components or []:
        ref = _text(raw.get("bom-ref")) or parent_ref
        components.append(_component_from_cdx_json(raw, parent_ref))
        _flatten_cdx_json(raw.get("components"), components, ref)


def import_cyclonedx_json(data: Any) -> SbomDocument:
    """Importa um BOM CycloneDX JSON validado contra ``CYCLONEDX_JSON_SCHEMA``."""
    bom = _as_object(data, "CycloneDX BOM")
    _validate_schema(bom, CYCLONEDX_JSON_SCHEMA)
    metadata = bom.get("metadata") or {}
    components: list[Component] = []
    described = metadata.get("component")
    if isinstance(described, Mapping):
        described_result = _component_from_cdx_json(described)
        components.append(replace(
            described_result,
            extra={**described_result.extra, "bom_location": "metadata.component"},
        ))
        _flatten_cdx_json(described.get("components"), components, _text(described.get("bom-ref")))
    _flatten_cdx_json(bom.get("components"), components)
    _flatten_cdx_json(metadata.get("components"), components)
    extra = {key: copy.deepcopy(value) for key, value in bom.items()
             if key not in {"bomFormat", "specVersion", "version", "metadata", "components"}}
    metadata_extra = {key: copy.deepcopy(value) for key, value in metadata.items()
                      if key not in {"component", "components"}}
    if metadata_extra:
        extra["metadata"] = metadata_extra
    return SbomDocument(
        format="CycloneDX",
        version=_text(bom.get("specVersion")),
        name=_text(described.get("name")) if isinstance(described, Mapping) else "",
        components=tuple(components),
        extra=_sorted_extra(extra),
    )


# ---------------------------------------------------------------------------
# CycloneDX XML
# ---------------------------------------------------------------------------

def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _namespace(tag: str) -> str:
    return tag[1:].split("}", 1)[0] if tag.startswith("{") else ""


def _children(element: ET.Element) -> list[ET.Element]:
    return [child for child in element if isinstance(child.tag, str)]


def _named(element: ET.Element, name: str) -> list[ET.Element]:
    return [child for child in _children(element) if _local(child.tag) == name]


def _descendants(element: ET.Element, name: str) -> list[ET.Element]:
    return [item for item in element.iter() if isinstance(item.tag, str) and _local(item.tag) == name]


def _all_text(element: ET.Element) -> str:
    return "".join(element.itertext()).strip()


def _attr_key(key: str) -> str:
    if key.startswith("{"):
        uri, _, local = key[1:].partition("}")
        prefix = _NS_PREFIXES.get(uri)
        return f"{prefix}:{local}" if prefix else key
    return key


def _xml_value(element: ET.Element) -> Any:
    """Normaliza um elemento XML em dict/str sem descartar atributos."""
    result: dict[str, Any] = {}
    attributes = {_attr_key(key): _text(value) for key, value in element.attrib.items()}
    if attributes:
        result["@attrs"] = attributes
    text = (element.text or "").strip()
    if text:
        result["#text"] = text
    for child in _children(element):
        key = _local(child.tag)
        if _namespace(child.tag) and _namespace(child.tag) != _namespace(element.tag):
            key = child.tag
        value = _xml_value(child)
        if key in result:
            if isinstance(result[key], list):
                result[key].append(value)
            else:
                result[key] = [result[key], value]
        else:
            result[key] = value
    if not result:
        return ""
    if set(result) == {"#text"}:
        return result["#text"]
    return dict(sorted(result.items(), key=lambda pair: pair[0]))


def _xml_fields(element: ET.Element) -> dict[str, list[ET.Element]]:
    grouped: dict[str, list[ET.Element]] = {}
    for child in _children(element):
        grouped.setdefault(_local(child.tag), []).append(child)
    return grouped


def _component_from_cdx_xml(element: ET.Element, parent_ref: str = "") -> Component:
    fields = _xml_fields(element)
    hashes: list[tuple[str, str] | None] = []
    for container in fields.get("hashes", []):
        for item in _named(container, "hash"):
            hashes.append(_hash_pair(item.get("alg"), _all_text(item)))
    licenses: list[Any] = []
    for container in fields.get("licenses", []):
        for choice in _children(container):
            if _local(choice.tag) == "expression":
                licenses.append(_all_text(choice))
            elif _local(choice.tag) == "license":
                identifiers = _named(choice, "id") + _named(choice, "name")
                licenses.append(_all_text(identifiers[0]) if identifiers else _all_text(choice))
    supplier = ""
    if fields.get("supplier"):
        names = _descendants(fields["supplier"][0], "name")
        supplier = _all_text(names[0]) if names else _all_text(fields["supplier"][0])
    if not supplier and fields.get("publisher"):
        supplier = _all_text(fields["publisher"][0])
    consumed = {"name", "version", "purl", "hashes", "licenses", "supplier", "components", "publisher"}
    extra = {}
    for key, elements in fields.items():
        if key in consumed:
            continue
        values = [_xml_value(item) for item in elements]
        extra[key] = values[0] if len(values) == 1 else values
    if fields.get("supplier"):
        remainder: dict[str, Any] = {}
        for child in _children(fields["supplier"][0]):
            if _local(child.tag) == "name":
                continue
            key = _local(child.tag)
            value = _xml_value(child)
            remainder[key] = value if key not in remainder else (
                remainder[key] if isinstance(remainder[key], list) else [remainder[key], value]
            )
        if remainder:
            extra["supplier"] = dict(sorted(remainder.items(), key=lambda pair: pair[0]))
    attributes = {_attr_key(key): _text(value) for key, value in element.attrib.items()}
    if attributes:
        extra["@attrs"] = attributes
    if parent_ref:
        extra["parent_bom_ref"] = parent_ref
    return _component(
        _all_text(fields["name"][0]) if fields.get("name") else "",
        _all_text(fields["version"][0]) if fields.get("version") else "",
        _all_text(fields["purl"][0]) if fields.get("purl") else "",
        hashes, licenses, supplier, extra,
    )


def _validate_cdx_xml_component(element: ET.Element, path: str) -> None:
    for name in CYCLONEDX_XML_SCHEMA["component_required"]:
        if not _named(element, name):
            raise ValidationError(f"{path}.{name} is required")
    kind = element.get("type")
    if kind is not None and not _text(kind):
        raise ValidationError(f"{path}.type must not be empty")


def _flatten_cdx_xml(components: list[ET.Element], result: list[Component], parent_ref: str = "") -> None:
    for element in components:
        _validate_cdx_xml_component(element, "CycloneDX XML component")
        ref = _text(element.get("bom-ref")) or parent_ref
        result.append(_component_from_cdx_xml(element, parent_ref))
        for container in _named(element, CYCLONEDX_XML_SCHEMA["components_container"]):
            _flatten_cdx_xml(_named(container, CYCLONEDX_XML_SCHEMA["component"]), result, ref)


def import_cyclonedx_xml(data: Any) -> SbomDocument:
    """Importa um BOM CycloneDX XML; a versão vem do namespace declarado."""
    root = _xml_root(data, "CycloneDX XML")
    schema = CYCLONEDX_XML_SCHEMA
    if _local(root.tag) != schema["root"]:
        raise ValidationError("CycloneDX XML root must be bom")
    namespace = _namespace(root.tag)
    match = _CDX_NS_RE.match(namespace) if namespace else None
    version = _text(root.get("specVersion")) or (match.group(1) if match else "")
    if not version:
        raise ValidationError("CycloneDX XML is missing specVersion")
    if version not in SUPPORTED_CYCLONEDX_VERSIONS:
        raise ValidationError(f"unsupported CycloneDX specVersion: {version}")
    _require(dict(root.attrib), schema["root_attributes_required"], "CycloneDX XML root")
    components: list[Component] = []
    metadata = _named(root, "metadata")
    described = _named(metadata[0], "component") if metadata else []
    name = ""
    if described:
        _validate_cdx_xml_component(described[0], "CycloneDX XML metadata.component")
        named = _named(described[0], "name")
        name = _all_text(named[0]) if named else ""
        described_result = _component_from_cdx_xml(described[0])
        components.append(replace(
            described_result,
            extra={**described_result.extra, "bom_location": "metadata.component"},
        ))
    for container in _named(root, schema["components_container"]):
        _flatten_cdx_xml(_named(container, schema["component"]), components)
    extra = {_attr_key(key): _text(value) for key, value in root.attrib.items()
             if key not in {"version", "specVersion"}}
    for child in _children(root):
        if _local(child.tag) in {"metadata", schema["components_container"]}:
            continue
        key = _local(child.tag)
        value = _xml_value(child)
        extra[key] = value if key not in extra else (extra[key] if isinstance(extra[key], list) else [extra[key], value])
    return SbomDocument(
        format="CycloneDX", version=version, name=name,
        components=tuple(components), extra=_sorted_extra(extra),
    )


# ---------------------------------------------------------------------------
# Campos internos comuns aos três adaptadores SPDX
# ---------------------------------------------------------------------------

def _tag_checksum(value: str) -> dict[str, str]:
    algorithm, separator, digest = value.partition(":")
    if separator:
        return {"algorithm": algorithm.strip(), "checksumValue": digest.strip()}
    return {"algorithm": "", "checksumValue": value.strip()}


def _tag_external_ref(value: str) -> dict[str, str] | None:
    parts = value.split(None, 2)
    if len(parts) == 3:
        return {"referenceCategory": parts[0], "referenceType": parts[1], "referenceLocator": parts[2].strip()}
    return None


def _uri_tail(value: str) -> str:
    text = _text(value)
    if "#" in text:
        text = text.rsplit("#", 1)[-1]
    return text.rsplit("/", 1)[-1]


def _component_from_spdx_fields(fields: Mapping[str, Any]) -> Component:
    hashes: list[tuple[str, str] | None] = []
    for checksum in fields.get("checksums") or []:
        if isinstance(checksum, Mapping):
            hashes.append(_hash_pair(checksum.get("algorithm"), checksum.get("checksumValue")))
        else:
            parsed = _tag_checksum(_text(checksum))
            hashes.append(_hash_pair(parsed["algorithm"], parsed["checksumValue"]))
    licenses = [
        fields.get("licenseDeclared"), fields.get("licenseConcluded"), fields.get("licenseInfoFromFiles"),
    ]
    purl = _text(fields.get("purl")) or _purl_from_refs(fields.get("externalRefs"))
    supplier_value = fields.get("supplier")
    originator_value = fields.get("originator")
    supplier = supplier_value
    # NOASSERTION is not a supplier: when it is the only supplier value, the
    # declared originator must not be lost.
    if not _supplier(supplier_value) and originator_value:
        supplier = originator_value
    extra = dict(fields.get("_extra") or {})
    if originator_value and supplier is not originator_value:
        extra.setdefault("originator", copy.deepcopy(originator_value))
    return _component(
        fields.get("name"), fields.get("versionInfo"), purl, hashes, licenses,
        supplier, extra,
    )


# ---------------------------------------------------------------------------
# SPDX JSON
# ---------------------------------------------------------------------------

def _fields_from_spdx_json(package: Mapping[str, Any]) -> dict[str, Any]:
    unknown = {key: copy.deepcopy(value) for key, value in package.items() if key not in _SPDX_JSON_FIELDS}
    fields = dict(unknown)
    fields["_extra"] = unknown
    for key in _SPDX_JSON_FIELDS:
        if key in package:
            fields[key] = copy.deepcopy(package[key])
    return fields


def import_spdx_json(data: Any) -> SbomDocument:
    """Importa um documento SPDX JSON validado contra ``SPDX_JSON_SCHEMA``."""
    document = _as_object(data, "SPDX document")
    _validate_schema(document, SPDX_JSON_SCHEMA)
    packages = document.get("packages") or []
    components = tuple(
        _component_from_spdx_fields(_fields_from_spdx_json(package)) for package in packages
    )
    extra = {key: copy.deepcopy(value) for key, value in document.items()
             if key not in {"spdxVersion", "name", "packages"}}
    return SbomDocument(
        format="SPDX", version=_text(document.get("spdxVersion")),
        name=_text(document.get("name")), components=components, extra=_sorted_extra(extra),
    )


# ---------------------------------------------------------------------------
# SPDX tag-value
# ---------------------------------------------------------------------------

def _append_field(target: dict[str, Any], key: str, value: str) -> None:
    if key in target:
        if isinstance(target[key], list):
            target[key].append(value)
        else:
            target[key] = [target[key], value]
    else:
        target[key] = value


def import_spdx_tag_value(text: Any) -> SbomDocument:
    """Importa SPDX tag-value sem usar o adaptador JSON ou o RDF."""
    schema = SPDX_TAG_VALUE_SCHEMA
    lines = _as_text(text, "SPDX tag-value").splitlines()
    document: dict[str, Any] = {}
    packages: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("<text>"):
            target = current if current is not None else document
            _append_field(target, "_text", line[len("<text>"):].strip())
            continue
        key, separator, value = line.partition(":")
        if not separator:
            raise ValidationError(f"malformed SPDX tag-value line: {line[:80]}")
        key, value = key.strip(), value.strip()
        if key == schema["package_key"]:
            current = {key: value}
            packages.append(current)
            continue
        _append_field(current if current is not None else document, key, value)
    _require(document, schema["document_required"], "SPDX tag-value document")
    version = _text(_first(document[schema["spdx_version_key"]]))
    if version not in SUPPORTED_SPDX_VERSIONS:
        raise ValidationError(f"unsupported spdxVersion: {version}")
    for index, raw in enumerate(packages):
        _require(raw, schema["package_required"], f"SPDX tag-value package[{index}]")
    components = []
    for raw in packages:
        unknown = {key: copy.deepcopy(value) for key, value in raw.items() if key not in _TAG_PACKAGE_FIELDS}
        fields = dict(unknown)
        fields["_extra"] = unknown
        fields["name"] = raw["PackageName"]
        fields["SPDXID"] = raw["SPDXID"]
        fields["versionInfo"] = raw.get("PackageVersion")
        checksums = [_tag_checksum(item) for item in
                     (raw.get("PackageChecksum") if isinstance(raw.get("PackageChecksum"), list)
                      else [raw.get("PackageChecksum")] if raw.get("PackageChecksum") else [])]
        fields["checksums"] = checksums
        refs = [_tag_external_ref(item) for item in
                (raw.get("ExternalRef") if isinstance(raw.get("ExternalRef"), list)
                 else [raw.get("ExternalRef")] if raw.get("ExternalRef") else [])]
        fields["externalRefs"] = [ref for ref in refs if ref]
        fields["licenseDeclared"] = raw.get("PackageLicenseDeclared")
        fields["licenseConcluded"] = raw.get("PackageLicenseConcluded")
        fields["licenseInfoFromFiles"] = raw.get("PackageLicenseInfoFromFiles")
        fields["supplier"] = raw.get("PackageSupplier")
        fields["originator"] = raw.get("PackageOriginator")
        fields["purl"] = raw.get("PackagePurl")
        components.append(_component_from_spdx_fields(fields))
    extra = {key: copy.deepcopy(value) for key, value in document.items() if key not in _TAG_DOCUMENT_FIELDS}
    return SbomDocument(
        format="SPDX", version=version,
        name=_text(_first(document[schema["document_name_key"]])),
        components=tuple(components), extra=_sorted_extra(extra),
    )


# ---------------------------------------------------------------------------
# SPDX RDF/XML
# ---------------------------------------------------------------------------

def _rdf_value(element: ET.Element) -> Any:
    result: dict[str, Any] = {}
    attributes = {_attr_key(key): _text(value) for key, value in element.attrib.items()}
    if attributes:
        result["@attrs"] = attributes
    resource = element.get(f"{{{_RDF_NS}}}resource")
    if resource:
        result["@resource"] = resource
    text = (element.text or "").strip()
    if text:
        result["#text"] = text
    for child in _children(element):
        key = _local(child.tag)
        value = _rdf_value(child)
        if key in result:
            if isinstance(result[key], list):
                result[key].append(value)
            else:
                result[key] = [result[key], value]
        else:
            result[key] = value
    if not result:
        return ""
    if set(result) == {"#text"}:
        return result["#text"]
    return dict(sorted(result.items(), key=lambda pair: pair[0]))


def _rdf_text(element: ET.Element) -> str:
    resource = element.get(f"{{{_RDF_NS}}}resource")
    if resource:
        return _uri_tail(resource)
    nested = _descendants(element, "name")
    if nested:
        return _all_text(nested[0])
    return _all_text(element)


def _rdf_package_fields(element: ET.Element) -> dict[str, Any]:
    fields = _xml_fields(element)
    identifier = ""
    for key in ("spdxId", "SPDXID", "spdxid"):
        if key in fields:
            identifier = _all_text(fields[key][0])
            break
    if not identifier:
        about = element.get(f"{{{_RDF_NS}}}about") or ""
        identifier = _uri_tail(about)
    consumed = {
        "name", "versionInfo", "version", "downloadLocation", "packageDownloadLocation",
        "spdxId", "SPDXID", "spdxid", "checksum", "licenseDeclared", "licenseConcluded",
        "licenseInfoFromFiles", "supplier", "originator", "externalRef", "purl",
    }
    extra = {}
    for key, elements in fields.items():
        if key in consumed:
            continue
        values = [_rdf_value(item) for item in elements]
        extra[key] = values[0] if len(values) == 1 else values
    attributes = {_attr_key(key): _text(value) for key, value in element.attrib.items()}
    if attributes:
        extra["@attrs"] = attributes
    checksums: list[dict[str, str]] = []
    for container in fields.get("checksum", []):
        for node in [container] + _descendants(container, "Checksum"):
            algorithms = _named(node, "algorithm")
            values = _named(node, "checksumValue")
            if algorithms or values:
                checksums.append({
                    "algorithm": _rdf_text(algorithms[0]) if algorithms else "",
                    "checksumValue": _all_text(values[0]) if values else "",
                })
    licenses: dict[str, list[str]] = {}
    for key in ("licenseDeclared", "licenseConcluded", "licenseInfoFromFiles"):
        values = []
        for element_ref in fields.get(key, []):
            license_nodes = _descendants(element_ref, "licenseId") or _descendants(element_ref, "License")
            values.append(_rdf_text(license_nodes[0] if license_nodes else element_ref))
        licenses[key] = values
    supplier = ""
    if "supplier" in fields:
        supplier = _rdf_text(fields["supplier"][0])
    originator = ""
    if "originator" in fields:
        originator = _rdf_text(fields["originator"][0])
    if not _supplier(supplier) and originator:
        supplier = originator
    elif originator:
        extra["originator"] = _rdf_value(fields["originator"][0])
    refs: list[dict[str, str]] = []
    for container in fields.get("externalRef", []):
        nodes = [container] + _descendants(container, "ExternalRef")
        for node in nodes:
            category = _named(node, "referenceCategory")
            kind = _named(node, "referenceType")
            locator = _named(node, "referenceLocator")
            if category and kind and locator:
                refs.append({
                    "referenceCategory": _all_text(category[0]),
                    "referenceType": _all_text(kind[0]),
                    "referenceLocator": _all_text(locator[0]),
                })
    return {
        "name": _all_text(fields["name"][0]) if fields.get("name") else "",
        "SPDXID": identifier,
        "versionInfo": _all_text(fields["versionInfo"][0]) if fields.get("versionInfo") else (
            _all_text(fields["version"][0]) if fields.get("version") else ""),
        "checksums": checksums,
        "licenseDeclared": licenses["licenseDeclared"],
        "licenseConcluded": licenses["licenseConcluded"],
        "licenseInfoFromFiles": licenses["licenseInfoFromFiles"],
        "supplier": supplier,
        "externalRefs": refs,
        "purl": _all_text(fields["purl"][0]) if fields.get("purl") else "",
        "_extra": extra,
    }


def import_spdx_rdf(data: Any) -> SbomDocument:
    """Importa SPDX RDF/XML sem usar o adaptador JSON ou o tag-value."""
    schema = SPDX_RDF_SCHEMA
    root = _xml_root(data, "SPDX RDF XML")
    if _local(root.tag) != schema["root"]:
        raise ValidationError("SPDX RDF root must be RDF")
    if _namespace(root.tag) and _namespace(root.tag) != schema["root_namespace"]:
        raise ValidationError("SPDX RDF root has the wrong namespace")
    parents = {child: parent for parent in root.iter() for child in parent}
    version_elements = [item for item in root.iter()
                        if isinstance(item.tag, str)
                        and _local(item.tag) == schema["spec_version_property"] and _text(item.text)]
    if not version_elements:
        raise ValidationError("SPDX RDF is missing spdxVersion")
    version = _text(version_elements[0].text)
    if version not in SUPPORTED_SPDX_VERSIONS:
        raise ValidationError(f"unsupported spdxVersion: {version}")
    document_node = parents.get(version_elements[0], root)
    name_elements = [item for item in _children(document_node)
                     if _local(item.tag) == schema["document_name_property"]]
    name = _all_text(name_elements[0]) if name_elements else ""
    if not name:
        raise ValidationError("SPDX RDF document name is required")
    packages: list[ET.Element] = []
    seen: set[int] = set()
    for item in root.iter():
        if not isinstance(item.tag, str) or id(item) in seen:
            continue
        is_package = _local(item.tag) == schema["package_type"]
        if not is_package:
            for key, value in item.attrib.items():
                if _local(key) == "type" and _uri_tail(value) == schema["package_type"]:
                    is_package = True
                    break
        if is_package:
            seen.add(id(item))
            packages.append(item)
    fields = [_rdf_package_fields(item) for item in packages]
    for index, item in enumerate(fields):
        _require(item, schema["package_required"], f"SPDX RDF package[{index}]")
    components = tuple(_component_from_spdx_fields(item) for item in fields)
    extra: dict[str, Any] = {}
    for key, elements in _xml_fields(document_node).items():
        if key in {schema["spec_version_property"], schema["document_name_property"]}:
            continue
        values = [_rdf_value(item) for item in elements]
        extra[key] = values[0] if len(values) == 1 else values
    return SbomDocument(
        format="SPDX", version=version, name=name,
        components=components, extra=_sorted_extra(extra),
    )


# ---------------------------------------------------------------------------
# Explicação do documento normalizado
# ---------------------------------------------------------------------------

def _relationship_counts(extra: Mapping[str, Any]) -> dict[str, int]:
    """Conta relações declaradas sem confiar na forma do campo.

    Aceita as três formas que os adaptadores preservam em ``extra``: SPDX JSON
    (``relationships``, lista de objetos com ``relationshipType``), SPDX
    tag-value (``Relationship``, texto ``A TIPO B`` ou lista deles) e
    CycloneDX (``dependencies``, lista de objetos com ``dependsOn``).
    Formas desconhecidas são ignoradas, nunca levantadas.
    """
    counts: Counter[str] = Counter()
    relationships = extra.get("relationships")
    if isinstance(relationships, list):
        for item in relationships:
            if isinstance(item, Mapping):
                value = item.get("relationshipType")
                if isinstance(value, str) and value.strip():
                    counts[value.strip()] += 1
    tag_relationships = extra.get("Relationship")
    if isinstance(tag_relationships, str):
        tag_relationships = [tag_relationships]
    if isinstance(tag_relationships, list):
        for item in tag_relationships:
            if isinstance(item, str):
                parts = item.split()
                if len(parts) >= 2:
                    counts[parts[1]] += 1
    dependencies = extra.get("dependencies")
    if isinstance(dependencies, list):
        for item in dependencies:
            if isinstance(item, Mapping) and isinstance(item.get("dependsOn"), list):
                counts["DEPENDS_ON"] += len(item["dependsOn"])
    return dict(sorted(counts.items()))


def explain_document(document: SbomDocument) -> dict[str, Any]:
    """Explica pacotes e relações de um :class:`SbomDocument`.

    Só metadados: nada é resolvido, baixado ou executado. Devolve ``summary``,
    ``lines``, ``facts`` (contagens de componentes, purls duplicados, campos
    ausentes, licenças e relações) e ``reason_codes`` ordenados. Um objeto que
    não seja ``SbomDocument`` levanta ``ValidationError``.
    """
    if not isinstance(document, SbomDocument):
        raise ValidationError("document must be an SbomDocument")

    components = document.components
    purls = [component.purl for component in components if component.purl]
    unique_purls = len(set(purls))
    duplicate_purls = len(purls) - unique_purls
    missing_version = sum(1 for component in components if not component.version)
    missing_supplier = sum(1 for component in components if not component.supplier)
    missing_license = sum(1 for component in components if not component.licenses)
    licenses = Counter(
        license_id for component in components for license_id in component.licenses
    )
    relationship_types = _relationship_counts(document.extra)
    relationships = sum(relationship_types.values())

    reason_codes = set()
    if not components:
        reason_codes.add("no_components")
    elif len(components) == 1:
        reason_codes.add("single_component")
    else:
        reason_codes.add("multiple_components")
    if duplicate_purls:
        reason_codes.add("duplicate_purls")
    if missing_version:
        reason_codes.add("missing_versions")
    if missing_supplier:
        reason_codes.add("missing_suppliers")
    if missing_license:
        reason_codes.add("missing_licenses")
    if len(licenses) > 1:
        reason_codes.add("multiple_licenses")
    reason_codes.add("relationships_present" if relationships else "no_relationships")

    license_text = ", ".join(f"{key}={value}" for key, value in sorted(licenses.items())) or "none"
    relationship_text = (
        ", ".join(f"{key}={value}" for key, value in relationship_types.items()) or "none"
    )
    summary = (
        f"{document.format} {document.version} document '{document.name}': "
        f"{len(components)} component(s), {relationships} relationship(s)."
    )
    return {
        "summary": summary,
        "lines": [
            f"components: {len(components)} "
            f"({unique_purls} unique purl(s), {duplicate_purls} duplicate purl(s))",
            f"missing fields: version={missing_version}, supplier={missing_supplier}, "
            f"license={missing_license}",
            f"licenses: {license_text}",
            f"relationships: {relationship_text}",
        ],
        "facts": {
            "format": document.format,
            "version": document.version,
            "name": document.name,
            "components": len(components),
            "unique_purls": unique_purls,
            "duplicate_purls": duplicate_purls,
            "missing_version": missing_version,
            "missing_supplier": missing_supplier,
            "missing_license": missing_license,
            "licenses": dict(sorted(licenses.items())),
            "relationships": relationships,
            "relationship_types": relationship_types,
        },
        "reason_codes": sorted(reason_codes),
    }
