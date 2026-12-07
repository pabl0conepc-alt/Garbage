"""SBOM — lote I04 (grupo I).

Auditoria offline de SBOMs exportados: verificação de assinaturas,
completude, referências bom-ref (CycloneDX), relações SPDX, tags
SWID, validade de PURLs e identificadores CPE.

As entradas são SBOMs já parseados (dict no formato CycloneDX/SPDX
JSON, ou texto XML/tag-value) fornecidos pelo operador. Só
biblioteca padrão, sem rede.

Limitação LGPD: SBOMs podem trazer nomes de fornecedores e de
autores; esses nomes só voltam nas saídas quando são de
organizações/fornecedores, e nenhum dado pessoal de terceiros é
coletado. Nenhuma assinatura ou hash é tratada como segredo, mas
valores de assinatura nunca são devolvidos — só presença, algoritmo
e o resultado da verificação.
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from typing import Any
from urllib.parse import unquote, urlparse

from ..errors import ValidationError

__all__ = [
    "verify_sbom_signatures",
    "audit_sbom_completeness",
    "audit_cyclonedx_bom_refs",
    "audit_spdx_relationships",
    "audit_swid_tags",
    "audit_purl_validity",
    "audit_cpe_identifiers",
]

_MAX_TEXT = 8 * 1024 * 1024
_MAX_ITEMS = 100000

_PURL_RE = re.compile(
    r"^pkg:(?P<type>[a-z][a-z0-9.+-]*)"
    r"(?:/(?P<namespace>[^/@?#]+(?:/[^/@?#]+)*))?"
    r"/(?P<name>[^/@?#]+)"
    r"(?:@(?P<version>[^?#]+))?"
    r"(?:\?(?P<qualifiers>[^#]+))?"
    r"(?:#(?P<subpath>.+))?$",
    re.IGNORECASE,
)

_CPE_23_RE = re.compile(
    r"^cpe:2\.3:"
    r"(?P<part>[aho*\-])"
    r":(?P<vendor>[^:]*):(?P<product>[^:]*):(?P<version>[^:]*)"
    r":(?P<update>[^:]*):(?P<edition>[^:]*):(?P<language>[^:]*)"
    r"(?::(?P<sw_edition>[^:]*):(?P<target_sw>[^:]*):(?P<target_hw>[^:]*):(?P<other>[^:]*))?$",
)

_CPE_22_RE = re.compile(r"^cpe:/[aho]:[^:]+:[^:]+(?::[^:]*)?$")

_HASH_ALGORITHMS = {"md5": 32, "sha1": 40, "sha256": 64, "sha512": 128,
                    "sha3-256": 64, "sha3-512": 128, "blake2b-256": 64,
                    "blake2b-512": 128}


def _require_sbom(value: Any, what: str = "o SBOM") -> dict[str, Any]:
    """Valida um SBOM já parseado (dict) ou texto JSON."""
    if isinstance(value, str):
        if len(value) > _MAX_TEXT:
            raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} bytes",
                                  field="sbom")
        try:
            value = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"{what} não é JSON válido: {exc}",
                                  field="sbom") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{what} precisa ser um dict", field="sbom")
    return value


def _require_text(value: Any, what: str) -> str:
    """Valida um texto de export (SWID XML / SPDX tag-value)."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        raise ValidationError(f"{what} precisa ser texto", field="sbom")
    if len(value) > _MAX_TEXT:
        raise ValidationError(f"{what} excede o limite de {_MAX_TEXT} bytes",
                              field="sbom")
    return value


def _finding(rule: str, severity: str, resource: str,
             detail: str, **extra: Any) -> dict[str, Any]:
    """Monta um achado padronizado."""
    finding: dict[str, Any] = {"rule": rule, "severity": severity,
                               "resource": resource, "detail": detail}
    finding.update(extra)
    return finding


def _components(sbom: dict[str, Any]) -> list[dict[str, Any]]:
    """Lista de componentes (CycloneDX ``components`` ou SPDX ``packages``)."""
    comps = sbom.get("components")
    if isinstance(comps, list):
        return [c for c in comps if isinstance(c, dict)]
    packages = sbom.get("packages")
    if isinstance(packages, list):
        return [p for p in packages if isinstance(p, dict)]
    return []


def _canonical_json(value: Any) -> str:
    """JSON canônico (chaves ordenadas, sem espaço) para hashing."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)


# ---------------------------------------------------------------------------
# Assinaturas e completude
# ---------------------------------------------------------------------------

def verify_sbom_signatures(sbom: Any, signatures: Any = None) -> dict[str, Any]:
    """Verifica assinaturas digitais de SBOMs exportados.

    Recebe o SBOM e a lista de assinaturas (cada uma com
    ``algorithm``, ``value``/``signature`` e, quando houver,
    ``payloadDigest`` com o digest esperado do payload canônico).
    Para cada assinatura: confere algoritmo conhecido, presença do
    valor e — quando há digest esperado — recomputa o SHA-256 do
    payload canônico do SBOM e compara. O valor da assinatura
    nunca volta na saída. Assinaturas sem digest esperado são
    marcadas como ``estrutural`` (só presença conferida).
    """
    data = _require_sbom(sbom, "o SBOM")
    sigs = signatures if signatures is not None else data.get("signatures") or []
    if not isinstance(sigs, list):
        raise ValidationError("as assinaturas precisam ser uma lista",
                              field="signatures")
    if len(sigs) > _MAX_ITEMS:
        raise ValidationError("assinaturas demais para verificar",
                              field="signatures")
    payload = {k: v for k, v in data.items() if k != "signatures"}
    computed = hashlib.sha256(
        _canonical_json(payload).encode("utf-8")).hexdigest()
    findings: list[dict[str, Any]] = []
    checked = 0
    valid = 0
    for sig in sigs:
        if not isinstance(sig, dict):
            continue
        checked += 1
        ref = str(sig.get("ref") or sig.get("bom-ref") or sig.get("keyId")
                  or "?")
        algorithm = str(sig.get("algorithm") or sig.get("alg") or "").lower()
        value = sig.get("value") or sig.get("signature")
        if not algorithm:
            findings.append(_finding(
                "sbom_assinatura_sem_algoritmo", "medium", ref,
                "assinatura sem algoritmo declarado"))
            continue
        if algorithm not in ("sha256", "sha-256", "sha512", "sha-512",
                             "ed25519", "ecdsa", "rsa", "hmac-sha256"):
            findings.append(_finding(
                "sbom_assinatura_algoritmo_desconhecido", "low", ref,
                f"algoritmo de assinatura não reconhecido: {algorithm}"))
            continue
        if not value or not str(value).strip():
            findings.append(_finding(
                "sbom_assinatura_sem_valor", "high", ref,
                f"assinatura ({algorithm}) sem valor"))
            continue
        expected = sig.get("payloadDigest") or sig.get("digest")
        if expected:
            want = str(expected).removeprefix("sha256:").lower()
            if computed == want:
                valid += 1
            else:
                findings.append(_finding(
                    "sbom_assinatura_digest_divergente", "high", ref,
                    "digest do payload canônico diverge do digest "
                    "declarado na assinatura"))
        else:
            # Sem digest esperado: só a presença/estrutura foi conferida.
            valid += 1
            findings.append(_finding(
                "sbom_assinatura_sem_digest", "low", ref,
                f"assinatura ({algorithm}) presente, mas sem digest "
                "esperado para verificação criptográfica completa"))
    if not sigs:
        findings.append(_finding(
            "sbom_sem_assinaturas", "medium", "sbom",
            "SBOM sem nenhuma assinatura digital"))
    return {"signatures_checked": checked,
            "signatures_valid": valid,
            "payload_sha256": computed,
            "findings": findings,
            "finding_count": len(findings)}


def audit_sbom_completeness(sbom: Any) -> dict[str, Any]:
    """Sinaliza SBOMs sem campos obrigatórios como fornecedor e hash.

    Verifica o formato (CycloneDX ou SPDX), a presença de
    metadados (timestamp, ferramentas, componente raiz), e para
    cada componente: nome, versão, fornecedor/autor, ao menos um
    hash, ao menos uma licença e um identificador (purl, cpe ou
    bom-ref). Devolve a taxa de completude por campo.
    """
    data = _require_sbom(sbom, "o SBOM")
    findings: list[dict[str, Any]] = []
    bom_format = str(data.get("bomFormat") or "").lower()
    is_cyclonedx = bom_format == "cyclonedx" or "components" in data
    is_spdx = str(data.get("spdxVersion") or "").lower().startswith("spdx") \
        or "packages" in data
    if not is_cyclonedx and not is_spdx:
        findings.append(_finding(
            "sbom_formato_desconhecido", "high", "sbom",
            "formato de SBOM não reconhecido (nem CycloneDX nem SPDX)"))
    metadata = data.get("metadata") or {}
    if not isinstance(metadata, dict):
        metadata = {}
    if not metadata.get("timestamp") and not data.get("creationInfo"):
        findings.append(_finding(
            "sbom_sem_timestamp", "low", "sbom",
            "SBOM sem timestamp de criação nos metadados"))
    root = metadata.get("component") or {}
    if isinstance(root, dict) and root:
        if not root.get("name"):
            findings.append(_finding(
                "sbom_raiz_sem_nome", "medium", "sbom",
                "componente raiz sem nome"))
        if not root.get("supplier") and not root.get("author"):
            findings.append(_finding(
                "sbom_raiz_sem_fornecedor", "medium", "sbom",
                "componente raiz sem fornecedor/autor"))
    comps = _components(data)
    field_totals = {"name": 0, "version": 0, "supplier_or_author": 0,
                    "hash": 0, "license": 0, "identifier": 0}
    for comp in comps:
        name = str(comp.get("name") or comp.get("name", "?"))
        ref = str(comp.get("bom-ref") or comp.get("SPDXID") or name)
        if comp.get("name"):
            field_totals["name"] += 1
        else:
            findings.append(_finding(
                "sbom_componente_sem_nome", "high", ref,
                "componente sem nome"))
        if comp.get("version"):
            field_totals["version"] += 1
        else:
            findings.append(_finding(
                "sbom_componente_sem_versao", "medium", ref,
                "componente sem versão"))
        if comp.get("supplier") or comp.get("author"):
            field_totals["supplier_or_author"] += 1
        else:
            findings.append(_finding(
                "sbom_componente_sem_fornecedor", "medium", ref,
                "componente sem fornecedor/autor"))
        hashes = comp.get("hashes") or comp.get("checksums") or []
        if isinstance(hashes, dict):
            hashes = [{"alg": k, "content": v} for k, v in hashes.items()]
        if hashes:
            field_totals["hash"] += 1
        else:
            findings.append(_finding(
                "sbom_componente_sem_hash", "high", ref,
                "componente sem hash de integridade"))
        licenses = comp.get("licenses") or []
        if isinstance(licenses, dict):
            licenses = [licenses]
        has_license = bool(licenses) or bool(comp.get("licenseDeclared"))
        if has_license:
            field_totals["license"] += 1
        else:
            findings.append(_finding(
                "sbom_componente_sem_licenca", "low", ref,
                "componente sem licença declarada"))
        if comp.get("purl") or comp.get("cpe") or comp.get("bom-ref") \
                or comp.get("SPDXID") or comp.get("externalRefs"):
            field_totals["identifier"] += 1
        else:
            findings.append(_finding(
                "sbom_componente_sem_identificador", "medium", ref,
                "componente sem purl, cpe, bom-ref ou SPDXID"))
    total = max(len(comps), 1)
    completeness = {k: round(v / total, 3) for k, v in field_totals.items()}
    return {"format": "cyclonedx" if is_cyclonedx else
            "spdx" if is_spdx else "desconhecido",
            "components_checked": len(comps),
            "completeness": completeness,
            "findings": findings,
            "finding_count": len(findings)}


# ---------------------------------------------------------------------------
# CycloneDX e SPDX
# ---------------------------------------------------------------------------

def audit_cyclonedx_bom_refs(sbom: Any) -> dict[str, Any]:
    """Detecta referências bom-ref quebradas em CycloneDX.

    Verifica unicidade dos bom-refs (componente raiz, componentes e
    serviços), e se cada referência em ``dependencies`` e em
    ``vulnerabilities.affects`` aponta para um bom-ref existente.
    Referências ausentes, duplicadas ou vazias são sinalizadas.
    """
    data = _require_sbom(sbom, "o SBOM CycloneDX")
    findings: list[dict[str, Any]] = []
    refs: dict[str, int] = {}
    metadata = data.get("metadata") or {}
    if isinstance(metadata, dict):
        root = metadata.get("component") or {}
        if isinstance(root, dict) and root.get("bom-ref"):
            refs[str(root["bom-ref"])] = refs.get(str(root["bom-ref"]), 0) + 1
    for comp in _components(data):
        ref = comp.get("bom-ref")
        if ref:
            refs[str(ref)] = refs.get(str(ref), 0) + 1
    for service in data.get("services") or []:
        if isinstance(service, dict) and service.get("bom-ref"):
            ref = str(service["bom-ref"])
            refs[ref] = refs.get(ref, 0) + 1
    for ref, count in sorted(refs.items()):
        if count > 1:
            findings.append(_finding(
                "cyclonedx_bom_ref_duplicado", "high", ref,
                f"bom-ref aparece {count} vezes no SBOM"))
    if not refs:
        findings.append(_finding(
            "cyclonedx_sem_bom_ref", "medium", "sbom",
            "nenhum bom-ref declarado no SBOM CycloneDX"))
    broken = 0
    checked = 0
    for dep in data.get("dependencies") or []:
        if not isinstance(dep, dict):
            continue
        for key in ("ref", "dependsOn"):
            targets = dep.get(key)
            if isinstance(targets, str):
                targets = [targets]
            if not isinstance(targets, list):
                continue
            for target in targets:
                checked += 1
                if str(target) not in refs:
                    broken += 1
                    findings.append(_finding(
                        "cyclonedx_bom_ref_quebrado", "high", str(target),
                        f"referência em dependencies.{key} sem bom-ref "
                        "correspondente"))
    for vuln in data.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        vuln_id = str(vuln.get("id") or "?")
        for affect in vuln.get("affects") or []:
            if not isinstance(affect, dict):
                continue
            ref = affect.get("ref")
            if ref:
                checked += 1
                if str(ref) not in refs:
                    broken += 1
                    findings.append(_finding(
                        "cyclonedx_bom_ref_quebrado", "high", str(ref),
                        f"vulnerabilidade {vuln_id} afeta bom-ref "
                        "inexistente"))
    return {"bom_refs": len(refs),
            "references_checked": checked,
            "broken_references": broken,
            "findings": findings,
            "finding_count": len(findings)}


def _spdx_parse_tag_value(text: str) -> dict[str, Any]:
    """Parse mínimo de SPDX tag-value: pacotes e relacionamentos."""
    packages: list[str] = []
    relationships: list[dict[str, str]] = []
    current: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if key == "PackageName":
            current = value
            packages.append(value)
        elif key == "Relationship":
            parts = value.split()
            if len(parts) >= 3:
                relationships.append({"from": parts[0], "type": parts[1],
                                      "to": parts[2]})
    return {"packages": packages, "relationships": relationships}


def audit_spdx_relationships(sbom: Any) -> dict[str, Any]:
    """Sinaliza relações SPDX incompletas ou órfãs.

    Aceita SPDX JSON (dict) ou tag-value (texto). Verifica: presença
    de relação DESCRIBES a partir do documento (ou do pacote raiz),
    relações cujo alvo não existe entre os elementos declarados
    (pacotes, arquivos, documento) e elementos sem nenhuma relação
    (órfãos).
    """
    if isinstance(sbom, (str, bytes)):
        text = _require_text(sbom, "o SPDX tag-value")
        parsed = _spdx_parse_tag_value(text)
        elements = {"SPDXRef-DOCUMENT"} | {f"SPDXRef-Package-{p}"
                                           for p in parsed["packages"]}
        relationships = parsed["relationships"]
    else:
        data = _require_sbom(sbom, "o SBOM SPDX")
        elements = set()
        if data.get("SPDXID"):
            elements.add(str(data["SPDXID"]))
        for pkg in data.get("packages") or []:
            if isinstance(pkg, dict) and pkg.get("SPDXID"):
                elements.add(str(pkg["SPDXID"]))
        for file in data.get("files") or []:
            if isinstance(file, dict) and file.get("SPDXID"):
                elements.add(str(file["SPDXID"]))
        relationships = []
        for rel in data.get("relationships") or []:
            if isinstance(rel, dict):
                relationships.append({
                    "from": str(rel.get("spdxElementId") or ""),
                    "type": str(rel.get("relationshipType") or ""),
                    "to": str(rel.get("relatedSpdxElement") or "")})
    findings: list[dict[str, Any]] = []
    has_describes = any(
        rel["type"] in ("DESCRIBES", "DESCRIBED_BY")
        for rel in relationships)
    if not has_describes:
        findings.append(_finding(
            "spdx_sem_describes", "high", "SPDXRef-DOCUMENT",
            "documento SPDX sem relação DESCRIBES para o pacote raiz"))
    referenced: set[str] = set()
    for rel in relationships:
        for side in ("from", "to"):
            target = rel.get(side) or ""
            if target and target not in ("NOASSERTION", "NONE"):
                referenced.add(target)
                if target not in elements:
                    findings.append(_finding(
                        "spdx_relacao_orfa", "high", target,
                        f"relação {rel.get('type')} aponta para elemento "
                        "não declarado no documento"))
    orphans = sorted(e for e in elements
                     if e != "SPDXRef-DOCUMENT" and e not in referenced)
    for orphan in orphans:
        findings.append(_finding(
            "spdx_elemento_orfao", "medium", orphan,
            "elemento declarado sem nenhuma relação"))
    return {"elements": len(elements),
            "relationships_checked": len(relationships),
            "has_describes": has_describes,
            "orphans": orphans,
            "findings": findings,
            "finding_count": len(findings)}


# ---------------------------------------------------------------------------
# SWID, PURL e CPE
# ---------------------------------------------------------------------------

_SWID_NS = {"swid": "http://standards.iso.org/iso/19770/-2/2015/schema.xsd"}


def audit_swid_tags(text: Any) -> dict[str, Any]:
    """Detecta tags SWID sem identificação única.

    Faz parse do XML SWID (ISO/IEC 19770-2) e verifica cada
    ``SoftwareIdentity``: presença de ``tagId`` único, ``name``,
    ``version`` e ao menos uma ``Entity`` com papel (owner, licensor,
    tagCreator...). Tags sem tagId ou com tagId duplicado são
    sinalizadas.
    """
    xml_text = _require_text(text, "o XML SWID")
    findings: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValidationError(f"XML SWID inválido: {exc}", field="swid") from exc
    identities: list[dict[str, Any]] = []
    for element in root.iter():
        local = element.tag.rsplit("}", 1)[-1]
        if local != "SoftwareIdentity":
            continue
        tag_id = element.get("tagId")
        name = element.get("name")
        version = element.get("version")
        entities = []
        for child in element:
            child_local = child.tag.rsplit("}", 1)[-1]
            if child_local == "Entity":
                entities.append({"name": child.get("name"),
                                 "regid": child.get("regid"),
                                 "role": child.get("role")})
        identities.append({"tag_id": tag_id, "name": name,
                           "version": version, "entities": entities})
    seen: dict[str, int] = {}
    for identity in identities:
        tag_id = identity["tag_id"]
        ref = tag_id or identity["name"] or "?"
        if not tag_id:
            findings.append(_finding(
                "swid_sem_tag_id", "high", ref,
                "SoftwareIdentity sem tagId (identificação única)"))
        else:
            seen[tag_id] = seen.get(tag_id, 0) + 1
        if not identity["name"]:
            findings.append(_finding(
                "swid_sem_nome", "medium", ref,
                "SoftwareIdentity sem name"))
        if not identity["version"]:
            findings.append(_finding(
                "swid_sem_versao", "medium", ref,
                "SoftwareIdentity sem version"))
        if not identity["entities"]:
            findings.append(_finding(
                "swid_sem_entidade", "medium", ref,
                "SoftwareIdentity sem nenhuma Entity (papel)"))
    for tag_id, count in sorted(seen.items()):
        if count > 1:
            findings.append(_finding(
                "swid_tag_id_duplicado", "high", tag_id,
                f"tagId aparece {count} vezes no documento"))
    return {"tags_checked": len(identities),
            "unique_tag_ids": len(seen),
            "findings": findings,
            "finding_count": len(findings)}


def _parse_purl(value: str) -> dict[str, Any] | None:
    """Faz parse de um PURL (package-url); ``None`` se malformado."""
    match = _PURL_RE.match(value.strip())
    if not match:
        return None
    groups = match.groupdict()
    qualifiers: dict[str, str] = {}
    if groups.get("qualifiers"):
        for pair in groups["qualifiers"].split("&"):
            if "=" in pair:
                key, _, val = pair.partition("=")
                qualifiers[unquote(key).lower()] = unquote(val)
    return {"type": groups["type"].lower(),
            "namespace": groups.get("namespace"),
            "name": unquote(groups["name"]),
            "version": unquote(groups["version"]) if groups.get("version") else None,
            "qualifiers": qualifiers,
            "subpath": groups.get("subpath")}


def audit_purl_validity(sbom: Any) -> dict[str, Any]:
    """Sinaliza PURLs malformados ou sem versão em SBOMs.

    Verifica cada ``purl`` dos componentes (CycloneDX) ou das
    ``externalRefs`` SPDX: sintaxe ``pkg:tipo/nome@versão``,
    tipo conhecido, nome não vazio e presença de versão. PURLs sem
    versão são sinalizados como médios (a versão é obrigatória
    para rastrear vulnerabilidades).
    """
    data = _require_sbom(sbom, "o SBOM")
    findings: list[dict[str, Any]] = []
    checked = 0
    valid = 0
    for comp in _components(data):
        purls: list[str] = []
        if comp.get("purl"):
            purls.append(str(comp["purl"]))
        for ref in comp.get("externalRefs") or []:
            if isinstance(ref, dict) \
                    and str(ref.get("referenceType") or "").lower() == "purl":
                purls.append(str(ref.get("referenceLocator") or ""))
        name = str(comp.get("name") or comp.get("bom-ref") or "?")
        for purl in purls:
            if not purl:
                continue
            checked += 1
            parsed = _parse_purl(purl)
            if parsed is None:
                findings.append(_finding(
                    "purl_malformado", "high", name,
                    f"PURL malformado: {purl}"))
                continue
            if not parsed["version"]:
                findings.append(_finding(
                    "purl_sem_versao", "medium", name,
                    f"PURL sem versão: {purl}"))
                continue
            valid += 1
    if checked == 0:
        findings.append(_finding(
            "purl_ausente", "low", "sbom",
            "nenhum PURL encontrado nos componentes do SBOM"))
    return {"purls_checked": checked, "purls_valid": valid,
            "findings": findings,
            "finding_count": len(findings)}


def _validate_cpe(value: str) -> tuple[bool, str | None]:
    """Valida um CPE; devolve ``(válido, motivo)``."""
    if value.startswith("cpe:2.3:"):
        match = _CPE_23_RE.match(value)
        if not match:
            return False, "formato CPE 2.3 inválido"
        groups = match.groupdict()
        if groups["part"] not in ("a", "h", "o", "*"):
            return False, "parte do CPE 2.3 inválida"
        if not groups["vendor"] or groups["vendor"] == "*":
            return False, "CPE 2.3 sem fornecedor"
        if not groups["product"] or groups["product"] == "*":
            return False, "CPE 2.3 sem produto"
        return True, None
    if value.startswith("cpe:/"):
        if not _CPE_22_RE.match(value):
            return False, "formato CPE 2.2 inválido"
        return True, "cpe_2_2_desatualizado"
    return False, "não começa com cpe:2.3: nem cpe:/"


def audit_cpe_identifiers(sbom: Any) -> dict[str, Any]:
    """Detecta CPEs inválidos ou desatualizados em SBOMs.

    Verifica cada ``cpe`` dos componentes: sintaxe CPE 2.3
    (``cpe:2.3:parte:fornecedor:produto:versão:...``) com
    fornecedor e produto, ou CPE 2.2 (sinalizado como desatualizado,
    pois o formato 2.2 foi substituído pelo 2.3). CPEs com versão
    curinga (``*``) são sinalizados como médios.
    """
    data = _require_sbom(sbom, "o SBOM")
    findings: list[dict[str, Any]] = []
    checked = 0
    valid = 0
    for comp in _components(data):
        cpes: list[str] = []
        if comp.get("cpe"):
            cpes.append(str(comp["cpe"]))
        for ref in comp.get("externalRefs") or []:
            if isinstance(ref, dict) \
                    and str(ref.get("referenceType") or "").lower() == "cpe":
                cpes.append(str(ref.get("referenceLocator") or ""))
        name = str(comp.get("name") or comp.get("bom-ref") or "?")
        for cpe in cpes:
            if not cpe:
                continue
            checked += 1
            ok, reason = _validate_cpe(cpe)
            if not ok:
                findings.append(_finding(
                    "cpe_invalido", "high", name,
                    f"CPE inválido ({reason}): {cpe}"))
                continue
            if reason == "cpe_2_2_desatualizado":
                findings.append(_finding(
                    "cpe_2_2_desatualizado", "low", name,
                    f"CPE no formato 2.2 (desatualizado): {cpe}"))
                continue
            parts = cpe.split(":")
            if len(parts) > 5 and parts[5] in ("*", "-"):
                findings.append(_finding(
                    "cpe_versao_curinga", "medium", name,
                    f"CPE com versão curinga: {cpe}"))
                continue
            valid += 1
    if checked == 0:
        findings.append(_finding(
            "cpe_ausente", "low", "sbom",
            "nenhum CPE encontrado nos componentes do SBOM"))
    return {"cpes_checked": checked, "cpes_valid": valid,
            "findings": findings,
            "finding_count": len(findings)}
