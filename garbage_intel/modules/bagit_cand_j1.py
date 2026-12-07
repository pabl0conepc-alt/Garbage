"""Pacotes BagIt para arquivamento de evidências (grupo J, lote J03).

Implementação em memória da BagIt RFC 8493, só biblioteca padrão:
criação de pacote com manifesto SHA-256 e tagfiles, validação contra a
especificação e busca de arquivo remoto listado em ``fetch.txt`` — esta
última só com aprovação explícita do operador e rede liberada
(``offline_guard``), usando ``net.fetch`` com ``allowed_hosts``
explícito e ``FETCH`` injetável para testes.

O pacote é um dicionário em memória ``{"files": {caminho: bytes},
"tagfiles": {...}, "metadata": {...}}``; nada é escrito em disco por
este módulo.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timezone
from typing import Any

from .. import net
from ..errors import ValidationError
from ..net import FetchResult
from ..offline_guard import assert_network_allowed

FETCH: Callable[..., FetchResult] = net.fetch

__all__ = [
    "create_bagit_package",
    "validate_bagit_package",
    "add_bagit_tagfile",
    "fetch_bagit_remote_file",
]

_MAX_FILES = 10_000
_BAGIT_VERSION = "1.0"
_TAGFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\.txt$")
_MANIFEST_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _files_mapping(value: Any) -> dict[str, bytes]:
    if not isinstance(value, Mapping):
        raise ValidationError("files must be a mapping of path to bytes")
    out: dict[str, bytes] = {}
    for path, content in value.items():
        path = _text(path, "file path")
        if path.startswith("/") or ".." in path.split("/"):
            raise ValidationError(f"unsafe path: {path}")
        if isinstance(content, str):
            data = content.encode("utf-8")
        elif isinstance(content, (bytes, bytearray)):
            data = bytes(content)
        else:
            raise ValidationError("file content must be bytes or str")
        out[path] = data
    if len(out) > _MAX_FILES:
        raise ValidationError(f"package exceeds the {_MAX_FILES} file limit")
    return out


def _manifest_text(files: dict[str, bytes]) -> str:
    lines = [f"{_sha256(files[path])}  data/{path}" for path in sorted(files)]
    return "\n".join(lines) + ("\n" if lines else "")


def create_bagit_package(files: Any, *, metadata: Any = None) -> dict[str, Any]:
    """Cria pacote BagIt com manifest e metadados.

    Recebe os arquivos em memória ``{caminho: conteúdo}`` e gera o
    pacote: ``bagit.txt`` (versão 1.0, UTF-8), ``manifest-sha256.txt``
    com um SHA-256 por arquivo e ``bag-info.txt`` com os metadados
    (``Bagging-Date`` sempre presente). Devolve o pacote com os
    tagfiles, o manifesto em texto e a contagem de arquivos.
    """
    payload = _files_mapping(files)
    if metadata is not None and not isinstance(metadata, Mapping):
        raise ValidationError("metadata must be a mapping")
    info: dict[str, str] = {"Bagging-Date": datetime.now(timezone.utc).date().isoformat(),
                            "Bag-Software-Agent": "garbeige-bagit/1.0"}
    if metadata:
        for key, value in metadata.items():
            info[_text(key, "metadata key")] = str(value)
    bag_info = "".join(f"{key}: {value}\n" for key, value in sorted(info.items()))
    package = {
        "bagit_version": _BAGIT_VERSION,
        "files": payload,
        "tagfiles": {
            "bagit.txt": f"BagIt-Version: {_BAGIT_VERSION}\nTag-File-Character-Encoding: UTF-8\n",
            "bag-info.txt": bag_info,
        },
        "manifest": {"manifest-sha256.txt": _manifest_text(payload)},
        "metadata": info,
        "file_count": len(payload),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    return package


def validate_bagit_package(package: Any) -> dict[str, Any]:
    """Valida pacote BagIt contra a especificação.

    Confere: presença de ``bagit.txt`` com versão 1.0, manifesto
    SHA-256 com uma linha por arquivo, hash de cada arquivo conferindo
    com o manifesto, e ausência de arquivos fora do manifesto.
    Devolve ``{valid, errors, file_count, checked_files}``; erros são
    lista de texto, sem levantar exceção para pacote inválido.
    """
    errors: list[str] = []
    if not isinstance(package, Mapping):
        raise ValidationError("package must be a mapping created by create_bagit_package")
    tagfiles = package.get("tagfiles")
    if not isinstance(tagfiles, Mapping) or "bagit.txt" not in tagfiles:
        errors.append("missing bagit.txt")
    elif "BagIt-Version: 1.0" not in str(tagfiles["bagit.txt"]):
        errors.append("bagit.txt does not declare BagIt-Version: 1.0")
    files = package.get("files")
    if not isinstance(files, Mapping):
        errors.append("missing files mapping")
        files = {}
    manifest = package.get("manifest")
    manifest_text = ""
    if isinstance(manifest, Mapping):
        manifest_text = str(manifest.get("manifest-sha256.txt", ""))
    else:
        errors.append("missing manifest")
    expected: dict[str, str] = {}
    for line in manifest_text.splitlines():
        match = _MANIFEST_LINE_RE.match(line.strip())
        if not match:
            errors.append(f"malformed manifest line: {line!r}")
            continue
        expected[match.group(2)] = match.group(1)
    checked = 0
    for path, content in files.items():
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        digest = _sha256(data)
        manifest_path = f"data/{path}"
        if manifest_path not in expected:
            errors.append(f"file missing from manifest: {path}")
        elif expected[manifest_path] != digest:
            errors.append(f"hash mismatch for file: {path}")
        checked += 1
    for manifest_path in expected:
        if not manifest_path.startswith("data/"):
            errors.append(f"manifest entry outside data/: {manifest_path}")
        elif manifest_path[5:] not in files:
            errors.append(f"manifest entry without file: {manifest_path}")
    return {
        "valid": not errors,
        "errors": errors,
        "file_count": len(files),
        "checked_files": checked,
    }


def add_bagit_tagfile(package: Any, name: Any, content: Any) -> dict[str, Any]:
    """Adiciona tagfile com metadados ao pacote BagIt.

    O nome precisa terminar em ``.txt``, sem barras nem ``..`` (nada de
    travessia de caminho). O conteúdo é texto. Devolve o pacote com o
    tagfile adicionado (o manifesto de arquivos não muda).
    """
    if not isinstance(package, Mapping) or "tagfiles" not in package:
        raise ValidationError("package must be a mapping created by create_bagit_package")
    name = _text(name, "tagfile name")
    if not _TAGFILE_RE.match(name):
        raise ValidationError("tagfile name must be a plain .txt filename without slashes")
    if name in ("bagit.txt",):
        raise ValidationError("bagit.txt is managed by create_bagit_package")
    if not isinstance(content, str):
        raise ValidationError("tagfile content must be a string")
    package["tagfiles"][name] = content
    return package  # type: ignore[return-value]


def fetch_bagit_remote_file(
    url: Any,
    *,
    approved: bool = False,
    allowed_hosts: Any = None,
    max_bytes: int = 10 * 1024 * 1024,
) -> dict[str, Any]:
    """Busca arquivo remoto listado no fetch.txt, só com aprovação e rede liberada.

    Exige ``approved=True`` (aprovação explícita do operador) e rede
    liberada pelo ``offline_guard``; sem aprovação, levanta
    ``ValidationError`` sem tocar na rede. A busca usa ``FETCH``
    (injetável nos testes) com ``allowed_hosts`` explícito quando
    informado. Devolve url, status, tamanho e SHA-256 do conteúdo.
    """
    url = _text(url, "url")
    if not url.startswith("https://"):
        raise ValidationError("fetch url must start with https://")
    if not approved:
        raise ValidationError("remote fetch requires explicit operator approval (approved=True)")
    if allowed_hosts is not None:
        if isinstance(allowed_hosts, str):
            allowed_hosts = [allowed_hosts]
        allowed_hosts = [_text(host, "allowed host") for host in allowed_hosts]
    assert_network_allowed("bagit-fetch")
    result = FETCH(url, allowed_hosts=allowed_hosts, max_bytes=max_bytes)
    body = result.body if isinstance(result.body, bytes) else bytes(result.body)
    return {
        "url": url,
        "final_url": result.final_url,
        "status": result.status,
        "size_bytes": len(body),
        "sha256": _sha256(body),
        "body": body,
    }
