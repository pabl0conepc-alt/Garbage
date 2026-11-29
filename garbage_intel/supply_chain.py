"""Inspeção offline de cadeia de suprimentos e BOMs especializados.

Cobre os itens G-0676 a G-0700 do catálogo (área 14). Todas as funções
recebem dados fornecidos pelo operador (texto de workflow, manifests,
inventários, BOMs) e apenas os leem, normalizam e comparam. Nenhuma função
abre socket, executa código de projeto, baixa esquema, consulta registro ou
invoca `git`/`npm`/`cargo`. As verificações de assinatura são de *política*
sobre metadados declarados — não substituem verificação criptográfica.

Os resultados são ``@dataclass(frozen=True)`` leves com ``as_dict()`` e acesso
por chave, no mesmo estilo de :mod:`garbage_intel.sbom`, cujos ``Component`` e
``SbomDocument`` são reutilizados (somente leitura) pelos itens de filtro,
índice e diff de SBOM.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence
from urllib.parse import quote, urlparse

from .errors import ValidationError
from .sbom import (
    Component,
    SbomDocument,
    import_cyclonedx_json,
    import_cyclonedx_xml,
    import_spdx_json,
    import_spdx_rdf,
    import_spdx_tag_value,
)

__all__ = [
    # G-0676..G-0679
    "WorkflowFile", "WorkflowRevision", "WorkflowRepo", "WorkflowCatalog",
    "catalog_ci_workflows", "PermissionEntry", "PermissionReport",
    "analyze_workflow_permissions", "ActionRef", "list_action_refs",
    "find_mutable_action_refs", "ShaComparison", "compare_pinned_action_sha",
    # G-0680..G-0684
    "Dependency", "ManifestFile", "ManifestImport", "import_dependency_manifests",
    "DependencyChange", "LockfileDiff", "diff_lockfiles", "GitDependencyFinding",
    "find_git_dependencies_without_immutable_ref", "KNOWN_PUBLIC_REGISTRIES",
    "RegistryEntry", "RegistryInventory", "inventory_package_registries",
    "RegistryFinding", "find_undocumented_private_registries",
    # G-0685..G-0689
    "MetadataDifference", "MetadataComparison", "compare_package_metadata",
    "LicenseNotice", "recognize_license_notices", "scan_source_sbom",
    "component_origin", "annotate_component_origins",
    "OriginFinding", "OriginReport", "report_components_without_verifiable_origin",
    # G-0690..G-0694
    "BomComponent", "BomDocument", "import_hardware_inventory",
    "import_service_inventory", "CryptoAsset", "CryptoCatalog",
    "catalog_crypto_bom", "MlModel", "MlDataset", "MlBom", "import_ml_bom",
    "ComponentChange", "BomComparison", "compare_boms",
    # G-0695..G-0700
    "SignatureCheck", "SignaturePolicyReport", "check_signature_policy",
    "TransparencyAssessment", "assess_provenance_transparency",
    "filter_sbom_by_scope", "IndexEntry", "ComponentIndex",
    "build_component_index", "SbomTextDiff", "sbom_diff_text", "schema_fixtures",
]

_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_JOBS_RE = re.compile(r"^jobs:\s*(?:#.*)?$")
_PERMISSIONS_RE = re.compile(r"^(\s*)permissions:\s*(.*?)\s*(?:#.*)?$")
_KEY_RE = re.compile(r"^(\s+)([A-Za-z_][\w-]*)\s*:\s*(?:#.*)?$")
_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
_GIT_SPEC_RE = re.compile(r"git\+|git://|github:|git@|\.git(?:$|[?#])|^git\s", re.I)
_GIT_COMMIT_RE = re.compile(r"(?:@|[?&#](?:rev|commit|ref)=)([0-9a-fA-F]{7,40})(?:$|[#?&/\s])")
_LICENSE_FILENAME_RE = re.compile(
    r"^(LICENSE|LICENCE|COPYING|NOTICE|PATENTS|LEGAL|AUTHORS|THIRD[-_ ]?PARTY)", re.I
)

KNOWN_PUBLIC_REGISTRIES = frozenset({
    "registry.npmjs.org", "registry.yarnpkg.com", "npmjs.org", "pypi.org",
    "files.pythonhosted.org", "crates.io", "static.crates.io", "proxy.golang.org",
    "sum.golang.org", "github.com", "gitlab.com", "repo.maven.apache.org",
    "nuget.org", "registry.nuget.org",
})

KNOWN_LICENSE_IDS = (
    "MIT", "Apache-2.0", "GPL-3.0", "GPL-2.0", "AGPL-3.0", "LGPL-3.0",
    "LGPL-2.1", "BSD-3-Clause", "BSD-2-Clause", "ISC", "MPL-2.0", "EPL-2.0",
    "CC0-1.0", "Unlicense",
)

_LICENSE_HINTS = {
    "APACHE LICENSE": "Apache-2.0",
    "GNU AFFERO GENERAL PUBLIC LICENSE": "AGPL-3.0",
    "GNU GENERAL PUBLIC LICENSE": "GPL-2.0",
    "GNU LESSER GENERAL PUBLIC LICENSE": "LGPL-2.1",
    "MOZILLA PUBLIC LICENSE": "MPL-2.0",
    "PERMISSION IS HEREBY GRANTED, FREE OF CHARGE": "MIT",
    "REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS": "BSD-3-Clause",
}

_PURL_PREFIX = {
    "npm": "pkg:npm/", "pypi": "pkg:pypi/", "cargo": "pkg:cargo/",
    "go": "pkg:golang/", "generic": "pkg:generic/",
}

_PY_DIST_MAP = {
    "bs4": "beautifulsoup4", "yaml": "PyYAML", "PIL": "Pillow",
    "cv2": "opencv-python", "dateutil": "python-dateutil", "pkg_resources": "setuptools",
    "dotenv": "python-dotenv", "jwt": "PyJWT", "cryptography": "cryptography",
    "requests": "requests", "flask": "Flask", "django": "Django",
}

_JS_BUILTINS = frozenset({
    "fs", "path", "os", "util", "http", "https", "crypto", "events", "stream",
    "url", "buffer", "child_process", "assert", "net", "tls", "zlib", "process",
    "module", "querystring", "string_decoder", "timers", "worker_threads",
})


# ---------------------------------------------------------------------------
# Infraestrutura comum
# ---------------------------------------------------------------------------

def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    return str(value).strip()


def _as_text(data: Any, label: str) -> str:
    if isinstance(data, str):
        return data
    if isinstance(data, (bytes, bytearray)):
        try:
            return bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"{label} is not valid UTF-8") from exc
    raise ValidationError(f"{label} must be str or bytes")


def _as_object(data: Any, label: str) -> dict[str, Any]:
    if isinstance(data, Mapping):
        return dict(data)
    text = _as_text(data, label)
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"{label} is not valid JSON") from exc
    if not isinstance(value, dict):
        raise ValidationError(f"{label} must be a JSON object")
    return value


def _hex(value: Any) -> str:
    return _text(value).lower().replace("0x", "").replace(":", "").replace(" ", "")


def _is_hex_digest(value: str) -> bool:
    return bool(_SHA1_RE.fullmatch(value) or _HEX64_RE.fullmatch(value))


def _norm(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "-", _text(value).lower()).strip("-")


def _field_names(instance: Any) -> set[str]:
    return {item.name for item in fields(instance)}


def _serialize(value: Any) -> Any:
    if hasattr(value, "as_dict"):
        return value.as_dict()
    if isinstance(value, Mapping):
        return {str(key): _serialize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_serialize(item) for item in value]
    if isinstance(value, (dict, set)):
        return copy.deepcopy(value)
    return value


class _Record:
    """Mixin de serialização e leitura por chave para os resultados."""

    def as_dict(self) -> dict[str, Any]:
        return {item.name: _serialize(getattr(self, item.name)) for item in fields(self)}

    def __getitem__(self, key: str) -> Any:
        if key not in _field_names(self):
            raise KeyError(key)
        return getattr(self, key)

    def get(self, key: str, default: Any = None) -> Any:
        return getattr(self, key, default) if key in _field_names(self) else default


def _files_input(files: Any) -> list[tuple[str, str]]:
    """Aceita ``{path: texto}``, lista de pares ou lista de ``{"path", "content"}``."""
    if isinstance(files, (str, bytes, bytearray)):
        raise ValidationError("files must be a mapping or an iterable of files")
    result: list[tuple[str, str]] = []
    if isinstance(files, Mapping):
        for path, content in files.items():
            result.append((_text(path), _as_text(content, f"file {path}")))
        return result
    try:
        iterator = iter(files)
    except TypeError as exc:
        raise ValidationError("files must be a mapping or an iterable of files") from exc
    for item in iterator:
        if isinstance(item, Mapping):
            path = _text(item.get("path") or item.get("name"))
            content = _as_text(item.get("content") if item.get("content") is not None
                               else item.get("text", ""), f"file {path}")
            result.append((path, content))
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            result.append((_text(item[0]), _as_text(item[1], "file")))
        else:
            raise ValidationError("each file must be a pair or a mapping with path/content")
    return result


def _iter_records(data: Any, container_keys: Sequence[str], label: str) -> list[Mapping[str, Any]]:
    """Normaliza inventários em lista de registros, preservando mapas indexados."""
    if isinstance(data, (str, bytes, bytearray)):
        text = _as_text(data, label)
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"{label} is not valid JSON") from exc
    if isinstance(data, Mapping):
        for key in container_keys:
            value = data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, Mapping)]
            if isinstance(value, Mapping):
                return [
                    dict(item, inventory_key=str(index)) if isinstance(item, Mapping) else item
                    for index, item in value.items() if isinstance(item, Mapping)
                ]
        return [data]
    if isinstance(data, (list, tuple)):
        return [item for item in data if isinstance(item, Mapping)]
    raise ValidationError(f"{label} must be a mapping or a list of records")


def _safe_root(path: Any) -> Path:
    root = Path(path)
    if not root.exists() or not root.is_dir():
        raise ValidationError(f"directory not found: {root}")
    return root


def _walk_files(root: Path, *, names: set[str] | None = None,
                suffixes: set[str] | None = None, max_files: int = 1000) -> list[Path]:
    found: list[Path] = []
    seen = 0
    for candidate in root.rglob("*"):
        seen += 1
        if seen > max(1, max_files) * 4:
            break
        if candidate.is_symlink() or not candidate.is_file():
            continue
        if names is not None and candidate.name.lower() not in names:
            continue
        if suffixes is not None and candidate.suffix.lower() not in suffixes:
            continue
        found.append(candidate)
        if len(found) >= max(1, max_files):
            break
    return sorted(found)


def _read_text(path: Path, label: str) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValidationError(f"cannot read {label}: {path}") from exc


# ---------------------------------------------------------------------------
# G-0676 a G-0679 — workflows de CI
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class WorkflowFile(_Record):
    path: str
    sha256: str
    lines: int
    jobs: tuple[str, ...]
    uses: tuple[str, ...]
    permissions: int


@dataclass(frozen=True)
class WorkflowRevision(_Record):
    name: str
    workflows: tuple[WorkflowFile, ...]


@dataclass(frozen=True)
class WorkflowRepo(_Record):
    name: str
    revisions: tuple[WorkflowRevision, ...]


@dataclass(frozen=True)
class WorkflowCatalog(_Record):
    repositories: tuple[WorkflowRepo, ...]


def _job_names(text: str) -> tuple[str, ...]:
    names: list[str] = []
    in_jobs = False
    indent: int | None = None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if _JOBS_RE.match(line):
            in_jobs = True
            indent = None
            continue
        if not in_jobs:
            continue
        match = _KEY_RE.match(line)
        if not match:
            continue
        width = len(match.group(1))
        if indent is None:
            indent = width
        if width == indent:
            names.append(match.group(2))
    return tuple(dict.fromkeys(names))


def _iter_uses(text: str) -> Iterator[tuple[int, str]]:
    for number, line in enumerate(text.splitlines(), 1):
        match = _USES_RE.match(line)
        if match:
            yield number, match.group(1)


@dataclass(frozen=True)
class ActionRef(_Record):
    action: str
    ref: str
    kind: str
    line: int
    path: str
    mutable: bool


def list_action_refs(text: Any, path: str = "") -> tuple[ActionRef, ...]:
    """Lista referências ``uses:`` com classificação local/pinned/mutável."""
    body = _as_text(text, "workflow")
    refs: list[ActionRef] = []
    for number, value in _iter_uses(body):
        if value.startswith("./"):
            kind, action, ref = "local", value, ""
        elif value.startswith("docker://"):
            rest = value[len("docker://"):]
            action, separator, ref = rest.rpartition("@") if "@" in rest else (rest, "", "")
            if not separator:
                action, ref = rest, "(tag)"
            kind = "pinned" if ref.lower().startswith("sha256:") else "mutable"
        else:
            action, separator, ref = value.rpartition("@")
            if not separator:
                action, ref, kind = value, "", "missing-ref"
            else:
                kind = "pinned" if _SHA1_RE.fullmatch(ref) else "mutable"
        refs.append(ActionRef(action, ref, kind, number, _text(path),
                              kind in {"mutable", "missing-ref"}))
    return tuple(refs)


def find_mutable_action_refs(text: Any, path: str = "") -> tuple[ActionRef, ...]:
    """G-0678: apenas referências que podem mudar sem alterar o arquivo."""
    return tuple(item for item in list_action_refs(text, path) if item.mutable)


@dataclass(frozen=True)
class PermissionEntry(_Record):
    scope: str
    level: str
    owner: str
    line: int
    risky: bool


@dataclass(frozen=True)
class PermissionReport(_Record):
    entries: tuple[PermissionEntry, ...]
    write_scopes: tuple[str, ...]
    summary: dict[str, int]


def analyze_workflow_permissions(text: Any) -> PermissionReport:
    """G-0677: lê blocos ``permissions:`` sem executar o workflow."""
    lines = _as_text(text, "workflow").splitlines()
    entries: list[PermissionEntry] = []
    write_scopes: list[str] = []
    in_jobs = False
    job_indent: int | None = None
    current_job = ""
    index = 0
    while index < len(lines):
        line = lines[index]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        if _JOBS_RE.match(line):
            in_jobs, job_indent, current_job = True, None, ""
            index += 1
            continue
        if in_jobs:
            match = _KEY_RE.match(line)
            if match:
                width = len(match.group(1))
                if job_indent is None:
                    job_indent = width
                if width == job_indent:
                    current_job = match.group(2)
            elif not line[:1].isspace():
                in_jobs, job_indent, current_job = False, None, ""
        match = _PERMISSIONS_RE.match(line)
        if not match:
            index += 1
            continue
        indent = len(match.group(1))
        rest = match.group(2).strip()
        owner = current_job if (in_jobs and current_job and indent > 0) else "workflow"
        if rest in {"read-all", "write-all", "none"}:
            risky = rest == "write-all"
            entries.append(PermissionEntry("*", rest, owner, index + 1, risky))
            if risky:
                write_scopes.append(f"{owner}:*")
        elif rest:
            entries.append(PermissionEntry(rest, "unspecified", owner, index + 1, False))
        else:
            cursor = index + 1
            while cursor < len(lines):
                sub = lines[cursor]
                if not sub.strip() or sub.strip().startswith("#"):
                    cursor += 1
                    continue
                width = len(sub) - len(sub.lstrip())
                if width <= indent:
                    break
                item = re.match(r"^\s*([A-Za-z_][\w-]*)\s*:\s*([^\s#]+)", sub)
                if item:
                    scope, level = item.group(1), item.group(2)
                    risky = level in {"write", "write-all"}
                    entries.append(PermissionEntry(scope, level, owner, cursor + 1, risky))
                    if risky:
                        write_scopes.append(f"{owner}:{scope}")
                cursor += 1
            index = cursor
            continue
        index += 1
    summary = {
        "total": len(entries),
        "write": sum(1 for item in entries if item.risky),
        "owners": len({item.owner for item in entries}),
    }
    return PermissionReport(tuple(entries), tuple(dict.fromkeys(write_scopes)), summary)


@dataclass(frozen=True)
class ShaComparison(_Record):
    action: str
    pinned: str
    declared: str
    match: bool
    reason: str


def compare_pinned_action_sha(action: Any, pinned_sha: Any, vendor_sha: Any) -> ShaComparison:
    """G-0679: compara dois SHAs *fornecidos*; não consulta o fornecedor."""
    name = _text(action)
    pinned, declared = _hex(pinned_sha), _hex(vendor_sha)
    match = False
    if not pinned or not declared:
        reason = "missing"
    elif not _is_hex_digest(pinned) or not _is_hex_digest(declared):
        reason = "invalid"
    elif len(pinned) != len(declared):
        reason = "length-mismatch"
    else:
        match = pinned == declared
        reason = "match" if match else "mismatch"
    return ShaComparison(name, pinned, declared, match, reason)


def _workflow_file(path: str, content: str) -> WorkflowFile:
    refs = list_action_refs(content, path)
    return WorkflowFile(
        path=path,
        sha256=hashlib.sha256(content.encode("utf-8")).hexdigest(),
        lines=len(content.splitlines()),
        jobs=_job_names(content),
        uses=tuple(item.action for item in refs),
        permissions=len(analyze_workflow_permissions(content).entries),
    )


def catalog_ci_workflows(exported: Any) -> WorkflowCatalog:
    """G-0676: cataloga arquivos exportados por repositório e revisão."""
    if isinstance(exported, (str, bytes, bytearray)):
        exported = _as_object(exported, "exported workflows")
    entries: list[tuple[str, str, str, str]] = []
    if isinstance(exported, Mapping):
        for repo, revisions in exported.items():
            repository = _text(repo)
            if isinstance(revisions, Mapping):
                for revision, files in revisions.items():
                    label = _text(revision)
                    if isinstance(files, Mapping):
                        entries.extend(
                            (repository, label, _text(path), _as_text(content, f"workflow {path}"))
                            for path, content in files.items()
                        )
                    elif isinstance(files, (list, tuple)):
                        for item in files:
                            if not isinstance(item, Mapping):
                                raise ValidationError("workflow entries must be mappings")
                            entries.append((repository, label,
                                            _text(item.get("path")),
                                            _as_text(item.get("content", ""), "workflow")))
            elif isinstance(revisions, (list, tuple)):
                for item in revisions:
                    if not isinstance(item, Mapping):
                        raise ValidationError("workflow entries must be mappings")
                    entries.append((repository,
                                    _text(item.get("revision") or item.get("ref")),
                                    _text(item.get("path")),
                                    _as_text(item.get("content", ""), "workflow")))
    elif isinstance(exported, (list, tuple)):
        for item in exported:
            if not isinstance(item, Mapping):
                raise ValidationError("workflow entries must be mappings")
            entries.append((
                _text(item.get("repository") or item.get("repo")),
                _text(item.get("revision") or item.get("ref")),
                _text(item.get("path")),
                _as_text(item.get("content", ""), "workflow"),
            ))
    else:
        raise ValidationError("exported workflows must be a mapping or a list")

    repos: dict[str, dict[str, dict[str, str]]] = {}
    for repository, revision, path, content in entries:
        if not repository or not revision or not path:
            raise ValidationError("repository, revision and path are required")
        repos.setdefault(repository, {}).setdefault(revision, {})[path] = content

    result: list[WorkflowRepo] = []
    for repository in sorted(repos):
        revisions: list[WorkflowRevision] = []
        for revision in sorted(repos[repository]):
            files = tuple(_workflow_file(path, repos[repository][revision][path])
                          for path in sorted(repos[repository][revision]))
            revisions.append(WorkflowRevision(revision, files))
        result.append(WorkflowRepo(repository, tuple(revisions)))
    return WorkflowCatalog(tuple(result))


# ---------------------------------------------------------------------------
# G-0680 a G-0684 — manifests, lockfiles e registries
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Dependency(_Record):
    name: str
    version: str
    ecosystem: str
    scope: str
    source: str
    raw_spec: str
    extra: dict[str, Any] = field(default_factory=dict)


def _dep(name: Any, version: Any, ecosystem: str, scope: str, source: str,
         spec: Any, **extra: Any) -> Dependency:
    return Dependency(
        name=_text(name), version=_text(version), ecosystem=ecosystem,
        scope=scope, source=_text(source), raw_spec=_text(spec), extra=dict(extra),
    )


def _strip_spec(value: str) -> str:
    text = _text(value)
    text = re.sub(r"^[v^~<>=!\s]+", "", text)
    text = text.split()[0] if text else ""
    return text.split(",")[0]


def _pep508_dependency(spec: Any, scope: str, source: str) -> Dependency | None:
    text = _text(spec)
    if not text or text.startswith("#") or text.startswith("-"):
        return None
    if text.startswith(("git+", "git://", "http://", "https://")):
        match = re.search(r"[#&]egg=([A-Za-z0-9_.-]+)", text)
        name = match.group(1) if match else ""
        return _dep(name, "", "pypi", scope, source, text, url=text) if name else None
    match = re.match(r"^([A-Za-z0-9_.-]+)(\[[^\]]+\])?\s*(.*)$", text)
    if not match:
        return None
    name = match.group(1)
    rest = match.group(3) or ""
    version = _strip_spec(rest) if rest and not rest.startswith(("git+", "http")) else ""
    return _dep(name, version, "pypi", scope, source, text,
                extras=match.group(2) or "")


def _parse_package_json(text: str, source: str) -> list[Dependency]:
    data = _as_object(text, source)
    sections = {
        "dependencies": "production", "devDependencies": "development",
        "optionalDependencies": "production", "peerDependencies": "production",
    }
    deps: list[Dependency] = []
    for section, scope in sections.items():
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            raw = _text(spec)
            deps.append(_dep(name, _strip_spec(raw), "npm", scope, source, raw,
                             section=section))
    return deps


def _parse_pnpm(text: str, source: str) -> list[Dependency]:
    deps: list[Dependency] = []
    section = ""
    pattern = re.compile(r"^\s{2}/?((?:@[^/:\s]+/)?[^/@:\s]+)@([^:\s]+):\s*$")
    for line in _as_text(text, source).splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        header = re.match(r"^([A-Za-z][\w-]*):\s*$", line)
        if header and not line.startswith(" "):
            section = header.group(1)
            continue
        match = pattern.match(line)
        if match:
            scope = "development" if section in {"devDependencies", "dev"} else "production"
            deps.append(_dep(match.group(1), match.group(2), "npm", scope, source,
                             f"{match.group(1)}@{match.group(2)}", lock_section=section))
    return deps


def _parse_yarn(text: str, source: str) -> list[Dependency]:
    lines = _as_text(text, source).splitlines()
    deps: list[Dependency] = []
    for index, line in enumerate(lines):
        if not line or line[0].isspace() or not line.rstrip().endswith(":"):
            continue
        header = line.rstrip()[:-1]
        for key in [item.strip().strip('"') for item in header.split(",")]:
            if "@" not in key:
                continue
            name, _, spec = key.rpartition("@")
            if not name:
                continue
            version = ""
            for following in lines[index + 1:index + 9]:
                found = re.match(r'^\s+version\s+"([^"]+)"', following)
                if found:
                    version = found.group(1)
                    break
                if following and not following[0].isspace():
                    break
            deps.append(_dep(name, version, "npm", "production", source, spec))
    return deps


def _parse_cargo_manifest(text: str, source: str) -> list[Dependency]:
    deps: list[Dependency] = []
    section = ""
    scope = "production"
    for raw in _as_text(text, source).splitlines():
        line = raw.strip()
        header = re.match(r"^\[([^\]]+)\]", line)
        if header:
            section = header.group(1)
            scope = "development" if "dev" in section else "production"
            continue
        if not section.endswith("dependencies"):
            continue
        match = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.*)$", line)
        if not match:
            continue
        name, rest = match.group(1), match.group(2)
        found = re.search(r'version\s*=\s*"([^"]+)"', rest)
        version = found.group(1) if found else ""
        if not version:
            found = re.match(r'^"([^"]+)"', rest)
            version = found.group(1) if found else ""
        git = re.search(r'git\s*=\s*"([^"]+)"', rest)
        spec = git.group(1) if git else (version or rest)
        deps.append(_dep(name, version, "cargo", scope, source, spec,
                         git=git.group(1) if git else ""))
    return deps


def _parse_go_mod(text: str, source: str) -> list[Dependency]:
    deps: list[Dependency] = []
    in_block = False
    for raw in _as_text(text, source).splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line.startswith(")"):
            in_block = False
            continue
        if not (in_block or line.startswith("require ")):
            continue
        body = line[len("require "):] if line.startswith("require ") else line
        parts = body.split()
        if len(parts) < 2:
            continue
        deps.append(_dep(parts[0], parts[1], "go", "production", source, parts[1],
                         indirect="// indirect" in line))
    return deps


def _parse_go_sum(text: str, source: str) -> list[Dependency]:
    deps: list[Dependency] = []
    for line in _as_text(text, source).splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1].endswith("/go.mod"):
            continue
        deps.append(_dep(parts[0], parts[1], "go", "production", source, parts[1]))
    return deps


def _parse_requirements(text: str, source: str) -> list[Dependency]:
    scope = "development" if re.search(r"dev|test", source, re.I) else "production"
    deps: list[Dependency] = []
    for line in _as_text(text, source).splitlines():
        item = _pep508_dependency(line.split(";")[0], scope, source)
        if item:
            deps.append(item)
    return deps


def _quoted_items(line: str) -> list[str]:
    return re.findall(r'"([^"]+)"|\'([^\']+)\'', line)


def _parse_pyproject(text: str, source: str) -> list[Dependency]:
    section = ""
    group = "production"
    collecting = False
    deps: list[Dependency] = []
    for raw in _as_text(text, source).splitlines():
        line = raw.strip()
        header = re.match(r"^\[([^\]]+)\]", line)
        if header:
            section = header.group(1).strip()
            collecting = False
            continue
        if section == "project" and re.match(r"^dependencies\s*=", line):
            collecting = True
            group = "production"
        elif section == "project.optional-dependencies":
            named = re.match(r"^([A-Za-z0-9_-]+)\s*=", line)
            if named:
                group = "development"
                collecting = True
        if not collecting:
            continue
        for first, second in _quoted_items(line):
            item = _pep508_dependency(first or second, group, source)
            if item:
                deps.append(item)
        if line.endswith("]"):
            collecting = False
    return deps


def _parse_pipfile(text: str, source: str) -> list[Dependency]:
    deps: list[Dependency] = []
    scope = "production"
    for raw in _as_text(text, source).splitlines():
        line = raw.strip()
        header = re.match(r"^\[([^\]]+)\]", line)
        if header:
            section = header.group(1)
            scope = "development" if "dev" in section else "production"
            continue
        match = re.match(r"^([A-Za-z0-9_.-]+)\s*=\s*(.*)$", line)
        if not match:
            continue
        name, rest = match.group(1), match.group(2)
        found = re.search(r'version\s*=\s*"([^"]+)"', rest)
        version = found.group(1) if found else ""
        if not version:
            found = re.match(r'^"([^"]+)"', rest)
            version = found.group(1) if found else ""
        deps.append(_dep(name, version, "pypi", scope, source, version or rest))
    return deps


def _parse_npm_lock(text: str, source: str) -> list[Dependency]:
    data = _as_object(text, source)
    deps: list[Dependency] = []
    packages = data.get("packages")
    if isinstance(packages, dict):
        for path, info in packages.items():
            if not path:
                continue
            name = _text(path).split("node_modules/")[-1]
            if not name:
                continue
            version = _text(info.get("version")) if isinstance(info, Mapping) else ""
            scope = "development" if isinstance(info, Mapping) and info.get("dev") else "production"
            deps.append(_dep(name, version, "npm", scope, source, version))
    legacy = data.get("dependencies")
    if isinstance(legacy, dict) and not packages:
        for name, info in legacy.items():
            version = _text(info.get("version")) if isinstance(info, Mapping) else _text(info)
            deps.append(_dep(name, version, "npm", "production", source, version))
    return deps


def _parse_cargo_lock(text: str, source: str) -> list[Dependency]:
    deps: list[Dependency] = []
    for block in re.split(r"(?m)^\[\[package\]\]\s*$", _as_text(text, source))[1:]:
        name = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
        version = re.search(r'(?m)^version\s*=\s*"([^"]+)"', block)
        source_field = re.search(r'(?m)^source\s*=\s*"([^"]+)"', block)
        if not name:
            continue
        spec = source_field.group(1) if source_field else ""
        deps.append(_dep(name.group(1), version.group(1) if version else "",
                         "cargo", "production", source, spec,
                         git=spec if spec.startswith("git+") else ""))
    return deps


_MANIFEST_PARSERS = {
    "npm": _parse_package_json, "npm-lock": _parse_npm_lock, "pnpm": _parse_pnpm,
    "yarn": _parse_yarn, "cargo": _parse_cargo_manifest,
    "cargo-lock": _parse_cargo_lock, "go-mod": _parse_go_mod,
    "go-sum": _parse_go_sum, "pip": _parse_requirements,
    "pipfile": _parse_pipfile, "pyproject": _parse_pyproject,
}


def _detect_manifest(path: str) -> str:
    name = Path(path).name.lower()
    exact = {
        "package.json": "npm", "package-lock.json": "npm-lock",
        "pnpm-lock.yaml": "pnpm", "pnpm-workspace.yaml": "pnpm", "yarn.lock": "yarn",
        "cargo.toml": "cargo", "cargo.lock": "cargo-lock", "go.mod": "go-mod",
        "go.sum": "go-sum", "pipfile": "pipfile", "pyproject.toml": "pyproject",
        "requirements.txt": "pip",
    }
    if name in exact:
        return exact[name]
    if name.startswith("requirements") and name.endswith(".txt"):
        return "pip"
    return ""


@dataclass(frozen=True)
class ManifestFile(_Record):
    path: str
    format: str
    dependency_count: int
    error: str


@dataclass(frozen=True)
class ManifestImport(_Record):
    files: tuple[ManifestFile, ...]
    dependencies: tuple[Dependency, ...]


def import_dependency_manifests(files: Any) -> ManifestImport:
    """G-0680: lê manifests npm, pnpm, Yarn, Cargo, Go e Python."""
    records: list[ManifestFile] = []
    deps: list[Dependency] = []
    for path, content in _files_input(files):
        name = _detect_manifest(path)
        if not name:
            continue
        try:
            found = _MANIFEST_PARSERS[name](content, path)
        except ValidationError as exc:
            records.append(ManifestFile(path, name, 0, str(exc)))
            continue
        records.append(ManifestFile(path, name, len(found), ""))
        deps.extend(found)
    deps.sort(key=lambda item: (item.source, item.ecosystem, item.name, item.version))
    return ManifestImport(tuple(records), tuple(deps))


def _lock_versions(text: str, hint: str | None = None) -> dict[tuple[str, str], str]:
    stripped = text.strip()
    name = (hint or "").lower()
    if not name and stripped.startswith("{"):
        name = "npm-lock"
    if not name and "[[package]]" in stripped:
        name = "cargo-lock"
    if not name and re.search(r"(?m)^\S+\s+v?\d[\w.+-]*\s+h1:", stripped):
        name = "go-sum"
    if not name and re.search(r"(?m)^\s+\S+@\d", stripped):
        name = "pnpm"
    if not name and re.search(r"(?m)^\S+@\^?\d.*:$", stripped):
        name = "yarn"
    if name not in _MANIFEST_PARSERS:
        name = "pip"
    result: dict[tuple[str, str], str] = {}
    for item in _MANIFEST_PARSERS[name](text, "lockfile"):
        result[(item.name.lower(), item.ecosystem)] = item.version
    return result


@dataclass(frozen=True)
class DependencyChange(_Record):
    name: str
    ecosystem: str
    before: str
    after: str


@dataclass(frozen=True)
class LockfileDiff(_Record):
    added: tuple[Dependency, ...]
    removed: tuple[Dependency, ...]
    updated: tuple[DependencyChange, ...]
    unchanged_count: int


def diff_lockfiles(before: Any, after: Any, *, format: str | None = None) -> LockfileDiff:
    """G-0681: compara lockfiles fornecidos, sem consultar commits remotos."""
    old = _lock_versions(_as_text(before, "before lockfile"), format)
    new = _lock_versions(_as_text(after, "after lockfile"), format)
    added = tuple(_dep(name, version, ecosystem, "", "after", version)
                  for (name, ecosystem), version in sorted(new.items())
                  if (name, ecosystem) not in old)
    removed = tuple(_dep(name, version, ecosystem, "", "before", version)
                    for (name, ecosystem), version in sorted(old.items())
                    if (name, ecosystem) not in new)
    updated: list[DependencyChange] = []
    unchanged = 0
    for key in sorted(set(old) & set(new)):
        if old[key] != new[key]:
            updated.append(DependencyChange(key[0], key[1], old[key], new[key]))
        else:
            unchanged += 1
    return LockfileDiff(added, removed, tuple(updated), unchanged)


def _coerce_dep(value: Any) -> Dependency:
    if isinstance(value, Dependency):
        return value
    if isinstance(value, Mapping):
        extras = {key: item for key, item in value.items()
                  if key not in {"name", "version", "ecosystem", "scope", "source",
                                 "raw_spec", "spec", "extra", "purl", "url"}}
        extra = dict(value.get("extra") or {})
        if value.get("purl"):
            extra["purl"] = value["purl"]
        if value.get("url"):
            extra["url"] = value["url"]
        return _dep(value.get("name"), value.get("version"),
                    _text(value.get("ecosystem")) or "generic",
                    _text(value.get("scope")), _text(value.get("source")),
                    value.get("raw_spec") or value.get("spec") or "", **extra, **extras)
    raise ValidationError("dependencies must be Dependency objects or mappings")


def _dependency_urls(dep: Dependency) -> list[str]:
    values = [dep.raw_spec]
    for key in ("git", "url", "purl", "registry", "source_url", "downloadLocation"):
        value = dep.extra.get(key)
        if value:
            values.append(_text(value))
    return [value for value in values if value]


@dataclass(frozen=True)
class GitDependencyFinding(_Record):
    name: str
    ecosystem: str
    source: str
    spec: str
    reason: str


def find_git_dependencies_without_immutable_ref(dependencies: Iterable[Any]) -> tuple[GitDependencyFinding, ...]:
    """G-0682: dependências Git sem commit/revisão imutável declarado."""
    findings: list[GitDependencyFinding] = []
    for value in dependencies:
        dep = _coerce_dep(value)
        urls = _dependency_urls(dep)
        if not any(_GIT_SPEC_RE.search(item) for item in urls):
            continue
        if any(_GIT_COMMIT_RE.search(item) for item in urls):
            continue
        findings.append(GitDependencyFinding(
            dep.name, dep.ecosystem, dep.source, dep.raw_spec,
            "dependência Git sem commit imutável declarado",
        ))
    return tuple(findings)


def _registry_host(value: str) -> str:
    text = _text(value)
    if not text:
        return ""
    if text.startswith("pkg:"):
        prefixes = {
            "pkg:npm/": "registry.npmjs.org", "pkg:pypi/": "pypi.org",
            "pkg:cargo/": "crates.io", "pkg:golang/": "proxy.golang.org",
            "pkg:maven/": "repo.maven.apache.org", "pkg:nuget/": "nuget.org",
        }
        for prefix, host in prefixes.items():
            if text.lower().startswith(prefix):
                return host
        return ""
    git_host = re.match(r"git@([^:\s/]+):", text)
    if git_host:
        return git_host.group(1).lower()
    parsed = urlparse(text if "://" in text else f"//{text}")
    host = (parsed.hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]
    return host


@dataclass(frozen=True)
class RegistryEntry(_Record):
    host: str
    known: bool
    ecosystems: tuple[str, ...]
    components: tuple[str, ...]
    count: int


@dataclass(frozen=True)
class RegistryInventory(_Record):
    entries: tuple[RegistryEntry, ...]


def inventory_package_registries(dependencies: Iterable[Any]) -> RegistryInventory:
    """G-0683: inventaria hosts de registro a partir dos dados declarados."""
    hosts: dict[str, dict[str, Any]] = {}
    for value in dependencies:
        dep = _coerce_dep(value)
        for item in _dependency_urls(dep):
            host = _registry_host(item)
            if not host:
                continue
            entry = hosts.setdefault(host, {"eco": set(), "names": set()})
            if dep.ecosystem:
                entry["eco"].add(dep.ecosystem)
            if dep.name:
                entry["names"].add(dep.name)
    entries = tuple(
        RegistryEntry(host, host in KNOWN_PUBLIC_REGISTRIES,
                      tuple(sorted(data["eco"])), tuple(sorted(data["names"])),
                      len(data["names"]))
        for host, data in sorted(hosts.items())
    )
    return RegistryInventory(entries)


@dataclass(frozen=True)
class RegistryFinding(_Record):
    host: str
    reason: str
    components: tuple[str, ...]


def _host_documented(host: str, documented: Iterable[Any]) -> bool:
    for entry in documented:
        pattern = _text(entry).lower()
        if pattern == host:
            return True
        if pattern.startswith("*.") and host.endswith(pattern[1:]):
            return True
    return False


def find_undocumented_private_registries(
    dependencies: Iterable[Any], documented_hosts: Iterable[Any] = ()
) -> tuple[RegistryFinding, ...]:
    """G-0684: registros não públicos e não documentados pelo proprietário."""
    findings: list[RegistryFinding] = []
    for entry in inventory_package_registries(dependencies).entries:
        if entry.known or _host_documented(entry.host, documented_hosts):
            continue
        private = (
            re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", entry.host) is not None
            or entry.host in {"localhost"}
            or entry.host.endswith((".local", ".internal", ".corp", ".lan", ".home"))
        )
        reason = ("registro privado sem origem documentada" if private
                  else "registro desconhecido sem origem documentada")
        findings.append(RegistryFinding(entry.host, reason, entry.components))
    return tuple(findings)


# ---------------------------------------------------------------------------
# G-0685 a G-0689 — metadados, licenças, scan de fonte e origem
# ---------------------------------------------------------------------------

_METADATA_FIELDS = (
    "name", "version", "description", "license", "homepage", "repository",
    "author", "maintainers", "keywords",
)
_RISKY_METADATA = {"name", "version", "repository", "license"}


def _metadata_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        for key in ("url", "name", "value"):
            if key in value:
                return _metadata_value(value[key])
        return {str(key): _metadata_value(item) for key, item in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return sorted(_metadata_value(item) for item in value)
    return _text(value)


@dataclass(frozen=True)
class MetadataDifference(_Record):
    field: str
    published: Any
    repository: Any
    status: str
    risky: bool


@dataclass(frozen=True)
class MetadataComparison(_Record):
    differences: tuple[MetadataDifference, ...]
    consistent: bool
    uncompared: tuple[str, ...]


def compare_package_metadata(published: Any, repository: Any) -> MetadataComparison:
    """G-0685: compara metadados *fornecidos*; não publica nem consulta nada."""
    first = _as_object(published, "published metadata")
    second = _as_object(repository, "repository metadata")
    differences: list[MetadataDifference] = []
    for key in _METADATA_FIELDS:
        has_first, has_second = key in first, key in second
        if not has_first and not has_second:
            continue
        if not has_first:
            differences.append(MetadataDifference(key, None, _metadata_value(second[key]),
                                                   "missing-in-published", False))
            continue
        if not has_second:
            differences.append(MetadataDifference(key, _metadata_value(first[key]), None,
                                                   "missing-in-repository", False))
            continue
        left, right = _metadata_value(first[key]), _metadata_value(second[key])
        status = "match" if left == right else "mismatch"
        differences.append(MetadataDifference(key, left, right, status,
                                               key in _RISKY_METADATA and status == "mismatch"))
    uncompared = tuple(sorted((set(first) | set(second)) - set(_METADATA_FIELDS)))
    return MetadataComparison(tuple(differences),
                              all(item.status in {"match", "missing-in-published",
                                                  "missing-in-repository"}
                                  for item in differences),
                              uncompared)


@dataclass(frozen=True)
class LicenseNotice(_Record):
    path: str
    kind: str
    spdx_ids: tuple[str, ...]
    sha256: str
    size: int


def _notice_kind(name: str) -> str:
    upper = name.upper()
    if "THIRD" in upper:
        return "third-party"
    for token in ("COPYING", "NOTICE", "PATENTS", "LEGAL", "AUTHORS", "LICENCE", "LICENSE"):
        if token in upper:
            return token.lower()
    return "license"


def recognize_license_notices(path: Any, *, max_files: int = 500) -> tuple[LicenseNotice, ...]:
    """G-0686: reconhece arquivos/LICENSE/NOTICE em um diretório fornecido."""
    root = _safe_root(path)
    notices: list[LicenseNotice] = []
    found = 0
    for candidate in root.rglob("*"):
        if found >= max(1, max_files):
            break
        if candidate.is_symlink() or not candidate.is_file():
            continue
        if not _LICENSE_FILENAME_RE.match(candidate.name):
            continue
        relative = candidate.relative_to(root).as_posix()
        try:
            data = candidate.read_bytes()[:131072]
        except OSError as exc:
            raise ValidationError(f"cannot read license notice: {candidate}") from exc
        text = data.decode("utf-8", errors="replace")
        upper = text.upper()
        ids = {license_id for license_id in KNOWN_LICENSE_IDS
               if re.search(r"\b" + re.escape(license_id) + r"\b", text, re.I)}
        for hint, license_id in _LICENSE_HINTS.items():
            if hint in upper:
                ids.add(license_id)
        notices.append(LicenseNotice(relative, _notice_kind(candidate.name),
                                     tuple(sorted(ids)), hashlib.sha256(data).hexdigest(),
                                     len(data)))
        found += 1
    return tuple(sorted(notices, key=lambda item: item.path))


def _purl_for(name: str, version: str, ecosystem: str) -> str:
    prefix = _PURL_PREFIX.get(ecosystem, _PURL_PREFIX["generic"])
    encoded = quote(name.lower().replace(" ", "-"), safe="@._-/")
    return prefix + encoded + (f"@{version}" if version else "")


def _component_from(value: Any) -> Component:
    if isinstance(value, Component):
        return value
    if isinstance(value, Mapping):
        extra = dict(value.get("extra") or {})
        hashes = tuple(tuple(item) for item in (value.get("hashes") or ()))
        licenses = tuple(value.get("licenses") or ())
        return Component(
            name=_text(value.get("name")), version=_text(value.get("version")),
            purl=_text(value.get("purl")), hashes=hashes, licenses=licenses,
            supplier=_text(value.get("supplier")), extra=extra,
        )
    raise ValidationError("components must be Component objects or mappings")


def scan_source_sbom(path: Any, *, project_name: str = "",
                     max_files: int = 1000) -> SbomDocument:
    """G-0687/G-0688: SBOM inferido por leitura estática, sem executar código."""
    root = _safe_root(path)
    manifest_names = {
        "package.json", "package-lock.json", "pnpm-lock.yaml", "pnpm-workspace.yaml",
        "yarn.lock", "cargo.toml", "cargo.lock", "go.mod", "go.sum", "pipfile",
        "pyproject.toml", "requirements.txt",
    }
    manifest_paths = [
        item for item in _walk_files(root, names=manifest_names, max_files=max_files)
        if _detect_manifest(item.name) or item.name.lower().startswith("requirements")
    ]
    declared: list[Dependency] = []
    for manifest in manifest_paths:
        try:
            declared.extend(import_dependency_manifests({str(manifest): _read_text(manifest, "manifest")}).dependencies)
        except ValidationError:
            continue

    python_files = _walk_files(root, suffixes={".py"}, max_files=max_files)
    local_modules = {item.stem for item in python_files}
    stdlib = set(getattr(sys, "stdlib_module_names", ()))
    inferred: list[Dependency] = []
    for source in python_files:
        try:
            tree = ast.parse(_read_text(source, "source"), filename=str(source))
        except (SyntaxError, ValidationError):
            continue
        for node in ast.walk(tree):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                modules = [node.module]
            for module in modules:
                top = module.split(".")[0]
                if top in stdlib or top in local_modules or top.startswith("_"):
                    continue
                name = _PY_DIST_MAP.get(top, top)
                inferred.append(_dep(name, "", "pypi", "production", str(source), module,
                                     inferred_from=top))

    js_suffixes = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
    for source in _walk_files(root, suffixes=js_suffixes, max_files=max_files):
        text = _read_text(source, "source")
        packages = re.findall(r"(?:require\(\s*|from\s+|import\s+)['\"]([^'\"]+)['\"]", text)
        for value in packages:
            if value.startswith(".") or "/" in value.lstrip("@") and not value.startswith("@"):
                continue
            parts = value.split("/")
            name = "/".join(parts[:2]) if value.startswith("@") else parts[0]
            if not name or name in _JS_BUILTINS:
                continue
            inferred.append(_dep(name, "", "npm", "production", str(source), value,
                                 inferred_from=value))

    merged: dict[tuple[str, str], Dependency] = {
        (item.name.lower(), item.version): item for item in inferred
    }
    for item in declared:
        merged[(item.name.lower(), item.version)] = item
    components: list[Component] = []
    for item in sorted(merged.values(), key=lambda dep: (dep.name.lower(), dep.version)):
        components.append(Component(
            name=item.name, version=item.version,
            purl=_purl_for(item.name, item.version, item.ecosystem),
            hashes=(), licenses=(), supplier="",
            extra={"origin": "declared" if item in declared else "inferred",
                   "scope": item.scope, "source": item.source,
                   "ecosystem": item.ecosystem, "raw_spec": item.raw_spec},
        ))
    return SbomDocument(
        format="source-scan", version="1", name=_text(project_name) or root.name,
        components=tuple(components),
        extra={"root": str(root), "declared_count": len(declared),
               "inferred_count": sum(1 for item in components
                                     if item.extra.get("origin") == "inferred")},
    )


def component_origin(component: Any) -> str:
    """G-0688: ``declared``, ``inferred`` ou ``unknown`` para um componente."""
    item = _component_from(component)
    origin = _text(item.extra.get("origin")).lower()
    return origin if origin in {"declared", "inferred"} else "unknown"


def annotate_component_origins(
    components: Iterable[Any], *, inferred: Iterable[Any] = (),
    declared: Iterable[Any] = (),
) -> tuple[Component, ...]:
    """G-0688: marca explicitamente a origem de cada componente."""
    inferred_names = {_norm(item) for item in inferred}
    declared_names = {_norm(item) for item in declared}
    result: list[Component] = []
    for value in components:
        item = _component_from(value)
        if _norm(item.name) in declared_names and _norm(item.name) not in inferred_names:
            origin = "declared"
        elif _norm(item.name) in inferred_names and _norm(item.name) not in declared_names:
            origin = "inferred"
        else:
            origin = component_origin(item)
        extra = copy.deepcopy(item.extra)
        extra["origin"] = origin
        result.append(Component(item.name, item.version, item.purl, item.hashes,
                                item.licenses, item.supplier, extra))
    return tuple(result)


@dataclass(frozen=True)
class OriginFinding(_Record):
    name: str
    version: str
    origin: str
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class OriginReport(_Record):
    total: int
    verifiable_count: int
    findings: tuple[OriginFinding, ...]


def report_components_without_verifiable_origin(components: Iterable[Any]) -> OriginReport:
    """G-0689: componentes sem origem declarada e evidência mínima."""
    findings: list[OriginFinding] = []
    verifiable = 0
    total = 0
    for value in components:
        item = _component_from(value)
        total += 1
        origin = component_origin(item)
        reasons: list[str] = []
        if origin == "inferred":
            reasons.append("inferido por scanner")
        elif origin == "unknown":
            reasons.append("origem não declarada")
        if not item.purl:
            reasons.append("sem purl")
        if not item.hashes:
            reasons.append("sem hash")
        if not item.supplier:
            reasons.append("sem fornecedor")
        if origin == "declared" and (item.purl or item.hashes):
            verifiable += 1
        else:
            findings.append(OriginFinding(item.name, item.version, origin, tuple(reasons)))
    return OriginReport(total, verifiable, tuple(findings))


# ---------------------------------------------------------------------------
# G-0690 a G-0694 — HBOM, SaaSBOM, CBOM, ML-BOM e comparação
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BomComponent(_Record):
    kind: str
    name: str
    version: str
    identifiers: dict[str, Any]
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class BomDocument(_Record):
    kind: str
    name: str
    components: tuple[BomComponent, ...]
    source: str
    extra: dict[str, Any] = field(default_factory=dict)


def _bom_component(record: Mapping[str, Any], kind: str, name_keys: Sequence[str],
                   version_keys: Sequence[str], id_keys: Sequence[str]) -> BomComponent:
    name = next((_text(record.get(key)) for key in name_keys if _text(record.get(key))), "")
    version = next((_text(record.get(key)) for key in version_keys if _text(record.get(key))), "")
    identifiers = {key: _metadata_value(record[key]) for key in id_keys if record.get(key) not in (None, "")}
    used = set(name_keys) | set(version_keys) | set(id_keys) | {"type", "kind"}
    extra = {key: copy.deepcopy(value) for key, value in record.items() if key not in used}
    return BomComponent(kind or _text(record.get("type")), name, version, identifiers, extra)


def import_hardware_inventory(data: Any) -> BomDocument:
    """G-0690: normaliza inventário de hardware em HBOM simplificado."""
    records = _iter_records(data, ("assets", "hardware", "devices", "components", "items"),
                            "hardware inventory")
    components = tuple(sorted((
        _bom_component(record, "hardware",
                       ("name", "asset", "device", "model", "hostname"),
                       ("firmware", "version", "revision"),
                       ("manufacturer", "vendor", "serial", "serialNumber", "partNumber", "model", "tag"))
        for record in records
    ), key=lambda item: (item.kind, item.name)))
    source = data.get("source") if isinstance(data, Mapping) else ""
    return BomDocument("HBOM", _text(source) or "hardware", components, "local-inventory",
                       {"record_count": len(records)})


def import_service_inventory(data: Any) -> BomDocument:
    """G-0691: normaliza inventário de serviços em SaaSBOM simplificado."""
    records = _iter_records(data, ("services", "saas", "apps", "components", "items"),
                            "service inventory")
    components = tuple(sorted((
        _bom_component(record, "service",
                       ("name", "service", "app", "application"),
                       ("version", "plan", "tier"),
                       ("vendor", "provider", "region", "endpoint", "dataClassification",
                        "account", "environment"))
        for record in records
    ), key=lambda item: (item.kind, item.name)))
    source = data.get("source") if isinstance(data, Mapping) else ""
    return BomDocument("SaaSBOM", _text(source) or "services", components, "local-inventory",
                       {"record_count": len(records)})


@dataclass(frozen=True)
class CryptoAsset(_Record):
    name: str
    category: str
    algorithm: str
    primitive: str
    strength: str
    mode: str
    extra: dict[str, Any] = field(default_factory=dict)


def catalog_crypto_bom(data: Any) -> "CryptoCatalog":
    """G-0692: cataloga algoritmos, bibliotecas e protocolos declarados em CBOM."""
    records = _iter_records(data, ("components", "cryptographicAssets", "assets", "items"), "CBOM")
    catalog: dict[str, list[CryptoAsset]] = {
        "algorithms": [], "libraries": [], "protocols": [], "other": [],
    }
    algorithms = {
        "AES", "RSA", "ECDSA", "ECDH", "Ed25519", "SHA-1", "SHA-256", "SHA-512",
        "SHA3-256", "HMAC", "MD5", "Blowfish", "ChaCha20", "Scrypt", "Argon2", "PBKDF2",
    }
    libraries = {"openssl", "libsodium", "bouncycastle", "golang.org/x/crypto", "cryptography", "mbedtls"}
    protocols = {"TLS", "SSL", "IPsec", "SSH", "HTTPS", "WPA2", "WPA3", "PGP", "Signal"}
    for record in records:
        props = record.get("cryptoProperties")
        props = props if isinstance(props, Mapping) else {}
        name = _text(record.get("name"))
        asset_type = _text(props.get("assetType") or record.get("type")).lower()
        algorithm = _text(props.get("algorithm") or record.get("algorithm"))
        primitive = _text(props.get("primitive"))
        strength = _text(props.get("strength") or props.get("keyLength"))
        mode = _text(props.get("mode"))
        if "algorithm" in asset_type or algorithm in algorithms or name in algorithms:
            category = "algorithms"
        elif "protocol" in asset_type or name in protocols or algorithm in protocols:
            category = "protocols"
        elif "library" in asset_type or "implementation" in asset_type or name.lower() in libraries:
            category = "libraries"
        else:
            category = "other"
        extra = {key: copy.deepcopy(value) for key, value in record.items()
                 if key not in {"name", "type", "cryptoProperties", "algorithm"}}
        catalog[category].append(CryptoAsset(name, category, algorithm, primitive,
                                             strength, mode, extra))
    for key in catalog:
        catalog[key].sort(key=lambda item: item.name)
    return CryptoCatalog(*(tuple(catalog[key]) for key in
                           ("algorithms", "libraries", "protocols", "other")),
                         {key: len(value) for key, value in catalog.items()})


@dataclass(frozen=True)
class CryptoCatalog(_Record):
    algorithms: tuple[CryptoAsset, ...]
    libraries: tuple[CryptoAsset, ...]
    protocols: tuple[CryptoAsset, ...]
    other: tuple[CryptoAsset, ...]
    summary: dict[str, int]


@dataclass(frozen=True)
class MlModel(_Record):
    name: str
    version: str
    framework: str
    dataset: str
    training: dict[str, Any]
    hashes: tuple[tuple[str, str], ...]
    licenses: tuple[str, ...]
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class MlDataset(_Record):
    name: str
    version: str
    source: str
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class MlBom(_Record):
    models: tuple[MlModel, ...]
    datasets: tuple[MlDataset, ...]
    extra: dict[str, Any] = field(default_factory=dict)


def import_ml_bom(data: Any) -> MlBom:
    """G-0693: inventaria modelos e metadados de treinamento de ML-BOM."""
    records = _iter_records(data, ("components", "models", "artifacts", "items"), "ML-BOM")
    models: list[MlModel] = []
    datasets: list[MlDataset] = []
    for record in records:
        kind = _text(record.get("type") or record.get("kind")).lower()
        training = record.get("training")
        if isinstance(training, Mapping):
            training = copy.deepcopy(dict(training))
        else:
            training = {}
        name = _text(record.get("name"))
        if kind in {"dataset", "ml-dataset"} or ("dataset" in kind and not training):
            datasets.append(MlDataset(
                name, _text(record.get("version")),
                _text(record.get("source") or training.get("source")),
                {key: copy.deepcopy(value) for key, value in record.items()
                 if key not in {"name", "version", "source", "type", "kind"}},
            ))
            continue
        hashes = tuple(
            (key.lower(), _text(value))
            for key, value in (record.get("hashes") or {}).items()
        ) if isinstance(record.get("hashes"), Mapping) else ()
        licenses = tuple(_text(item) for item in (record.get("licenses") or ()) if _text(item))
        models.append(MlModel(
            name, _text(record.get("version")),
            _text(record.get("framework") or training.get("framework")),
            _text(training.get("dataset") or record.get("dataset")),
            training, hashes, licenses,
            {key: copy.deepcopy(value) for key, value in record.items()
             if key not in {"name", "version", "framework", "dataset", "hashes",
                            "licenses", "training", "type", "kind"}},
        ))
    models.sort(key=lambda item: (item.name, item.version))
    datasets.sort(key=lambda item: (item.name, item.version))
    return MlBom(tuple(models), tuple(datasets), {"record_count": len(records)})


def _document_components(value: Any) -> list[Component]:
    if isinstance(value, Mapping):
        return [_component_from(item) for item in (value.get("components") or ())]
    if isinstance(value, SbomDocument) or isinstance(value, BomDocument):
        return [_component_from(item) for item in value.components]
    try:
        return [_component_from(item) for item in value]
    except TypeError as exc:
        raise ValidationError("BOM input must be a document, mapping or iterable") from exc


def _component_key(component: Component) -> str:
    if component.purl:
        return _text(component.purl).lower()
    return f"{component.name.lower()}@{component.version.lower()}"


def _component_identity(component: Component) -> str:
    """Identidade estável do componente, sem a versão, para comparação de BOMs."""
    if component.purl:
        return _text(component.purl).lower().split("@", 1)[0]
    return component.name.lower()


@dataclass(frozen=True)
class ComponentChange(_Record):
    name: str
    before_version: str
    after_version: str
    key: str


@dataclass(frozen=True)
class BomComparison(_Record):
    added: tuple[Component, ...]
    removed: tuple[Component, ...]
    changed: tuple[ComponentChange, ...]
    common_count: int
    summary: dict[str, int]


def compare_boms(release: Any, build: Any) -> BomComparison:
    """G-0694: divergências entre BOM de release e BOM de build."""
    after = {_component_identity(item): item for item in _document_components(release)}
    before = {_component_identity(item): item for item in _document_components(build)}
    added = tuple(after[key] for key in sorted(set(after) - set(before)))
    removed = tuple(before[key] for key in sorted(set(before) - set(after)))
    changed = tuple(
        ComponentChange(after[key].name, before[key].version, after[key].version, key)
        for key in sorted(set(after) & set(before))
        if before[key].version != after[key].version
    )
    common = len(set(after) & set(before)) - len(changed)
    return BomComparison(added, removed, changed, common, {
        "added": len(added), "removed": len(removed),
        "changed": len(changed), "common": common,
    })


# ---------------------------------------------------------------------------
# G-0695 a G-0700 — política, transparência, filtro, índice, diff e fixtures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SignatureCheck(_Record):
    name: str
    compliant: bool
    reasons: tuple[str, ...]
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class SignaturePolicyReport(_Record):
    results: tuple[SignatureCheck, ...]
    compliant: bool
    checked_count: int


def check_signature_policy(artifacts: Any, policy: Any) -> SignaturePolicyReport:
    """G-0695: conformidade declarada com política de assinatura obrigatória.

    A função não verifica criptograficamente a assinatura: ela avalia os
    metadados fornecidos (``status``, ``key_id``, ``algorithm``, ``signer``).
    """
    rules = _as_object(policy, "signature policy")
    if isinstance(artifacts, Mapping):
        items = [dict(value, name=key) if isinstance(value, Mapping) else {"name": key, "signature": value}
                 for key, value in artifacts.items()]
    elif isinstance(artifacts, (list, tuple)):
        items = [dict(item) for item in artifacts if isinstance(item, Mapping)]
    else:
        raise ValidationError("artifacts must be a mapping or a list of records")
    required = bool(rules.get("required", True))
    allowed_keys = {_text(item) for item in (rules.get("allowed_key_ids") or ())}
    algorithms = {_text(item).lower() for item in (rules.get("required_algorithms") or ())}
    signers = {_text(item) for item in (rules.get("required_signers") or ())}
    results: list[SignatureCheck] = []
    for item in items:
        name = _text(item.get("name"))
        signature = item.get("signature")
        reasons: list[str] = []
        if not isinstance(signature, Mapping) or not signature:
            if required:
                reasons.append("assinatura obrigatória não declarada")
        else:
            status = _text(signature.get("status")).lower()
            if status not in {"valid", "verified", "verified-declared"}:
                reasons.append("status de assinatura não verificado")
            key_id = _text(signature.get("key_id"))
            if allowed_keys and key_id not in allowed_keys:
                reasons.append("chave fora da lista permitida")
            algorithm = _text(signature.get("algorithm")).lower()
            if algorithms and algorithm not in algorithms:
                reasons.append("algoritmo não permitido pela política")
            signer = _text(signature.get("signer"))
            if signers and signer not in signers:
                reasons.append("signer não autorizado")
        results.append(SignatureCheck(name, not reasons, tuple(reasons),
                                      {key: copy.deepcopy(value) for key, value in item.items()
                                       if key != "name"}))
    return SignaturePolicyReport(tuple(results),
                                 all(item.compliant for item in results), len(results))


TRANSPARENCY_FIELDS = ("builder", "source_uri", "subject_digest", "materials", "parameters")
TRANSPARENCY_CLAIM = (
    "transparência declarada com base nos dados fornecidos; não afirma segurança do build"
)


@dataclass(frozen=True)
class TransparencyAssessment(_Record):
    present: tuple[str, ...]
    missing: tuple[str, ...]
    transparent: bool
    level: str
    claim: str
    details: dict[str, Any]


def assess_provenance_transparency(provenance: Any) -> TransparencyAssessment:
    """G-0696: avalia transparência declarada, sem afirmar segurança total."""
    data = _as_object(provenance, "provenance")
    present: list[str] = []
    missing: list[str] = []
    details: dict[str, Any] = {}
    for key in TRANSPARENCY_FIELDS:
        value = data.get(key)
        if isinstance(value, (list, tuple, dict)):
            filled = bool(value)
        else:
            filled = bool(_text(value))
        if filled:
            present.append(key)
            details[key] = copy.deepcopy(dict(value) if isinstance(value, Mapping) else value)
        else:
            missing.append(key)
    transparent = not missing
    level = "completa" if transparent else ("parcial" if present else "insuficiente")
    return TransparencyAssessment(tuple(present), tuple(missing), transparent, level,
                                  TRANSPARENCY_CLAIM, details)


def _scope_of(component: Component) -> str:
    explicit = _text(component.extra.get("scope")).lower()
    if explicit in {"production", "prod", "runtime"}:
        return "production"
    if explicit in {"development", "dev", "test"}:
        return "development"
    if component.extra.get("dev") is True or component.extra.get("development") is True:
        return "development"
    if "dev" in _text(component.extra.get("bom_location")).lower():
        return "development"
    return "production"


def filter_sbom_by_scope(document: Any, scope: str) -> SbomDocument:
    """G-0697: exporta SBOM filtrado por componente de produção/desenvolvimento."""
    normalized = _norm(scope)
    if normalized in {"production", "prod", "runtime"}:
        wanted = "production"
    elif normalized in {"development", "dev", "test"}:
        wanted = "development"
    else:
        raise ValidationError("scope must be production or development")
    if isinstance(document, SbomDocument):
        original = document
    elif isinstance(document, Mapping):
        original = SbomDocument(
            format=_text(document.get("format") or document.get("bomFormat")),
            version=_text(document.get("version") or document.get("specVersion")),
            name=_text(document.get("name") or document.get("documentName")),
            components=tuple(_component_from(item) for item in document.get("components") or ()),
            extra=copy.deepcopy(dict(document.get("extra") or {})),
        )
    else:
        raise ValidationError("document must be an SbomDocument or a mapping")
    selected = tuple(item for item in original.components if _scope_of(item) == wanted)
    extra = copy.deepcopy(original.extra)
    extra.update({"scope_filter": wanted, "original_count": len(original.components),
                  "filtered_count": len(selected)})
    return SbomDocument(original.format, original.version, original.name, selected, extra)


@dataclass(frozen=True)
class IndexEntry(_Record):
    key: str
    name: str
    version: str
    purl: str
    projects: tuple[str, ...]
    reuse_count: int


@dataclass(frozen=True)
class ComponentIndex(_Record):
    entries: tuple[IndexEntry, ...]


def build_component_index(projects: Mapping[Any, Any], *,
                          reused_only: bool = True) -> ComponentIndex:
    """G-0698: índice local de componentes reutilizados entre projetos."""
    if not isinstance(projects, Mapping):
        raise ValidationError("projects must be a mapping of name to BOM")
    accumulated: dict[str, dict[str, Any]] = {}
    for project, document in projects.items():
        label = _text(project)
        for component in _document_components(document):
            key = _component_key(component)
            entry = accumulated.setdefault(key, {
                "name": component.name, "version": component.version,
                "purl": component.purl, "projects": set(),
            })
            entry["projects"].add(label)
    entries = tuple(
        IndexEntry(key, data["name"], data["version"], data["purl"],
                   tuple(sorted(data["projects"])), len(data["projects"]))
        for key, data in accumulated.items()
        if not reused_only or len(data["projects"]) > 1
    )
    return ComponentIndex(tuple(sorted(entries, key=lambda item: (-item.reuse_count, item.key))))


@dataclass(frozen=True)
class SbomTextDiff(_Record):
    text: str
    summary: dict[str, int]
    comparison: BomComparison


def sbom_diff_text(before: Any, after: Any) -> SbomTextDiff:
    """G-0699: diff textual legível de dois SBOMs para revisão de PR."""
    comparison = compare_boms(after, before)
    lines = ["SBOM diff"]
    lines.append(f"adicionados: {len(comparison.added)}")
    lines.append(f"removidos: {len(comparison.removed)}")
    lines.append(f"alterados: {len(comparison.changed)}")
    lines.append(f"comuns: {comparison.common_count}")
    for item in comparison.added:
        lines.append(f"+ {item.name}@{item.version}")
    for item in comparison.removed:
        lines.append(f"- {item.name}@{item.version}")
    for item in comparison.changed:
        lines.append(f"~ {item.name}: {item.before_version} -> {item.after_version}")
    return SbomTextDiff("\n".join(lines) + "\n", dict(comparison.summary), comparison)


def _fixture_data() -> dict[str, Any]:
    """Fixtures locais mínimas, compatíveis com os esquemas declarados no módulo SBOM."""
    digest = "ab" * 32
    return {
        "cyclonedx_json": {
            "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": {"type": "application", "name": "demo", "version": "1.0"}},
            "components": [{
                "type": "library", "bom-ref": "lib", "name": "lib", "version": "1.2.3",
                "purl": "pkg:generic/lib@1.2.3",
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "licenses": [{"license": {"id": "MIT"}}],
            }],
        },
        "cyclonedx_xml": (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">'
            '<components><component type="library"><name>lib</name>'
            '<version>1.2.3</version><purl>pkg:generic/lib@1.2.3</purl>'
            '</component></components></bom>\n'
        ),
        "spdx_json": {
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT", "name": "demo",
            "documentNamespace": "urn:example:spdx:demo",
            "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: fixture"]},
            "packages": [{"name": "lib", "SPDXID": "SPDXRef-lib", "versionInfo": "1.2.3",
                          "downloadLocation": "NOASSERTION"}],
        },
        "spdx_tag_value": (
            "SPDXVersion: SPDX-2.2\nDataLicense: CC0-1.0\n"
            "SPDXID: SPDXRef-DOCUMENT\nDocumentName: demo\n\n"
            "PackageName: lib\nSPDXID: SPDXRef-lib\nPackageVersion: 1.2.3\n"
        ),
        "spdx_rdf": (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#" '
            'xmlns:spdx="http://spdx.org/rdf/terms#">'
            '<spdx:SpdxDocument rdf:about="urn:example:spdx:demo">'
            '<spdx:specVersion>SPDX-2.3</spdx:specVersion><spdx:name>demo</spdx:name>'
            '<spdx:describesPackage><spdx:Package rdf:about="SPDXRef-lib">'
            '<spdx:name>lib</spdx:name><spdx:versionInfo>1.2.3</spdx:versionInfo>'
            '</spdx:Package></spdx:describesPackage></spdx:SpdxDocument></rdf:RDF>\n'
        ),
        "hardware_inventory": {
            "assets": [{"name": "srv-01", "model": "R640", "manufacturer": "Acme",
                        "serial": "SN-1", "firmware": "2.1"}],
        },
        "service_inventory": {
            "services": [{"name": "mail", "vendor": "Example", "region": "br-sul",
                          "plan": "pro", "dataClassification": "interno"}],
        },
        "crypto_bom": {
            "components": [
                {"name": "OpenSSL", "type": "library",
                 "cryptoProperties": {"assetType": "library", "algorithm": "AES-256"}},
                {"name": "AES", "type": "algorithm",
                 "cryptoProperties": {"assetType": "algorithm", "algorithm": "AES",
                                      "primitive": "block-cipher", "strength": "256"}},
            ],
        },
        "ml_bom": {
            "components": [
                {"name": "classifier", "type": "model", "version": "3", "framework": "sklearn",
                 "training": {"dataset": "corpus-2026", "metrics": {"accuracy": 0.91}}},
                {"name": "corpus-2026", "type": "dataset", "version": "1",
                 "source": "local-corpus"},
            ],
        },
    }


def schema_fixtures(*, validate: bool = True) -> dict[str, Any]:
    """G-0700: fixtures locais de schema para testes de compatibilidade.

    São documentos sintéticos mínimos, declarados no código, compatíveis com
    os esquemas locais de :mod:`garbage_intel.sbom`. Não são arquivos oficiais
    baixados da rede — isso estaria fora do escopo offline.
    """
    fixtures = copy.deepcopy(_fixture_data())
    if validate:
        import_cyclonedx_json(fixtures["cyclonedx_json"])
        import_cyclonedx_xml(fixtures["cyclonedx_xml"])
        import_spdx_json(fixtures["spdx_json"])
        import_spdx_tag_value(fixtures["spdx_tag_value"])
        import_spdx_rdf(fixtures["spdx_rdf"])
    return fixtures
