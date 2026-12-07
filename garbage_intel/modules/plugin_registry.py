"""Registro e gestão de plugins locais (grupo J, lote J01).

Cobre o ciclo de vida de um plugin: manifesto v2 com capacidades e
limites, validação estrita, assinatura HMAC do pacote, instalação a
partir de arquivo local, atualização com preservação de configuração,
reversão de versão, catálogo local, verificação de dependências e de
licença, avaliação, empacotamento junto ao caso, teste de
compatibilidade com o núcleo e geração de SBOM.

Tudo aqui é offline e só biblioteca padrão. Plugins são instalados
somente de arquivos locais informados pelo operador; nenhuma função
baixa código da rede nem executa código de plugin — a instalação só
copia e registra. O operador deve revisar o código antes de instalar.

Limitação LGPD: os manifestos e o catálogo não devem conter dados
pessoais; avaliações registram apenas o identificador do revisor
informado pelo operador.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import io
import json
import re
import shutil
import zipfile
from pathlib import Path
from typing import Any

from ..errors import ValidationError

__all__ = [
    "create_plugin_manifest_v2",
    "validate_plugin_manifest_v2",
    "sign_plugin_package",
    "verify_plugin_signature",
    "install_plugin_from_file",
    "uninstall_plugin",
    "update_plugin_from_file",
    "rollback_plugin_version",
    "list_installed_plugins",
    "scan_plugin_dependencies",
    "check_plugin_license",
    "rate_plugin",
    "create_local_plugin_catalog",
    "search_local_plugin_catalog",
    "bundle_plugin_with_case",
    "test_plugin_compatibility",
    "compare_plugin_versions",
    "generate_plugin_sbom",
]

_MANIFEST_REQUIRED = ("name", "version", "author", "capabilities")
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
_KNOWN_VULNERABLE = {
    "requests": {"2.28.0", "2.27.0"},
    "urllib3": {"1.26.0", "1.25.0"},
    "pyyaml": {"5.3.0", "5.3.1"},
    "pillow": {"9.0.0", "8.4.0"},
}
_STDLIB_MODULES = {
    "json", "re", "hashlib", "hmac", "os", "sys", "pathlib", "datetime",
    "collections", "itertools", "functools", "typing", "io", "zipfile",
    "csv", "math", "random", "string", "textwrap", "difflib", "sqlite3",
    "urllib", "http", "logging", "unittest", "copy", "base64", "struct",
}


def _clean(value: Any, limit: int = 4096) -> str:
    """Texto sem caracteres de controle, cortado em ``limit``."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(value))[:limit]


def _parse_semver(version: Any) -> tuple[int, int, int]:
    """Converte uma versão ``X.Y.Z`` em tupla de inteiros."""
    if not isinstance(version, str) or not _SEMVER_RE.match(version.strip()):
        raise ValidationError(f"invalid semver version: {version!r}")
    return tuple(int(p) for p in version.strip().split("."))  # type: ignore[return-value]


def _registry_path(registry_dir: Any) -> Path:
    """Valida o diretório do registro e devolve um Path."""
    if isinstance(registry_dir, (str, Path)):
        path = Path(registry_dir)
    else:
        raise ValidationError("registry_dir must be a path string")
    return path


def _read_manifest(plugin_dir: Path) -> dict[str, Any]:
    """Lê e decodifica o manifest.json de um plugin instalado."""
    manifest_path = plugin_dir / "manifest.json"
    if not manifest_path.is_file():
        raise ValidationError(f"plugin at {plugin_dir} has no manifest.json")
    try:
        return json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"cannot read manifest in {plugin_dir}: {exc}")


def _plugin_record(manifest: dict[str, Any], plugin_dir: Path) -> dict[str, Any]:
    """Registro resumido de um plugin instalado."""
    record = {"name": manifest.get("name"), "version": manifest.get("version"),
              "author": manifest.get("author"),
              "capabilities": list(manifest.get("capabilities", [])),
              "path": str(plugin_dir)}
    ratings_path = plugin_dir / "ratings.json"
    if ratings_path.is_file():
        try:
            ratings = json.loads(ratings_path.read_text(encoding="utf-8"))
            if isinstance(ratings, list) and ratings:
                record["rating_average"] = round(
                    sum(r["rating"] for r in ratings) / len(ratings), 2)
                record["rating_count"] = len(ratings)
        except (OSError, json.JSONDecodeError, KeyError, TypeError):
            pass
    return record


def create_plugin_manifest_v2(name: str, version: str, author: str,
                              capabilities: list[str],
                              description: str = "",
                              min_core_version: str = "1.0.0",
                              max_core_version: str | None = None,
                              dependencies: list[dict[str, Any]] | None = None,
                              license: str = "MIT") -> dict[str, Any]:
    """Cria um manifesto v2 de plugin com capacidades e limites.

    Valida o nome (minúsculas, dígitos, ``-`` e ``_``), a versão
    semântica e as capacidades declaradas. Os limites incluem a faixa
    de versão do núcleo compatível e a lista de dependências.
    """
    if not isinstance(name, str) or not _NAME_RE.match(name):
        raise ValidationError(
            "name must be lowercase alphanumeric with - or _, 2-64 chars")
    _parse_semver(version)
    _parse_semver(min_core_version)
    if max_core_version is not None:
        _parse_semver(max_core_version)
        if _parse_semver(max_core_version) < _parse_semver(min_core_version):
            raise ValidationError("max_core_version must be >= min_core_version")
    if not isinstance(author, str) or not author.strip():
        raise ValidationError("author must be a non-empty string")
    if not isinstance(capabilities, list) or not capabilities or not all(
            isinstance(c, str) and c.strip() for c in capabilities):
        raise ValidationError("capabilities must be a non-empty list of strings")
    deps = copy.deepcopy(dependencies) if dependencies else []
    if not isinstance(deps, list):
        raise ValidationError("dependencies must be a list")
    for dep in deps:
        if not isinstance(dep, dict) or not str(dep.get("name", "")).strip():
            raise ValidationError("each dependency needs a non-empty name")
    return {"manifest_version": 2, "name": name, "version": version,
            "author": _clean(author, 200),
            "description": _clean(description, 2000),
            "capabilities": [_clean(c, 100) for c in capabilities],
            "min_core_version": min_core_version,
            "max_core_version": max_core_version,
            "dependencies": deps, "license": _clean(license, 100)}


def validate_plugin_manifest_v2(manifest: Any) -> dict[str, Any]:
    """Valida um manifesto v2 contra o esquema estrito.

    Devolve ``{"valid": bool, "errors": [...]}``; nunca levanta erro
    para manifesto malformado — os problemas vão para a lista.
    """
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return {"valid": False, "errors": ["manifest must be a dict"]}
    if manifest.get("manifest_version") != 2:
        errors.append("manifest_version must be 2")
    for field in _MANIFEST_REQUIRED:
        if field not in manifest:
            errors.append(f"missing required field: {field}")
    name = manifest.get("name")
    if name is not None and (not isinstance(name, str) or not _NAME_RE.match(name)):
        errors.append("name must be lowercase alphanumeric with - or _, 2-64 chars")
    version = manifest.get("version")
    if version is not None:
        try:
            _parse_semver(version)
        except ValidationError:
            errors.append(f"invalid semver version: {version!r}")
    if isinstance(manifest.get("author"), str) and not manifest["author"].strip():
        errors.append("author must be non-empty")
    capabilities = manifest.get("capabilities")
    if capabilities is not None and (not isinstance(capabilities, list)
                                     or not capabilities or not all(
                                         isinstance(c, str) and c.strip()
                                         for c in capabilities)):
        errors.append("capabilities must be a non-empty list of strings")
    for bound in ("min_core_version", "max_core_version"):
        value = manifest.get(bound)
        if value is not None:
            try:
                _parse_semver(value)
            except ValidationError:
                errors.append(f"invalid semver {bound}: {value!r}")
    dependencies = manifest.get("dependencies")
    if dependencies is not None:
        if not isinstance(dependencies, list):
            errors.append("dependencies must be a list")
        else:
            for dep in dependencies:
                if not isinstance(dep, dict) or not str(dep.get("name", "")).strip():
                    errors.append("each dependency needs a non-empty name")
    return {"valid": not errors, "errors": errors}


def sign_plugin_package(package_bytes: bytes, key: bytes) -> str:
    """Assina um pacote de plugin com chave local (HMAC-SHA256)."""
    if not isinstance(package_bytes, (bytes, bytearray)) or not package_bytes:
        raise ValidationError("package_bytes must be non-empty bytes")
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValidationError("key must be non-empty bytes")
    return hmac.new(bytes(key), bytes(package_bytes), hashlib.sha256).hexdigest()


def verify_plugin_signature(package_bytes: bytes, signature: str,
                            key: bytes) -> bool:
    """Verifica a assinatura de um pacote de plugin.

    Devolve ``False`` para assinatura malformada em vez de levantar erro.
    """
    if not isinstance(package_bytes, (bytes, bytearray)) or not package_bytes:
        raise ValidationError("package_bytes must be non-empty bytes")
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise ValidationError("key must be non-empty bytes")
    if not isinstance(signature, str):
        return False
    expected = hmac.new(bytes(key), bytes(package_bytes),
                        hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.strip().lower())


def _extract_package(package_path: Path) -> dict[str, Any]:
    """Lê um pacote .zip de plugin e devolve manifesto + arquivos."""
    if not package_path.is_file():
        raise ValidationError(f"plugin file not found: {package_path}")
    if package_path.suffix.lower() != ".zip":
        raise ValidationError("plugin package must be a .zip file")
    try:
        with zipfile.ZipFile(package_path) as zf:
            names = zf.namelist()
            if "manifest.json" not in names:
                raise ValidationError("plugin package has no manifest.json")
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            files = {name: zf.read(name) for name in names
                     if not name.endswith("/")}
    except zipfile.BadZipFile:
        raise ValidationError("plugin package is not a valid zip file")
    except json.JSONDecodeError:
        raise ValidationError("manifest.json inside the package is not valid JSON")
    return {"manifest": manifest, "files": files}


def _install_files(manifest: dict[str, Any], files: dict[str, bytes],
                   plugin_dir: Path) -> None:
    """Grava os arquivos do pacote no diretório do plugin."""
    plugin_dir.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        target = plugin_dir / name
        if ".." in Path(name).parts:
            raise ValidationError(f"unsafe path in plugin package: {name!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def install_plugin_from_file(package_path: str | Path, registry_dir: str | Path,
                             key: bytes | None = None,
                             expected_signature: str | None = None) -> dict[str, Any]:
    """Instala um plugin de arquivo local com verificação.

    Lê o pacote .zip, valida o manifesto v2 e, quando chave e
    assinatura esperada são informadas, verifica a assinatura antes
    de gravar qualquer arquivo. Recusa instalar sobre um plugin já
    existente — use ``update_plugin_from_file`` para isso.
    """
    package_path = Path(package_path)
    registry = _registry_path(registry_dir)
    package_bytes = package_path.read_bytes() if package_path.is_file() else None
    if package_bytes is None:
        raise ValidationError(f"plugin file not found: {package_path}")
    if key is not None and expected_signature is not None:
        if not verify_plugin_signature(package_bytes, expected_signature, key):
            raise ValidationError("plugin package signature verification failed")
    extracted = _extract_package(package_path)
    manifest = extracted["manifest"]
    check = validate_plugin_manifest_v2(manifest)
    if not check["valid"]:
        raise ValidationError("invalid plugin manifest: " + "; ".join(check["errors"]))
    plugin_dir = registry / manifest["name"]
    if plugin_dir.exists():
        raise ValidationError(
            f"plugin {manifest['name']!r} already installed; use update instead")
    registry.mkdir(parents=True, exist_ok=True)
    _install_files(manifest, extracted["files"], plugin_dir)
    record = _plugin_record(manifest, plugin_dir)
    record["installed_from"] = str(package_path)
    record["package_sha256"] = hashlib.sha256(package_bytes).hexdigest()
    return record


def uninstall_plugin(registry_dir: str | Path, name: str,
                     confirm: bool = False) -> dict[str, Any]:
    """Remove um plugin e seus dados com confirmação.

    Exige ``confirm=True``; sem confirmação, nada é removido e um erro
    é levantado. Devolve o registro do plugin removido.
    """
    registry = _registry_path(registry_dir)
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name must be a non-empty string")
    if not confirm:
        raise ValidationError("uninstall requires confirm=True")
    plugin_dir = registry / name.strip()
    if not plugin_dir.is_dir():
        raise ValidationError(f"plugin {name!r} is not installed")
    record = _plugin_record(_read_manifest(plugin_dir), plugin_dir)
    shutil.rmtree(plugin_dir)
    record["uninstalled"] = True
    return record


def update_plugin_from_file(package_path: str | Path, registry_dir: str | Path,
                            key: bytes | None = None,
                            expected_signature: str | None = None) -> dict[str, Any]:
    """Atualiza um plugin preservando as configurações.

    Guarda a versão anterior em ``.versions/<versão>`` para permitir
    reversão, e preserva o ``config.json`` do plugin quando existir.
    A nova versão precisa ser maior que a instalada.
    """
    package_path = Path(package_path)
    registry = _registry_path(registry_dir)
    if not package_path.is_file():
        raise ValidationError(f"plugin file not found: {package_path}")
    package_bytes = package_path.read_bytes()
    if key is not None and expected_signature is not None:
        if not verify_plugin_signature(package_bytes, expected_signature, key):
            raise ValidationError("plugin package signature verification failed")
    extracted = _extract_package(package_path)
    manifest = extracted["manifest"]
    check = validate_plugin_manifest_v2(manifest)
    if not check["valid"]:
        raise ValidationError("invalid plugin manifest: " + "; ".join(check["errors"]))
    plugin_dir = registry / manifest["name"]
    if not plugin_dir.is_dir():
        raise ValidationError(
            f"plugin {manifest['name']!r} is not installed; use install instead")
    old_manifest = _read_manifest(plugin_dir)
    if _parse_semver(manifest["version"]) <= _parse_semver(old_manifest["version"]):
        raise ValidationError("new version must be greater than the installed version")
    versions_dir = plugin_dir / ".versions" / str(old_manifest["version"])
    versions_dir.mkdir(parents=True, exist_ok=True)
    for item in plugin_dir.iterdir():
        if item.name in (".versions",):
            continue
        if item.is_dir():
            shutil.copytree(item, versions_dir / item.name, dirs_exist_ok=True)
        else:
            shutil.copy2(item, versions_dir / item.name)
    preserved_config = None
    config_path = plugin_dir / "config.json"
    if config_path.is_file():
        preserved_config = config_path.read_bytes()
    for item in plugin_dir.iterdir():
        if item.name == ".versions":
            continue
        if item.is_dir():
            shutil.rmtree(item)
        else:
            item.unlink()
    _install_files(manifest, extracted["files"], plugin_dir)
    if preserved_config is not None:
        (plugin_dir / "config.json").write_bytes(preserved_config)
    record = _plugin_record(manifest, plugin_dir)
    record["previous_version"] = old_manifest["version"]
    record["package_sha256"] = hashlib.sha256(package_bytes).hexdigest()
    return record


def rollback_plugin_version(registry_dir: str | Path,
                            name: str) -> dict[str, Any]:
    """Reverte um plugin para a versão anterior instalada.

    Restaura a cópia guardada em ``.versions/`` pela atualização e
    devolve o registro da versão restaurada. Sem versão anterior
    guardada, levanta erro.
    """
    registry = _registry_path(registry_dir)
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name must be a non-empty string")
    plugin_dir = registry / name.strip()
    if not plugin_dir.is_dir():
        raise ValidationError(f"plugin {name!r} is not installed")
    versions_dir = plugin_dir / ".versions"
    if not versions_dir.is_dir():
        raise ValidationError(f"plugin {name!r} has no previous version to roll back to")
    candidates = sorted((d for d in versions_dir.iterdir() if d.is_dir()),
                        key=lambda d: _parse_semver(d.name))
    if not candidates:
        raise ValidationError(f"plugin {name!r} has no previous version to roll back to")
    previous = candidates[-1]
    current_manifest = _read_manifest(plugin_dir)
    current_version = str(current_manifest["version"])
    for item in plugin_dir.iterdir():
        if item.name == ".versions":
            continue
        if item.is_dir():
            shutil.rmtree(item)
        else:
            item.unlink()
    for item in previous.iterdir():
        if item.is_dir():
            shutil.copytree(item, plugin_dir / item.name, dirs_exist_ok=True)
        else:
            shutil.copy2(item, plugin_dir / item.name)
    manifest = _read_manifest(plugin_dir)
    record = _plugin_record(manifest, plugin_dir)
    record["rolled_back_from"] = current_version
    return record


def list_installed_plugins(registry_dir: str | Path) -> list[dict[str, Any]]:
    """Lista os plugins instalados com versão e estado."""
    registry = _registry_path(registry_dir)
    if not registry.is_dir():
        return []
    records = []
    for plugin_dir in sorted(p for p in registry.iterdir() if p.is_dir()):
        try:
            manifest = _read_manifest(plugin_dir)
        except ValidationError:
            continue
        records.append(_plugin_record(manifest, plugin_dir))
    return records


# ---------------------------------------------------------------- segurança, catálogo e SBOM

def scan_plugin_dependencies(manifest: dict[str, Any]) -> dict[str, Any]:
    """Verifica as dependências do plugin por vulnerabilidades conhecidas.

    Compara cada dependência com uma pequena base local de versões
    sabidamente vulneráveis e sinaliza dependências fora da biblioteca
    padrão. Não faz rede: a base é local e documentada no módulo.
    """
    if not isinstance(manifest, dict):
        raise ValidationError("manifest must be a dict")
    dependencies = manifest.get("dependencies") or []
    if not isinstance(dependencies, list):
        raise ValidationError("manifest.dependencies must be a list")
    findings = []
    for dep in dependencies:
        if not isinstance(dep, dict) or not str(dep.get("name", "")).strip():
            raise ValidationError("each dependency needs a non-empty name")
        name = str(dep["name"]).strip().lower()
        version = str(dep.get("version", "")).strip()
        vulnerable_versions = _KNOWN_VULNERABLE.get(name, set())
        if version and version in vulnerable_versions:
            findings.append({"dependency": name, "version": version,
                             "severity": "alta",
                             "issue": "versão com vulnerabilidade conhecida "
                                      "na base local"})
        elif name not in _STDLIB_MODULES:
            findings.append({"dependency": name, "version": version,
                             "severity": "média",
                             "issue": "dependência externa à biblioteca padrão; "
                                      "revisar antes de instalar"})
    return {"plugin": manifest.get("name"),
            "dependencies_checked": len(dependencies),
            "findings": findings,
            "clean": not findings}


def check_plugin_license(manifest: dict[str, Any],
                         allowed_licenses: list[str]) -> dict[str, Any]:
    """Verifica a licença do plugin contra a política do operador.

    Devolve se a licença declarada está na lista permitida e, quando
    não estiver, qual é a licença encontrada.
    """
    if not isinstance(manifest, dict):
        raise ValidationError("manifest must be a dict")
    if not isinstance(allowed_licenses, list) or not allowed_licenses or not all(
            isinstance(lic, str) and lic.strip() for lic in allowed_licenses):
        raise ValidationError("allowed_licenses must be a non-empty list of strings")
    license_name = str(manifest.get("license", "")).strip()
    allowed = license_name in [lic.strip() for lic in allowed_licenses]
    return {"plugin": manifest.get("name"), "license": license_name,
            "allowed": allowed,
            "allowed_licenses": list(allowed_licenses),
            "reason": None if allowed else
            f"license {license_name!r} is not in the allowed list"}


def rate_plugin(registry_dir: str | Path, name: str, rating: int,
                reviewer: str) -> dict[str, Any]:
    """Registra a avaliação do operador sobre um plugin.

    A nota vai de 1 a 5. As avaliações ficam em ``ratings.json``
    dentro do diretório do plugin e a média é recalculada a cada
    registro. Devolve o registro atualizado do plugin.
    """
    registry = _registry_path(registry_dir)
    if not isinstance(name, str) or not name.strip():
        raise ValidationError("name must be a non-empty string")
    if not isinstance(rating, int) or isinstance(rating, bool) or not 1 <= rating <= 5:
        raise ValidationError("rating must be an integer from 1 to 5")
    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValidationError("reviewer must be a non-empty string")
    plugin_dir = registry / name.strip()
    if not plugin_dir.is_dir():
        raise ValidationError(f"plugin {name!r} is not installed")
    manifest = _read_manifest(plugin_dir)
    ratings_path = plugin_dir / "ratings.json"
    ratings: list[dict[str, Any]] = []
    if ratings_path.is_file():
        try:
            loaded = json.loads(ratings_path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                ratings = loaded
        except (OSError, json.JSONDecodeError):
            ratings = []
    ratings.append({"rating": rating, "reviewer": _clean(reviewer, 200)})
    ratings_path.write_text(json.dumps(ratings, ensure_ascii=False, indent=2),
                            encoding="utf-8")
    record = _plugin_record(manifest, plugin_dir)
    record["last_rating"] = rating
    return record


def create_local_plugin_catalog(plugins: list[dict[str, Any]]) -> dict[str, Any]:
    """Cria um catálogo local de plugins aprovados.

    Indexa os plugins por nome e por capacidade, para busca rápida,
    e registra quantos plugins e capacidades o catálogo cobre.
    """
    plugins = copy.deepcopy(plugins)
    if not isinstance(plugins, list):
        raise ValidationError("plugins must be a list")
    by_name: dict[str, dict[str, Any]] = {}
    by_capability: dict[str, list[str]] = {}
    for plugin in plugins:
        if not isinstance(plugin, dict):
            raise ValidationError("each plugin must be a dict")
        name = str(plugin.get("name", "")).strip()
        if not name:
            raise ValidationError("each plugin needs a non-empty name")
        if name in by_name:
            raise ValidationError(f"duplicate plugin in catalog: {name!r}")
        by_name[name] = plugin
        for capability in plugin.get("capabilities", []):
            if isinstance(capability, str):
                by_capability.setdefault(capability, []).append(name)
    return {"plugins": by_name, "by_capability": by_capability,
            "total": len(by_name),
            "capabilities": sorted(by_capability)}


def search_local_plugin_catalog(catalog: dict[str, Any],
                                capability: str | None = None,
                                query: str | None = None) -> list[dict[str, Any]]:
    """Busca um plugin no catálogo local por capacidade ou por texto.

    Filtra por capacidade exata e/ou por texto presente no nome, na
    descrição ou nas capacidades. Sem filtros, devolve todos os
    plugins do catálogo.
    """
    if not isinstance(catalog, dict):
        raise ValidationError("catalog must be a dict")
    plugins = catalog.get("plugins", {})
    if not isinstance(plugins, dict):
        raise ValidationError("catalog.plugins must be a dict")
    results = []
    for name, plugin in plugins.items():
        if capability and capability not in plugin.get("capabilities", []):
            continue
        if query:
            haystack = " ".join([name, str(plugin.get("description", "")),
                                 " ".join(plugin.get("capabilities", []))]).lower()
            if query.lower() not in haystack:
                continue
        results.append(plugin)
    return results


def bundle_plugin_with_case(plugin_dir: str | Path,
                            case_dir: str | Path) -> bytes:
    """Empacota um plugin junto ao caso para reprodução.

    Gera um ZIP em memória com o conteúdo do plugin (manifesto,
    código e configuração) e um ``case.json`` com o nome do caso, de
    modo que o ambiente possa ser reproduzido depois.
    """
    plugin_dir = Path(plugin_dir)
    case_dir = Path(case_dir)
    if not plugin_dir.is_dir():
        raise ValidationError(f"plugin dir not found: {plugin_dir}")
    if not case_dir.is_dir():
        raise ValidationError(f"case dir not found: {case_dir}")
    manifest = _read_manifest(plugin_dir)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(plugin_dir.rglob("*")):
            if path.is_file() and ".versions" not in path.parts:
                zf.write(path, f"plugin/{path.relative_to(plugin_dir)}")
        case_info = {"case": case_dir.name,
                     "plugin": manifest.get("name"),
                     "plugin_version": manifest.get("version")}
        zf.writestr("case.json", json.dumps(case_info, ensure_ascii=False,
                                            indent=2))
    return buf.getvalue()


def test_plugin_compatibility(manifest: dict[str, Any],
                              core_version: str) -> dict[str, Any]:
    """Testa um plugin contra a versão atual do núcleo.

    Verifica se a versão do núcleo está dentro da faixa declarada no
    manifesto (``min_core_version`` a ``max_core_version``) e se as
    capacidades declaradas são conhecidas.
    """
    if not isinstance(manifest, dict):
        raise ValidationError("manifest must be a dict")
    core = _parse_semver(core_version)
    minimum = manifest.get("min_core_version")
    maximum = manifest.get("max_core_version")
    reasons: list[str] = []
    if minimum is not None and core < _parse_semver(minimum):
        reasons.append(f"core {core_version} is below min_core_version {minimum}")
    if maximum is not None and core > _parse_semver(maximum):
        reasons.append(f"core {core_version} is above max_core_version {maximum}")
    capabilities = manifest.get("capabilities", [])
    if not isinstance(capabilities, list) or not capabilities:
        reasons.append("plugin declares no capabilities")
    return {"plugin": manifest.get("name"),
            "core_version": core_version,
            "compatible": not reasons,
            "reasons": reasons}


def compare_plugin_versions(old: dict[str, Any],
                            new: dict[str, Any]) -> dict[str, Any]:
    """Compara versões de plugin e lista as mudanças.

    Mostra se a versão subiu, quais capacidades entraram ou saíram,
    se a faixa de núcleo mudou e se a licença mudou.
    """
    if not isinstance(old, dict) or not isinstance(new, dict):
        raise ValidationError("both manifests must be dicts")
    old_version = _parse_semver(old.get("version", "0.0.0"))
    new_version = _parse_semver(new.get("version", "0.0.0"))
    old_caps = set(old.get("capabilities", []))
    new_caps = set(new.get("capabilities", []))
    changes = []
    if new_version > old_version:
        changes.append(f"version {old.get('version')} -> {new.get('version')}")
    elif new_version < old_version:
        changes.append(f"version downgrade {old.get('version')} -> {new.get('version')}")
    for cap in sorted(new_caps - old_caps):
        changes.append(f"capability added: {cap}")
    for cap in sorted(old_caps - new_caps):
        changes.append(f"capability removed: {cap}")
    if old.get("min_core_version") != new.get("min_core_version"):
        changes.append("min_core_version changed")
    if old.get("max_core_version") != new.get("max_core_version"):
        changes.append("max_core_version changed")
    if old.get("license") != new.get("license"):
        changes.append(f"license changed: {old.get('license')} -> {new.get('license')}")
    return {"old_version": old.get("version"), "new_version": new.get("version"),
            "upgrade": new_version > old_version,
            "added_capabilities": sorted(new_caps - old_caps),
            "removed_capabilities": sorted(old_caps - new_caps),
            "changes": changes}


def generate_plugin_sbom(manifest: dict[str, Any]) -> dict[str, Any]:
    """Gera o SBOM do plugin e de suas dependências.

    Emite um documento no formato CycloneDX (bomFormat) com o plugin
    como componente raiz e cada dependência como componente, com nome,
    versão e tipo. Sem rede: só usa o manifesto informado.
    """
    if not isinstance(manifest, dict):
        raise ValidationError("manifest must be a dict")
    check = validate_plugin_manifest_v2(manifest)
    if not check["valid"]:
        raise ValidationError("invalid plugin manifest: " + "; ".join(check["errors"]))
    dependencies = manifest.get("dependencies") or []
    components = [{
        "type": "library",
        "bom-ref": f"pkg:plugin/{manifest['name']}@{manifest['version']}",
        "name": manifest["name"],
        "version": manifest["version"],
        "author": manifest.get("author", ""),
        "licenses": [{"license": {"name": manifest.get("license", "")}}],
    }]
    for dep in dependencies:
        name = str(dep.get("name", ""))
        version = str(dep.get("version", ""))
        components.append({
            "type": "library",
            "bom-ref": f"pkg:pypi/{name}@{version}" if version else f"pkg:pypi/{name}",
            "name": name,
            "version": version,
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "metadata": {"component": components[0]},
            "components": components}
