"""Leitura offline e somente leitura de artefatos de aplicações locais.

Cobre G-0285 a G-0300 do catálogo de expansão: logs de sincronização de
arquivos, conflitos de versão, logs locais do Git, caches de gerenciadores de
pacotes, exportações de proxy, falhas de clientes de e-mail, divergência de
relógio, inventário de aplicações relevantes, política de mascaramento de
navegação, janela/limite de importação, rastro da consulta de leitura, versão de
schema, integridade estrutural de cópias SQLite, modo somente estatísticas e
adaptadores independentes por família de navegador.

Todas as funções operam sobre **cópias** fornecidas pelo proprietário ou
administrador. Não há rede, execução de amostras, leitura de segredos,
resolução de identidade nem perfilagem de pessoas. Nenhuma função de análise
escreve no artefato de origem: bancos SQLite são abertos com ``mode=ro``,
``immutable=1`` e ``PRAGMA query_only``; arquivos de texto apenas são lidos.
Somente a função explícita :func:`write_fixture_profile` cria arquivos, e ela
se destina a gerar perfis fictícios em diretórios temporários de teste.

O módulo é autocontido: depende apenas da biblioteca padrão e de
``garbage_intel.errors`` (erro compartilhado, sem efeito colateral).
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sqlite3
from collections import Counter
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from .errors import ValidationError

__all__ = [
    "ImportWindow",
    "DEFAULT_WINDOW",
    "NavigationMaskPolicy",
    "BrowserAdapter",
    "ADAPTERS",
    "parse_sync_log",
    "parse_git_log",
    "parse_package_cache",
    "parse_proxy_export",
    "parse_email_failure_log",
    "clock_skew_report",
    "relevant_apps_report",
    "sqlite_schema_info",
    "artifact_sqlite_integrity", "sqlite_integrity",
    "read_sqlite_rows",
    "detect_family",
    "read_browser_history",
    "build_statistics",
    "aggregate_report",
    "analyze",
    "write_fixture_profile",
]

CHROMIUM_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
COCOA_EPOCH = datetime(2001, 1, 1, tzinfo=timezone.utc)

# base do epoch + fator para converter o valor bruto em segundos
_EPOCHS: dict[str, tuple[datetime, float]] = {
    "unix_s": (UNIX_EPOCH, 1.0),
    "unix_ms": (UNIX_EPOCH, 0.001),
    "unix_us": (UNIX_EPOCH, 0.000001),
    "chromium_us": (CHROMIUM_EPOCH, 0.000001),
    "cocoa_s": (COCOA_EPOCH, 1.0),
}

DEFAULT_MAX_ROWS = 1000
DEFAULT_MAX_LINE_CHARS = 4000
REDACTED = "***"

_URL_CREDENTIAL = re.compile(
    r"(?i)\b([a-z][a-z0-9+.\-]*://)([^\s/@:]+):([^\s/@]+)@"
)
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?key|"
    r"token|secret|password|passwd|pwd|authorization)\b\s*[:=]\s*"
    r"[\"']?([^\s,;&\"'}\]]+)"
)
_EMAIL_ADDRESS = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_MULTISPACE = re.compile(r"\s{2,}")
_HOME_PATH = re.compile(r"(?i)([\\/](?:home|Users)[\\/])[^\\/]+")
_WIN_HOME = re.compile(r"(?i)([A-Za-z]:\\Users\\)[^\\/]+")


# ---------------------------------------------------------------------------
# Helpers comuns
# ---------------------------------------------------------------------------


def _require_file(path: str | Path) -> Path:
    target = Path(path)
    if not target.is_file():
        raise ValidationError("artifact must be an existing regular file")
    return target


def _parse_timestamp(value: Any) -> datetime | None:
    """Converte um timestamp textual/numérico em ``datetime`` UTC consciento."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.isdigit():
        return _parse_timestamp(int(text))
    candidate = text[:-1] + "+00:00" if text[-1:] in ("Z", "z") else text
    try:
        parsed = datetime.fromisoformat(candidate)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        pass
    for pattern in (
        "%Y-%m-%d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%d/%b/%Y:%H:%M:%S %z",
    ):
        try:
            parsed = datetime.strptime(text, pattern)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    # syslog não traz ano: usa o ano corrente apenas como heuristic de leitura,
    # sem reescrever o registro original.
    try:
        parsed = datetime.strptime(
            f"{datetime.now(timezone.utc).year} {text}", "%Y %b %d %H:%M:%S"
        )
        return parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _iso(moment: datetime | None) -> str:
    if moment is None:
        return ""
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def mask_technicals(value: Any) -> str:
    """Mascara credenciais, e-mails, diretórios pessoais e controles em texto."""
    text = "" if value is None else str(value)
    text = _URL_CREDENTIAL.sub(lambda m: f"{m.group(1)}{REDACTED}:{REDACTED}@", text)
    text = _SECRET_ASSIGNMENT.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
    text = _EMAIL_ADDRESS.sub(REDACTED, text)
    text = _HOME_PATH.sub(r"\1~", text)
    text = _WIN_HOME.sub(r"\1~", text)
    text = _CONTROL_CHARS.sub(" ", text)
    return _MULTISPACE.sub(" ", text).strip()


def _mask_path(value: Any) -> str:
    return mask_technicals(value)


_PATH_METADATA_KEYS = frozenset({"path", "root"})


def _mask_report_paths(value: Any) -> Any:
    """Mascara apenas metadados de caminho devolvidos ao chamador.

    A consulta SQL auditada permanece intacta: ela é o texto efetivamente
    executado. Somente campos de caminho/root são expostos de forma segura.
    """
    if isinstance(value, dict):
        return {
            key: _mask_path(item)
            if key in _PATH_METADATA_KEYS and isinstance(item, str)
            else _mask_report_paths(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_mask_report_paths(item) for item in value]
    return value


def _extract_path(text: str) -> str:
    quoted = re.search(r"[\"']([^\"']{1,400})[\"']", text)
    if quoted and ("/" in quoted.group(1) or "\\" in quoted.group(1)):
        return _mask_path(quoted.group(1))
    plain = re.search(r"((?:[A-Za-z]:)?[\\/][^\s,;:\"']{1,400})", text)
    return _mask_path(plain.group(1)) if plain else ""


def _leading_timestamp(text: str) -> tuple[datetime | None, str]:
    """Separa um timestamp inicial do restante de uma linha de log."""
    stripped = text.strip()
    if not stripped:
        return None, stripped
    bracketed = re.match(r"^\[([^\]]+)\]\s*(.*)$", stripped)
    if bracketed:
        return _parse_timestamp(bracketed.group(1)), bracketed.group(2)
    iso_like = re.match(
        r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
        r"(?:Z|[+-]\d{2}:?\d{2})?)\s*(.*)$",
        stripped,
    )
    if iso_like:
        return _parse_timestamp(iso_like.group(1)), iso_like.group(2)
    epoch_like = re.match(r"^(\d{9,13})(?:\s|$)(.*)$", stripped)
    if epoch_like:
        return _parse_timestamp(int(epoch_like.group(1))), epoch_like.group(2)
    words = re.match(r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s*(.*)$", stripped)
    if words:
        return _parse_timestamp(words.group(1)), words.group(2)
    return None, stripped


def _quote(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def _connect_read_only(path: str | Path) -> sqlite3.Connection:
    target = _require_file(path)
    uri = f"{target.absolute().as_uri()}?mode=ro&immutable=1"
    connection = sqlite3.connect(uri, uri=True)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA query_only = ON")
        return connection
    except BaseException:
        connection.close()
        raise


def _numeric_to_datetime(value: Any, epoch_key: str) -> datetime | None:
    """Converte timestamp numérico sem perder precisão de microsegundos."""
    if epoch_key not in _EPOCHS:
        return None
    base = _EPOCHS[epoch_key][0]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        if isinstance(value, int):
            if epoch_key in ("unix_us", "chromium_us"):
                seconds, micros = divmod(value, 1_000_000)
                return base + timedelta(seconds=seconds, microseconds=micros)
            if epoch_key == "unix_ms":
                return base + timedelta(milliseconds=value)
            return base + timedelta(seconds=value)
        return base + timedelta(seconds=value * _EPOCHS[epoch_key][1])
    except (OverflowError, ValueError):
        return None


# ---------------------------------------------------------------------------
# G-0294: janela temporal e limite de linhas por importação
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ImportWindow:
    """Limites aplicados a toda importação deste módulo.

    ``start``/``end`` aceitam ISO 8601 (com ``Z``), epoch numérico ou ``datetime``;
    linhas sem timestamp reconhecível são mantidas, pois descartá-las criaria
    uma lacuna silenciosa na evidência. ``max_rows`` limita o número de registros
    retidos e ``max_line_chars`` corta linhas excessivamente longas.
    """

    start: str | None = None
    end: str | None = None
    max_rows: int = DEFAULT_MAX_ROWS
    max_line_chars: int = DEFAULT_MAX_LINE_CHARS

    def __post_init__(self) -> None:
        for name in ("start", "end"):
            value = getattr(self, name)
            if value is None or value == "":
                object.__setattr__(self, name, None)
                continue
            parsed = _parse_timestamp(value)
            if parsed is None:
                raise ValidationError(f"window {name} is not a valid timestamp")
            object.__setattr__(self, name, _iso(parsed))
        if self.start and self.end and _parse_timestamp(self.start) > _parse_timestamp(self.end):
            raise ValidationError("window start must not be after end")
        for name in ("max_rows", "max_line_chars"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValidationError(f"window {name} must be a positive integer")

    @property
    def start_dt(self) -> datetime | None:
        return _parse_timestamp(self.start)

    @property
    def end_dt(self) -> datetime | None:
        return _parse_timestamp(self.end)

    def accepts(self, value: Any) -> bool:
        moment = _parse_timestamp(value)
        if moment is None:
            return True
        if self.start_dt is not None and moment < self.start_dt:
            return False
        if self.end_dt is not None and moment > self.end_dt:
            return False
        return True

    def as_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "max_rows": self.max_rows,
            "max_line_chars": self.max_line_chars,
        }


DEFAULT_WINDOW = ImportWindow()


def _read_lines(
    path: str | Path, window: ImportWindow
) -> tuple[list[tuple[int, str]], dict[str, Any]]:
    target = _require_file(path)
    kept: list[tuple[int, str]] = []
    scanned = 0
    truncated = False
    with target.open("r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            scanned += 1
            if len(kept) >= window.max_rows:
                truncated = True
                if scanned >= window.max_rows * 10:
                    break
                continue
            line = raw.rstrip("\r\n")
            if len(line) > window.max_line_chars:
                line = line[: window.max_line_chars - 1] + "…"
                truncated = True
            kept.append((scanned, line))
    spec = {
        "kind": "text",
        "path": str(target),
        "encoding": "utf-8",
        "errors": "replace",
        "query": f"READ {target.name} LINE 1..{window.max_rows} (utf-8, replace)",
        "rows": len(kept),
        "scanned_lines": scanned,
        "truncated": truncated,
    }
    return kept, spec


# ---------------------------------------------------------------------------
# G-0285 / G-0286: logs de clientes de sincronização de arquivos
# ---------------------------------------------------------------------------

_SYNC_CLIENT_HINTS = (
    "dropbox",
    "onedrive",
    "syncthing",
    "nextcloud",
    "seafile",
    "megasync",
    "google drive",
    "gdrive",
    "sync",
)


def _detect_sync_client(path: Path, lines: list[tuple[int, str]]) -> str:
    name = path.name.casefold()
    for hint in _SYNC_CLIENT_HINTS:
        if hint in name:
            return hint
    for _, line in lines[:50]:
        lower = line.casefold()
        for hint in _SYNC_CLIENT_HINTS:
            if hint in lower:
                return hint
    return "unknown"


def _sync_status(text: str) -> str:
    lower = text.casefold()
    if any(
        token in lower
        for token in (
            "version conflict",
            "conflicting version",
            "version mismatch",
            "stale version",
            "conflito de vers",
        )
    ):
        return "version_conflict"
    if "conflict" in lower or "conflito" in lower or "diverg" in lower:
        return "conflict"
    if re.search(r"\b(error|failed|failure|exception|fatal|erro|falha)\b", lower):
        return "error"
    if re.search(r"\b(synced|synchronized|success|complete|sincronizado)\b", lower):
        return "synced"
    if re.search(r"\b(upload|download|syncing|sincronizando)\b", lower):
        return "syncing"
    if re.search(r"\b(skipped|ignored|ignorado)\b", lower):
        return "skipped"
    if re.search(r"\b(deleted|removed|removido|excluido)\b", lower):
        return "deleted"
    return "unknown"


def parse_sync_log(
    path: str | Path,
    *,
    window: ImportWindow = DEFAULT_WINDOW,
    source: str | None = None,
) -> dict[str, Any]:
    """Classifica status, erros e conflitos de um log de sincronização local.

    Nenhuma conta remota é consultada: a classificação usa apenas o texto da
    cópia fornecida. Conflitos de versão são separados de erros genéricos.
    """
    lines, spec = _read_lines(path, window)
    client = source if source is not None else _detect_sync_client(path, lines)
    records: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    for number, line in lines:
        moment, rest = _leading_timestamp(line)
        if not window.accepts(moment):
            continue
        status = _sync_status(rest)
        message = mask_technicals(rest)
        record = {
            "line": number,
            "timestamp": _iso(moment),
            "client": client,
            "status": status,
            "path": _extract_path(rest),
            "message": message,
        }
        records.append(record)
        if status in ("error", "version_conflict", "conflict"):
            errors.append(
                {
                    "line": number,
                    "timestamp": record["timestamp"],
                    "client": client,
                    "kind": status,
                    "message": message,
                }
            )
        if status in ("conflict", "version_conflict"):
            conflicts.append(
                {
                    "line": number,
                    "timestamp": record["timestamp"],
                    "client": client,
                    "kind": status,
                    "path": record["path"],
                    "message": message,
                }
            )
    return _mask_report_paths({
        "kind": "sync",
        "source": client,
        "records": records,
        "errors": errors,
        "conflicts": conflicts,
        "summary": {
            "total": len(records),
            "by_status": dict(sorted(Counter(r["status"] for r in records).items())),
            "error_count": len(errors),
            "conflict_count": len(conflicts),
        },
        "read": spec,
        "window": window.as_dict(),
        "schema_version": None,
    })


# ---------------------------------------------------------------------------
# G-0287: logs locais do Git
# ---------------------------------------------------------------------------

_GIT_OPERATIONS = (
    "checkout",
    "rebase",
    "reset",
    "commit",
    "merge",
    "clone",
    "fetch",
    "pull",
    "push",
    "stash",
    "branch",
    "revert",
    "tag",
)
_REFLOG_LINE = re.compile(
    r"^([0-9a-fA-F]{7,40})\s+([0-9a-fA-F]{7,40})\s+(.+?)\s+(\d{9,11})\s*([+-]\d{4})?\s*\t?(.*)$"
)


def _git_operation(text: str) -> str:
    lowered = text.casefold()
    for operation in _GIT_OPERATIONS:
        if re.search(rf"\b{operation}\b", lowered):
            return operation
    first = re.match(r"\s*([a-z_]+)", lowered)
    return first.group(1) if first else "unknown"


def _extract_repository(text: str) -> str:
    match = re.search(r"(?i)(?:repo|git[-_]?dir)\s*[=:]\s*(\S+)", text)
    return _mask_path(match.group(1)) if match else ""


def parse_git_log(
    path: str | Path, *, window: ImportWindow = DEFAULT_WINDOW
) -> dict[str, Any]:
    """Reconstrói operações de um reflog/local log do Git sem expor autores."""
    lines, spec = _read_lines(path, window)
    records: list[dict[str, Any]] = []
    for number, line in lines:
        match = _REFLOG_LINE.match(line)
        if match:
            old_oid, new_oid, _author, epoch, _zone, detail = match.groups()
            moment = _parse_timestamp(int(epoch))
            operation = _git_operation(detail)
        else:
            moment, detail = _leading_timestamp(line)
            old_oid = new_oid = ""
            operation = _git_operation(detail)
        if not window.accepts(moment):
            continue
        records.append(
            {
                "line": number,
                "timestamp": _iso(moment),
                "operation": operation,
                "old_oid": old_oid,
                "new_oid": new_oid,
                "repository": _extract_repository(line) or _mask_path(Path(path).parent.name),
                "detail": mask_technicals(detail),
            }
        )
    return _mask_report_paths({
        "kind": "git",
        "records": records,
        "summary": {
            "total": len(records),
            "by_operation": dict(sorted(Counter(r["operation"] for r in records).items())),
        },
        "read": spec,
        "window": window.as_dict(),
        "schema_version": None,
    })


# ---------------------------------------------------------------------------
# G-0288: caches locais de gerenciadores de pacotes
# ---------------------------------------------------------------------------

_PACKAGE_FILE = re.compile(
    r"(?i)^(?P<name>[A-Za-z0-9_.+\-]{1,120})[-_](?P<version>\d[^\s\-_/]*)"
    r"(?:[-_.].*)?\.(?P<ext>whl|tar\.gz|tgz|deb|rpm|zip|crate|vsix|nupkg|gem)$"
)
_INDEX_FILE = re.compile(
    r"(?i)(?:^|[-_])(?:index|cache|manifest)[-_]?v?(?P<version>\d+(?:\.\d+)*)"
)


def _collect_json_entries(payload: Any) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    packages: list[dict[str, Any]] = []
    indexes: list[dict[str, Any]] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            lowered = key.casefold()
            if lowered in ("packages", "deps", "dependencies", "entries") and isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        packages.append(
                            {
                                "name": str(item.get("name") or item.get("package") or ""),
                                "version": str(item.get("version") or ""),
                                "index": str(item.get("index") or item.get("registry") or ""),
                                "index_version": str(item.get("index_version") or ""),
                            }
                        )
            elif lowered in ("indexes", "indices", "registries"):
                if isinstance(value, dict):
                    for name, version in value.items():
                        indexes.append({"name": str(name), "version": str(version)})
                elif isinstance(value, list):
                    for item in value:
                        if isinstance(item, dict):
                            indexes.append(
                                {
                                    "name": str(item.get("name") or ""),
                                    "version": str(item.get("version") or ""),
                                }
                            )
                        else:
                            indexes.append({"name": str(item), "version": ""})
            elif isinstance(value, (dict, list)):
                nested_packages, nested_indexes = _collect_json_entries(value)
                packages.extend(nested_packages)
                indexes.extend(nested_indexes)
    elif isinstance(payload, list):
        for item in payload:
            nested_packages, nested_indexes = _collect_json_entries(item)
            packages.extend(nested_packages)
            indexes.extend(nested_indexes)
    return packages, indexes


def parse_package_cache(
    path: str | Path, *, window: ImportWindow = DEFAULT_WINDOW
) -> dict[str, Any]:
    """Lista pacotes e versões de índice de um cache exportado localmente."""
    target = Path(path)
    packages: list[dict[str, Any]] = []
    indexes: list[dict[str, Any]] = []
    source = "directory"
    truncated = False
    if target.is_dir():
        entries = sorted(target.iterdir(), key=lambda item: item.name.casefold())
        truncated = len(entries) > window.max_rows
        for entry in entries[: window.max_rows]:
            if entry.is_symlink() or not entry.is_file():
                continue
            name = entry.name
            index_match = _INDEX_FILE.search(name)
            package_match = _PACKAGE_FILE.match(name)
            stat = entry.stat()
            if index_match:
                indexes.append(
                    {
                        "name": name,
                        "version": index_match.group("version"),
                        "size_bytes": stat.st_size,
                    }
                )
            elif package_match:
                packages.append(
                    {
                        "name": package_match.group("name"),
                        "version": package_match.group("version"),
                        "ecosystem": package_match.group("ext").casefold(),
                        "size_bytes": stat.st_size,
                    }
                )
            else:
                packages.append(
                    {
                        "name": name,
                        "version": "",
                        "ecosystem": "unknown",
                        "size_bytes": stat.st_size,
                    }
                )
        query = f"LIST {target.name} entries 1..{window.max_rows} (names only)"
        scanned = len(entries)
    else:
        source = "json" if target.suffix.casefold() == ".json" else "text"
        lines, spec = _read_lines(target, window)
        text = "\n".join(line for _, line in lines)
        payload: Any = None
        if source == "json":
            try:
                payload = json.loads(text)
            except (json.JSONDecodeError, ValueError):
                payload = None
        if payload is not None:
            packages, indexes = _collect_json_entries(payload)
        else:
            for line in text.splitlines():
                index_match = _INDEX_FILE.search(line)
                package_match = _PACKAGE_FILE.match(line.strip())
                if index_match:
                    indexes.append({"name": line.strip(), "version": index_match.group("version")})
                elif package_match:
                    packages.append(
                        {
                            "name": package_match.group("name"),
                            "version": package_match.group("version"),
                            "ecosystem": package_match.group("ext").casefold(),
                        }
                    )
        query = spec["query"]
        scanned = spec["scanned_lines"]
        truncated = spec["truncated"]
    # Versões de índice podem vir tanto da lista `indexes` quanto do campo
    # `index_version` de um pacote em exportações JSON; ignorar o segundo
    # deixava o resumo incompleto (G-0288).
    index_versions = {
        str(index.get("version", "")) for index in indexes if index.get("version")
    }
    index_versions.update(
        str(package["index_version"])
        for package in packages
        if package.get("index_version")
    )
    return _mask_report_paths({
        "kind": "package_cache",
        "source": source,
        "packages": packages,
        "indexes": indexes,
        "summary": {
            "package_count": len(packages),
            "index_count": len(indexes),
            "by_ecosystem": dict(
                sorted(Counter(p.get("ecosystem", "unknown") for p in packages).items())
            ),
            "index_versions": sorted(index_versions),
        },
        "read": {
            "kind": source,
            "path": str(target),
            "query": query,
            "scanned": scanned,
            "truncated": truncated,
        },
        "window": window.as_dict(),
        "schema_version": None,
    })


# ---------------------------------------------------------------------------
# G-0289: configurações de proxy a partir de exportações do usuário
# ---------------------------------------------------------------------------

_PROXY_ASSIGNMENT = re.compile(
    r"(?i)^(?:export\s+)?([A-Za-z_][\w.\-]*)\s*[:=]\s*(.+)$"
)
_PROXY_OBJECT = re.compile(
    r"(?i)^\s*(?:proxy|proxyserver)\s*[:=]\s*\{\s*server\s*[:=]\s*([^,\}\s]+)"
    r"[,\s]+port\s*[:=]\s*(\d+)"
)
_PROXY_KEYS = {
    "http_proxy": "http",
    "https_proxy": "https",
    "all_proxy": "all",
    "socks_proxy": "socks",
    "no_proxy": "no_proxy",
    "proxy": "custom",
    "proxyserver": "custom",
}


def _proxy_scope(key: str) -> str:
    lowered = key.casefold().replace("-", "_")
    for name, scope in _PROXY_KEYS.items():
        if lowered == name or lowered.endswith("_" + name):
            return scope
    return "custom"


def _proxy_setting(key: str, value: Any) -> dict[str, Any]:
    text = "" if value is None else str(value).strip().strip("\"'")
    credential_present = bool(
        _URL_CREDENTIAL.search(text)
        or re.search(r"(?i)\b(user|username|pass|password|token)\s*[:=]", text)
    )
    masked = mask_technicals(text)
    netloc = masked
    if "://" in masked:
        netloc = urlsplit(masked).netloc
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[1]
    host, port = netloc, ""
    if netloc.count(":") == 1 and netloc.rsplit(":", 1)[1].isdigit():
        host, port = netloc.rsplit(":", 1)
    return {
        "scope": _proxy_scope(key),
        "key": key,
        "host": host,
        "port": int(port) if port else None,
        "value": masked,
        "credential_present": credential_present,
    }


def _flatten_proxy(payload: Any, prefix: str = "") -> Iterator[tuple[str, Any]]:
    if isinstance(payload, dict):
        for key, value in payload.items():
            name = f"{prefix}_{key}" if prefix else str(key)
            if isinstance(value, dict) and {"server", "port"}.issubset(
                {str(k).casefold() for k in value}
            ):
                yield name, f"{value.get('server')}:{value.get('port')}"
            elif isinstance(value, (dict, list)):
                yield from _flatten_proxy(value, name)
            else:
                yield name, value
    elif isinstance(payload, list):
        for index, value in enumerate(payload):
            yield from _flatten_proxy(value, f"{prefix}_{index}")


def parse_proxy_export(
    path: str | Path, *, window: ImportWindow = DEFAULT_WINDOW
) -> dict[str, Any]:
    """Lê exportações de proxy fornecidas pelo usuário, ocultando segredos."""
    lines, spec = _read_lines(path, window)
    settings: list[dict[str, Any]] = []
    for _, line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        obj_match = _PROXY_OBJECT.match(stripped)
        if obj_match:
            settings.append(
                _proxy_setting("proxy", f"{obj_match.group(1)}:{obj_match.group(2)}")
            )
            continue
        assignment = _PROXY_ASSIGNMENT.match(stripped)
        if assignment:
            key, value = assignment.groups()
            settings.append(_proxy_setting(key, value))
            continue
        if stripped.startswith("{"):
            try:
                payload = json.loads(stripped)
            except (json.JSONDecodeError, ValueError):
                continue
            for key, value in _flatten_proxy(payload):
                if _proxy_scope(key) != "custom" or "proxy" in key.casefold():
                    settings.append(_proxy_setting(key, value))
    return _mask_report_paths({
        "kind": "proxy",
        "settings": settings,
        "summary": {
            "total": len(settings),
            "credentials_masked": sum(1 for s in settings if s["credential_present"]),
            "scopes": dict(sorted(Counter(s["scope"] for s in settings).items())),
        },
        "read": spec,
        "window": window.as_dict(),
        "schema_version": None,
    })


# ---------------------------------------------------------------------------
# G-0290: logs de falhas de clientes de e-mail armazenados localmente
# ---------------------------------------------------------------------------

_EMAIL_ERROR = re.compile(
    r"(?i)\b(error|failed|failure|timeout|timed\s+out|refused|rejected|exception|"
    r"disconnect|bounce|undeliverable)\b|\b[45]\d{2}\b"
)
_EMAIL_CODE = re.compile(r"\b([45]\d{2})\b")
_EMAIL_PHASES = (
    ("smtp", ("smtp", "send", "submit", "relay")),
    ("imap", ("imap", "fetch", "receive", "sync")),
    ("pop3", ("pop3", "pop")),
    ("auth", ("auth", "login", "authentication", "credential")),
    ("tls", ("tls", "ssl", "certificate", "handshake")),
    ("delivery", ("bounce", "reject", "delivery", "undeliverable", "spam")),
)


def _email_phase(text: str) -> str:
    lowered = text.casefold()
    for phase, tokens in _EMAIL_PHASES:
        if any(token in lowered for token in tokens):
            return phase
    return "unknown"


def parse_email_failure_log(
    path: str | Path, *, window: ImportWindow = DEFAULT_WINDOW
) -> dict[str, Any]:
    """Interpreta falhas técnicas locais de SMTP/IMAP/POP3 sem ler perfis."""
    lines, spec = _read_lines(path, window)
    records: list[dict[str, Any]] = []
    for number, line in lines:
        moment, rest = _leading_timestamp(line)
        if not _EMAIL_ERROR.search(rest):
            continue
        if not window.accepts(moment):
            continue
        code_match = _EMAIL_CODE.search(rest)
        records.append(
            {
                "line": number,
                "timestamp": _iso(moment),
                "phase": _email_phase(rest),
                "code": code_match.group(1) if code_match else "",
                "address_present": bool(_EMAIL_ADDRESS.search(line)),
                "message": mask_technicals(rest),
            }
        )
    return _mask_report_paths({
        "kind": "email_failures",
        "records": records,
        "summary": {
            "total": len(records),
            "by_phase": dict(sorted(Counter(r["phase"] for r in records).items())),
            "by_code": dict(
                sorted(Counter(r["code"] for r in records if r["code"]).items())
            ),
            "addresses_masked": sum(1 for r in records if r["address_present"]),
        },
        "read": spec,
        "window": window.as_dict(),
        "schema_version": None,
    })


# ---------------------------------------------------------------------------
# G-0291: divergência entre relógio do sistema e timestamps internos
# ---------------------------------------------------------------------------

_TIMESTAMP_COLUMNS = (
    "last_visit_time",
    "visit_date",
    "date_added",
    "dateAdded",
    "start_time",
    "timestamp",
    "visit_time",
    "last_modified",
)


def clock_skew_report(
    database: str | Path,
    *,
    reference: Any = None,
    columns: Iterable[str] | None = None,
    tolerance_seconds: float = 300.0,
    samples_per_column: int = 5,
) -> dict[str, Any]:
    """Compara timestamps internos de um banco com o relógio de referência.

    Sem ``reference`` explícito usa o ``mtime`` do arquivo como proxy do relógio
    do sistema. O epoch/unit é inferido entre as opções conhecidas (Unix
    segundos/ms/µs, Chromium µs e Cocoa segundos) escolhendo o que produz menor
    desvio mediano; a divergência é reportada em segundos, sem ajustar dados.
    """
    target = _require_file(database)
    ref_moment = (
        _parse_timestamp(reference)
        if reference is not None
        else datetime.fromtimestamp(target.stat().st_mtime, tz=timezone.utc)
    )
    if ref_moment is None:
        raise ValidationError("clock reference is not a valid timestamp")
    if isinstance(samples_per_column, bool) or not isinstance(samples_per_column, int) or samples_per_column < 1:
        raise ValidationError("samples_per_column must be a positive integer")

    wanted = [str(name) for name in (columns or _TIMESTAMP_COLUMNS)]
    with closing(_connect_read_only(target)) as connection:
        tables = sorted(
            str(row[0])
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            )
        )
        selected: list[tuple[str, str]] = []
        for column in wanted:
            for table in tables:
                column_names = {
                    str(row[1]).casefold()
                    for row in connection.execute(f"PRAGMA table_info({_quote(table)})")
                }
                if column.casefold() in column_names:
                    selected.append((table, column))
            if len(selected) >= 8:
                break
        raw: list[tuple[str, str, int | float]] = []
        for table, column in selected:
            rows = connection.execute(
                f"SELECT {_quote(column)} AS value FROM {_quote(table)} "
                f"WHERE {_quote(column)} IS NOT NULL ORDER BY {_quote(column)} DESC LIMIT ?",
                (samples_per_column,),
            ).fetchall()
            for row in rows:
                value = row["value"]
                if isinstance(value, (int, float)) and not isinstance(value, bool):
                    raw.append((table, column, value))

    report: dict[str, Any] = {
        "reference": _iso(ref_moment),
        "reference_source": "argument" if reference is not None else "file_mtime",
        "columns": [f"{table}.{column}" for table, column in selected],
        "samples": [],
        "skew_seconds": {},
        "divergent": False,
        "schema_version": sqlite_schema_info(target),
    }
    if not raw:
        report["note"] = "no numeric timestamp columns found"
        report["integrity"] = artifact_sqlite_integrity(target)
        return _mask_report_paths(report)

    best: tuple[float, str, list[float]] | None = None
    for epoch_key in _EPOCHS:
        skews: list[float] = []
        for _table, _column, value in raw:
            moment = _numeric_to_datetime(value, epoch_key)
            if moment is not None:
                skews.append((moment - ref_moment).total_seconds())
        if not skews:
            continue
        score = sorted(abs(skew) for skew in skews)[len(skews) // 2]
        if best is None or score < best[0]:
            best = (score, epoch_key, skews)
    assert best is not None  # raw is non-empty and every epoch converts numbers
    _score, epoch_key, skews = best
    samples: list[dict[str, Any]] = []
    for table, column, value in raw:
        moment = _numeric_to_datetime(value, epoch_key)
        if moment is not None:
            samples.append(
                {
                    "table": table,
                    "column": column,
                    "value": value,
                    "timestamp": _iso(moment),
                }
            )
    report.update(
        {
            "epoch": epoch_key,
            "unit": "microseconds" if epoch_key.endswith("_us") else "seconds"
            if epoch_key.endswith("_s")
            else "milliseconds",
            "samples": samples,
            "skew_seconds": {
                "min": round(min(skews), 3),
                "max": round(max(skews), 3),
                "mean": round(sum(skews) / len(skews), 3),
            },
            "divergent": max(abs(skew) for skew in skews) > tolerance_seconds,
            "integrity": artifact_sqlite_integrity(target),
        }
    )
    return _mask_report_paths(report)


# ---------------------------------------------------------------------------
# G-0292: aplicações com dados locais potencialmente relevantes
# ---------------------------------------------------------------------------

_APP_MARKERS = (
    ("chromium", ("History", "Cookies", "Preferences", "Web Data"), "browser"),
    ("firefox", ("places.sqlite", "prefs.js", "webappsstore.sqlite"), "browser"),
    ("webkit", ("History.db",), "browser"),
    ("sync_client", ("Sync.log", "dropbox.db", "syncthing", "nextcloud"), "sync"),
    ("git", (".git",), "vcs"),
    ("email_client", ("INBOX", "INBOX.msf", "popstate.dat", "msgFilterRules.dat"), "mail"),
    ("package_cache", ("_cacache", "index-v5", "npm-cache", ".gradle"), "package"),
    ("vpn_config", ("*.ovpn",), "vpn"),
)


def relevant_apps_report(
    root: str | Path, *, max_files: int = 2000
) -> dict[str, Any]:
    """Inventaria marcadores de aplicações locais, sem ler seu conteúdo."""
    base = Path(root)
    if not base.is_dir():
        raise ValidationError("root must be an existing directory")
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
        raise ValidationError("max_files must be a positive integer")
    apps: list[dict[str, Any]] = []
    scanned = 0
    truncated = False

    def add(app: str, kind: str, path: Path, is_dir: bool = False) -> None:
        stat = path.stat()
        apps.append(
            {
                "app": app,
                "kind": kind,
                "path": str(path),
                "is_dir": is_dir,
                "size_bytes": 0 if is_dir else stat.st_size,
                "mtime": _iso(datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc)),
            }
        )

    for current, dirs, files in os.walk(base, followlinks=False):
        for name in sorted(dirs):
            lowered = name.casefold()
            for app, markers, kind in _APP_MARKERS:
                if any(fnmatch.fnmatch(lowered, marker.casefold()) for marker in markers):
                    candidate = Path(current) / name
                    if not candidate.is_symlink():
                        add(app, kind, candidate, True)
                    break
        dirs[:] = sorted(d for d in dirs if not (Path(current) / d).is_symlink())[:100]
        for name in sorted(files):
            scanned += 1
            if scanned > max_files:
                truncated = True
                break
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            lowered = name.casefold()
            for app, markers, kind in _APP_MARKERS:
                if any(fnmatch.fnmatch(lowered, marker.casefold()) for marker in markers):
                    add(app, kind, path)
                    break
        if truncated:
            break
    return _mask_report_paths({
        "kind": "relevant_apps",
        "root": str(base),
        "apps": apps,
        "summary": {
            "total": len(apps),
            "by_app": dict(sorted(Counter(a["app"] for a in apps).items())),
        },
        "scanned": scanned,
        "truncated": truncated,
        "read": {
            "kind": "walk",
            "query": f"WALK {_mask_path(str(base))} (metadata only)",
        },
        "window": None,
        "schema_version": None,
    })


# ---------------------------------------------------------------------------
# G-0293: política de mascaramento de campos de navegação
# ---------------------------------------------------------------------------

_OPAQUE_SEGMENT = re.compile(r"^[A-Za-z0-9_\-]{24,}$")


@dataclass(frozen=True, slots=True)
class NavigationMaskPolicy:
    """Remove valores sensíveis de URLs antes de incluí-las em um caso."""

    mask_query: bool = True
    mask_userinfo: bool = True
    mask_fragment: bool = True
    sensitive_segments: tuple[str, ...] = (
        "token",
        "session",
        "auth",
        "sso",
        "oauth",
        "code",
        "key",
    )
    replacement: str = REDACTED
    fields: tuple[str, ...] = ("url", "referrer", "title", "target_path")

    def apply(self, value: Any) -> str:
        text = "" if value is None else str(value)
        try:
            parts = urlsplit(text)
        except ValueError:
            parts = None  # URLs IPv6 malformadas, por exemplo
        if parts is None or not parts.scheme or not parts.netloc:
            if "/" in text or "\\" in text:
                return _mask_path(text)
            return mask_technicals(text)
        netloc = parts.netloc
        if self.mask_userinfo and "@" in netloc:
            netloc = netloc.rsplit("@", 1)[1]
        segments: list[str] = []
        for segment in parts.path.split("/"):
            lowered = segment.casefold()
            sensitive = any(
                lowered == name or lowered.startswith(name + "=")
                for name in self.sensitive_segments
            )
            opaque = bool(_OPAQUE_SEGMENT.match(segment)) and sum(
                char.isdigit() for char in segment
            ) >= 8
            segments.append(self.replacement if sensitive or opaque else segment)
        if self.mask_query:
            query = self.replacement if parts.query else ""
        else:
            pairs = [
                (key, self.replacement if key.casefold() in self.sensitive_segments else value)
                for key, value in parse_qsl(parts.query, keep_blank_values=True)
            ]
            query = urlencode(pairs)
        fragment = self.replacement if self.mask_fragment and parts.fragment else parts.fragment
        return urlunsplit((parts.scheme, netloc, "/".join(segments), query, fragment))

    def apply_records(
        self, records: Iterable[Mapping[str, Any]], fields: Iterable[str] | None = None
    ) -> tuple[list[dict[str, Any]], int]:
        selected = tuple(fields) if fields is not None else self.fields
        result: list[dict[str, Any]] = []
        masked = 0
        for record in records:
            item = dict(record)
            for key in selected:
                value = item.get(key)
                if isinstance(value, str) and value:
                    replaced = self.apply(value)
                    if replaced != value:
                        masked += 1
                    item[key] = replaced
            result.append(item)
        return result, masked


# ---------------------------------------------------------------------------
# G-0295 / G-0296 / G-0298: consulta auditável, versão e integridade
# ---------------------------------------------------------------------------


def sqlite_schema_info(path: str | Path) -> dict[str, Any]:
    """Reporta versões declaradas e família do schema sem alterar o banco."""
    target = _require_file(path)
    with closing(_connect_read_only(target)) as connection:
        rows = connection.execute(
            "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"
        ).fetchall()
        tables = sorted(str(row[1]) for row in rows if row[0] == "table")
        indexes = sorted(str(row[1]) for row in rows if row[0] == "index")
        triggers = sorted(str(row[1]) for row in rows if row[0] == "trigger")

        def pragma(name: str) -> int:
            try:
                value = connection.execute(f"PRAGMA {name}").fetchone()[0]
                return int(value)
            except (sqlite3.Error, TypeError, ValueError, IndexError):
                return 0

        user_version = pragma("user_version")
        schema_version = pragma("schema_version")
        application_id = pragma("application_id")
    lowered = {name.casefold() for name in tables}
    family = _family_from_tables(lowered)
    return _mask_report_paths({
        "path": str(target),
        "family": family,
        "user_version": user_version,
        "schema_version": schema_version,
        "application_id": application_id,
        "table_count": len(tables),
        "index_count": len(indexes),
        "trigger_count": len(triggers),
        "tables": tables,
    })


def _family_from_tables(tables: set[str]) -> str:
    if "moz_places" in tables:
        return "firefox"
    if {"urls", "visits"}.issubset(tables):
        return "chromium"
    if {"history_items", "history_visits"}.issubset(tables):
        return "webkit"
    return "unknown"


def artifact_sqlite_integrity(path: str | Path, *, full: bool = False) -> dict[str, Any]:
    """Verifica integridade estrutural e sinaliza cópia SQLite inconsistente."""
    target = _require_file(path)
    check = "integrity_check" if full else "quick_check"
    issues: list[str] = []
    errors: list[str] = []
    with closing(_connect_read_only(target)) as connection:
        try:
            rows = connection.execute(f"PRAGMA {check}").fetchall()
            issues = [str(row[0]) for row in rows if str(row[0]).casefold() != "ok"]
        except sqlite3.DatabaseError as exc:
            errors.append(mask_technicals(exc))
    wal = Path(str(target) + "-wal")
    shm = Path(str(target) + "-shm")
    wal_bytes = wal.stat().st_size if wal.is_file() else 0
    shm_bytes = shm.stat().st_size if shm.is_file() else 0
    return {
        "check": check,
        "ok": not issues and not errors,
        "issues": issues,
        "errors": errors,
        "wal_present": wal.exists(),
        "shm_present": shm.exists(),
        "wal_bytes": wal_bytes,
        "shm_bytes": shm_bytes,
        # WAL não vazio ao lado da cópia indica que páginas confirmadas podem
        # ter ficado fora do arquivo copiado (immutable=1 as ignora).
        "inconsistent_copy": bool(issues or errors) or wal_bytes > 0,
    }
sqlite_integrity = artifact_sqlite_integrity  # W8-FIX-01: compat alias for the pre-disambiguation name


def read_sqlite_rows(
    path: str | Path,
    sql: str,
    params: Iterable[Any] = (),
    *,
    window: ImportWindow = DEFAULT_WINDOW,
    time_column: str | None = None,
    epoch: str | None = None,
) -> dict[str, Any]:
    """Único ponto de leitura SQL: executa SELECT e devolve o rastro da query.

    ``epoch`` informa como interpretar colunas de tempo numéricas na janela;
    sem ele valores brutos de época não são confundidos com epoch Unix.
    """
    if not isinstance(sql, str) or not sql.strip().casefold().startswith("select"):
        raise ValidationError("only SELECT statements are allowed")
    base_sql = sql.strip().rstrip(";")
    if base_sql.count(";") or re.search(r"(?i)\bLIMIT\b", base_sql):
        raise ValidationError("SQL must be a single SELECT without LIMIT")
    if epoch is not None and epoch not in _EPOCHS:
        raise ValidationError(f"unknown timestamp epoch: {epoch}")
    # O limite vem de ImportWindow (inteiro validado) e é literal: isso evita
    # colidir com placeholders já presentes nos parâmetros do chamador. Lemos
    # uma linha a mais para saber se o limite foi realmente atingido.
    fetch_limit = window.max_rows + 1
    final_sql = base_sql + f" LIMIT {fetch_limit}"
    values = tuple(params)
    audited_params = [
        mask_technicals(value) if isinstance(value, str) else value for value in values
    ]
    with closing(_connect_read_only(path)) as connection:
        fetched = [
            dict(row)
            for row in connection.execute(final_sql, values).fetchall()
        ]
    truncated = len(fetched) > window.max_rows
    rows = fetched[: window.max_rows]
    if time_column:
        accepted: list[dict[str, Any]] = []
        for row in rows:
            value = row.get(time_column)
            moment = (
                _numeric_to_datetime(value, epoch) or _parse_timestamp(value)
                if epoch is not None
                else _parse_timestamp(value)
            )
            if window.accepts(moment):
                accepted.append(row)
        rows = accepted
    return _mask_report_paths({
        "query": final_sql,
        "params": audited_params,
        "rows": rows,
        "truncated": truncated,
        "schema_version": sqlite_schema_info(path),
        "integrity": artifact_sqlite_integrity(path),
    })


# ---------------------------------------------------------------------------
# G-0300: adaptadores independentes por família
# ---------------------------------------------------------------------------

_ELECTRON_MARKER_FILES = ("Preferences", "preferences.json", "electron.json")


def _looks_electron(path: Path) -> bool:
    # O nome do arquivo não é evidência: qualquer Chromium renomeado para
    # "electron-..." seria reclassificado. Exige-se o marcador explícito.
    for name in _ELECTRON_MARKER_FILES:
        marker = path.parent / name
        if not marker.is_file():
            continue
        try:
            payload = json.loads(marker.read_text(encoding="utf-8", errors="replace"))
        except (json.JSONDecodeError, ValueError, OSError):
            continue
        if isinstance(payload, dict) and "electron" in payload:
            return True
    return False


@dataclass(frozen=True, slots=True)
class BrowserAdapter:
    """Adaptador isolado para uma família de navegador.

    Cada instância conhece suas próprias tabelas, coluna de tempo e epoch, sem
    compartilhar regex ou conversões com as outras famílias.
    """

    family: str
    description: str
    url_table: str
    visit_table: str
    time_column: str
    epoch: str
    join_column: str
    visit_id_column: str
    title_column: str = "title"
    title_source: str = "url"
    require_electron_marker: bool = False

    def matches(self, tables: set[str]) -> bool:
        required = {self.url_table.casefold(), self.visit_table.casefold()}
        if not required.issubset(tables):
            return False
        if self.require_electron_marker:
            return False  # verificado separadamente por detect_family()
        return True

    def sql(self) -> str:
        url = _quote(self.url_table)
        visit = _quote(self.visit_table)
        title = (
            f"v.{_quote(self.title_column)}"
            if self.title_source == "visit"
            else f"u.{_quote(self.title_column)}"
        )
        return (
            f"SELECT v.{_quote(self.visit_id_column)} AS visit_id, "
            f"u.{_quote('url')} AS url, {title} AS title, "
            f"v.{_quote(self.time_column)} AS timestamp, "
            f"u.{_quote('id')} AS url_id "
            f"FROM {visit} AS v JOIN {url} AS u "
            f"ON u.{_quote('id')} = v.{_quote(self.join_column)} "
            f"ORDER BY v.{_quote(self.time_column)} DESC"
        )

    def read(
        self,
        path: str | Path,
        *,
        window: ImportWindow = DEFAULT_WINDOW,
        policy: NavigationMaskPolicy | None = None,
    ) -> dict[str, Any]:
        result = read_sqlite_rows(
            path,
            self.sql(),
            window=window,
            time_column="timestamp",
            epoch=self.epoch,
        )
        records: list[dict[str, Any]] = []
        for row in result["rows"]:
            moment = _numeric_to_datetime(row.get("timestamp"), self.epoch)
            records.append(
                {
                    "family": self.family,
                    "artifact": "history",
                    "visit_id": row.get("visit_id"),
                    "url_id": row.get("url_id"),
                    "url": str(row.get("url") or ""),
                    "title": str(row.get("title") or ""),
                    "timestamp": _iso(moment),
                    "epoch": self.epoch,
                }
            )
        report: dict[str, Any] = {
            "kind": "browser_history",
            "family": self.family,
            "records": records,
            "read": {
                "kind": "sqlite",
                "path": str(path),
                "query": result["query"],
                "params": result["params"],
                "rows": len(result["rows"]),
                "truncated": result["truncated"],
            },
            "schema_version": result["schema_version"],
            "integrity": result["integrity"],
            "window": window.as_dict(),
        }
        if policy is not None:
            report["records"], report["masked_records"] = policy.apply_records(records)
        return _mask_report_paths(report)


CHROMIUM_ADAPTER = BrowserAdapter(
    family="chromium",
    description="Chromium History (urls/visits, microseconds since 1601)",
    url_table="urls",
    visit_table="visits",
    time_column="visit_time",
    epoch="chromium_us",
    join_column="url",
    visit_id_column="id",
)
FIREFOX_ADAPTER = BrowserAdapter(
    family="firefox",
    description="Firefox places.sqlite (moz_places/moz_historyvisits, Unix microseconds)",
    url_table="moz_places",
    visit_table="moz_historyvisits",
    time_column="visit_date",
    epoch="unix_us",
    join_column="place_id",
    visit_id_column="id",
)
WEBKIT_ADAPTER = BrowserAdapter(
    family="webkit",
    description="WebKit/Safari History.db (history_items/history_visits, Cocoa seconds)",
    url_table="history_items",
    visit_table="history_visits",
    time_column="visit_time",
    epoch="cocoa_s",
    join_column="history_item",
    visit_id_column="id",
    title_source="visit",
)
ELECTRON_ADAPTER = BrowserAdapter(
    family="electron",
    description="Chromium History inside an Electron application",
    url_table="urls",
    visit_table="visits",
    time_column="visit_time",
    epoch="chromium_us",
    join_column="url",
    visit_id_column="id",
    require_electron_marker=True,
)
ADAPTERS: dict[str, BrowserAdapter] = {
    adapter.family: adapter
    for adapter in (CHROMIUM_ADAPTER, FIREFOX_ADAPTER, WEBKIT_ADAPTER, ELECTRON_ADAPTER)
}


def detect_family(path: str | Path) -> str:
    """Detecta a família pelo schema e por marcador explícito de Electron.

    O nome do arquivo nunca decide a família: um banco Chromium renomeado
    continua sendo Chromium, e Electron exige o marcador no mesmo diretório.
    """
    target = _require_file(path)
    with closing(_connect_read_only(target)) as connection:
        tables = {
            str(row[0]).casefold()
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    chromium_tables = {
        CHROMIUM_ADAPTER.url_table.casefold(),
        CHROMIUM_ADAPTER.visit_table.casefold(),
    }
    if _looks_electron(target) and chromium_tables.issubset(tables):
        return ELECTRON_ADAPTER.family
    for adapter in (CHROMIUM_ADAPTER, FIREFOX_ADAPTER, WEBKIT_ADAPTER):
        if adapter.matches(tables):
            return adapter.family
    return "unknown"


def read_browser_history(
    path: str | Path,
    *,
    family: str | None = None,
    window: ImportWindow = DEFAULT_WINDOW,
    policy: NavigationMaskPolicy | None = None,
) -> dict[str, Any]:
    """Lê o histórico usando exclusivamente o adaptador da família escolhida."""
    resolved = family or detect_family(path)
    adapter = ADAPTERS.get(resolved)
    if adapter is None:
        raise ValidationError(f"unknown browser family: {resolved}")
    return adapter.read(path, window=window, policy=policy)


# ---------------------------------------------------------------------------
# G-0299: modo somente estatísticas agregadas
# ---------------------------------------------------------------------------

_CONTENT_KEYS = (
    "records",
    "errors",
    "conflicts",
    "packages",
    "indexes",
    "settings",
    "apps",
    "lines",
    "raw",
    "rows",
)


def build_statistics(report: Mapping[str, Any]) -> dict[str, Any]:
    """Resume um relatório sem preservar nenhum valor original de registro."""
    # Apenas a lista primária entra na amostra: errors/conflicts em um log de
    # sincronização são subconjuntos de records e não devem ser contados duas
    # vezes nas estatísticas agregadas.
    source: list[Any] = []
    for key in ("records", "packages", "settings", "apps", "errors", "conflicts"):
        value = report.get(key)
        if isinstance(value, list):
            source = list(value)
            break
    statuses: Counter[str] = Counter()
    days: Counter[str] = Counter()
    timestamps: list[datetime] = []
    for item in source:
        if not isinstance(item, Mapping):
            continue
        for key in ("status", "kind", "phase", "scope", "app", "family", "operation"):
            value = item.get(key)
            if value:
                statuses[f"{key}:{value}"] += 1
                break
        moment = _parse_timestamp(item.get("timestamp") or item.get("time") or item.get("mtime"))
        if moment is not None:
            timestamps.append(moment)
            days[_iso(moment)[:10]] += 1
    return {
        "total": len(source),
        "by_category": dict(sorted(statuses.items())),
        "by_day": dict(sorted(days.items())),
        "first_timestamp": _iso(min(timestamps)) if timestamps else "",
        "last_timestamp": _iso(max(timestamps)) if timestamps else "",
    }


def aggregate_report(report: Mapping[str, Any]) -> dict[str, Any]:
    """Descarta conteúdo importado e mantém apenas metadados e agregados."""
    result = {key: value for key, value in report.items() if key not in _CONTENT_KEYS}
    result["statistics"] = build_statistics(report)
    result["content_discarded"] = True
    return _mask_report_paths(result)


# ---------------------------------------------------------------------------
# Ponto de entrada único
# ---------------------------------------------------------------------------


def _detect_kind(path: Path) -> str:
    if path.is_dir():
        return "relevant_apps"
    name = path.name.casefold()
    if "sync" in name:
        return "sync"
    if "git" in name:
        return "git"
    if "proxy" in name:
        return "proxy"
    if any(token in name for token in ("mail", "email", "smtp")):
        return "email"
    if any(token in name for token in ("package", "cache", "index")):
        return "package"
    if name in ("history", "places.sqlite", "history.db") or name.endswith((".db", ".sqlite")):
        return "browser"
    return "unknown"


def analyze(
    path: str | Path,
    *,
    kind: str | None = None,
    window: ImportWindow = DEFAULT_WINDOW,
    policy: NavigationMaskPolicy | None = None,
    aggregate_only: bool = False,
    family: str | None = None,
    reference: Any = None,
) -> dict[str, Any]:
    """Seleciona o parser pelo tipo de artefato e aplica janela/mascara/agregação."""
    target = Path(path)
    resolved = kind or _detect_kind(target)
    if resolved == "sync":
        report = parse_sync_log(target, window=window)
    elif resolved == "git":
        report = parse_git_log(target, window=window)
    elif resolved == "package":
        report = parse_package_cache(target, window=window)
    elif resolved == "proxy":
        report = parse_proxy_export(target, window=window)
    elif resolved == "email":
        report = parse_email_failure_log(target, window=window)
    elif resolved == "relevant_apps":
        report = relevant_apps_report(target)
    elif resolved == "browser":
        report = read_browser_history(target, family=family, window=window, policy=policy)
    elif resolved == "clock":
        report = clock_skew_report(target, reference=reference)
    else:
        raise ValidationError(f"cannot determine artifact kind for {target.name}")
    report["requested_kind"] = resolved
    if policy is not None and resolved != "browser" and "records" in report:
        report["records"], report["masked_records"] = policy.apply_records(report["records"])
    if aggregate_only:
        report = aggregate_report(report)
    return report


# ---------------------------------------------------------------------------
# G-0297: gerador de perfis fictícios para testes
# ---------------------------------------------------------------------------

_FIXTURE_TIME = datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc)
_FIXTURE_URL = "https://example.invalid/path?token=SECRET123"


def _chromium_us(moment: datetime) -> int:
    delta = moment - CHROMIUM_EPOCH
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def write_fixture_profile(
    directory: str | Path, *, family: str = "chromium"
) -> dict[str, Path]:
    """Cria um perfil fictício (domínio ``.invalid``) para testes determinísticos.

    Esta é a única função do módulo que escreve em disco e deve ser usada apenas
    com diretórios temporários. Nenhum dado pessoal real é gerado.
    """
    if family not in ADAPTERS:
        raise ValidationError(f"unknown browser family: {family}")
    base = Path(directory)
    base.mkdir(parents=True, exist_ok=True)
    paths: dict[str, Path] = {}

    if family in ("chromium", "electron"):
        history = base / ("Electron History.sqlite" if family == "electron" else "History")
        with closing(sqlite3.connect(history)) as connection:
            with connection:
                connection.executescript(
                    "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, "
                    "visit_count INTEGER, typed_count INTEGER); "
                    "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, "
                    "visit_time INTEGER, transition INTEGER);"
                )
                connection.execute("PRAGMA user_version = 3")
                connection.execute(
                    "INSERT INTO urls VALUES (1, ?, 'Página fictícia', 2, 1)",
                    (_FIXTURE_URL,),
                )
                connection.execute(
                    "INSERT INTO visits VALUES (1, 1, ?, 0)", (_chromium_us(_FIXTURE_TIME),)
                )
        paths["history"] = history
        if family == "electron":
            (base / "Preferences").write_text(
                json.dumps({"electron": True, "app": "fixture-app"}), encoding="utf-8"
            )
    elif family == "firefox":
        history = base / "places.sqlite"
        unix_us = int((_FIXTURE_TIME - UNIX_EPOCH).total_seconds() * 1_000_000)
        with closing(sqlite3.connect(history)) as connection:
            with connection:
                connection.executescript(
                    "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, "
                    "visit_count INTEGER, typed INTEGER); "
                    "CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, "
                    "visit_date INTEGER, visit_type INTEGER);"
                )
                connection.execute("PRAGMA user_version = 9")
                connection.execute(
                    "INSERT INTO moz_places VALUES (1, ?, 'Página fictícia', 2, 1)",
                    (_FIXTURE_URL,),
                )
                connection.execute(
                    "INSERT INTO moz_historyvisits VALUES (1, 1, ?, 1)", (unix_us,)
                )
        paths["history"] = history
    else:
        history = base / "History.db"
        cocoa_seconds = (_FIXTURE_TIME - COCOA_EPOCH).total_seconds()
        with closing(sqlite3.connect(history)) as connection:
            with connection:
                connection.executescript(
                    "CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, "
                    "domain_expansion TEXT, visit_count INTEGER); "
                    "CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, "
                    "visit_time REAL, title TEXT);"
                )
                connection.execute("PRAGMA user_version = 1")
                connection.execute(
                    "INSERT INTO history_items VALUES (1, ?, 'example.invalid', 2)",
                    (_FIXTURE_URL,),
                )
                connection.execute(
                    "INSERT INTO history_visits VALUES (1, 1, ?, 'Página fictícia')",
                    (cocoa_seconds,),
                )
        paths["history"] = history

    first_sha = "1" * 40
    second_sha = "2" * 40
    fixture_epoch = int(_FIXTURE_TIME.timestamp())
    sync_log = base / "Sync.log"
    sync_log.write_text(
        "\n".join(
            (
                "2026-01-15T12:00:01Z INFO synced /home/analyst/notes.txt",
                "2026-01-15T12:00:02Z ERROR upload failed token=SECRET123",
                "2026-01-15T12:00:03Z WARN version conflict on /home/analyst/notes.txt",
                "2026-01-15T12:00:04Z INFO syncing /home/analyst/report.txt",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    paths["sync_log"] = sync_log

    git_log = base / "git.log"
    git_log.write_text(
        "\n".join(
            (
                f"{first_sha} {second_sha} Analista Ficticio <analyst@example.invalid> "
                f"{fixture_epoch} +0000\tcommit (initial): fixture commit",
                "2026-01-15T12:10:00Z checkout repo=/home/analyst/project",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    paths["git_log"] = git_log

    package_cache = base / "packages.json"
    package_cache.write_text(
        json.dumps(
            {
                "packages": [
                    {"name": "fixture-lib", "version": "1.2.3", "index": "pypi"},
                    {"name": "other-lib", "version": "0.9.0", "index": "pypi"},
                ],
                "indexes": [{"name": "index-v5", "version": "5"}],
            }
        ),
        encoding="utf-8",
    )
    paths["package_cache"] = package_cache

    proxy_export = base / "proxy.txt"
    proxy_export.write_text(
        "https_proxy=http://user:SECRET123@proxy.example.invalid:8080\n"
        "no_proxy=localhost,example.invalid\n",
        encoding="utf-8",
    )
    paths["proxy_export"] = proxy_export

    email_log = base / "mail.log"
    email_log.write_text(
        "\n".join(
            (
                "2026-01-15T12:05:00Z SMTP 550 rejected <analyst@example.invalid>",
                "2026-01-15T12:05:01Z IMAP authentication failed password=SECRET123",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    paths["email_log"] = email_log
    paths["directory"] = base
    return paths
