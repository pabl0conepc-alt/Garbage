"""BagIt packaging for verifiable evidence transfer (catalogue G-0021/G-0022).

Implements the parts of RFC 8493 needed to move evidence between environments:
``bagit.txt``, ``bag-info.txt``, one or more ``manifest-<algorithm>.txt`` files
(SHA-256 and SHA-512), and the optional ``fetch.txt``. Files are copied into a
new bag directory; the source is only ever read, never changed.

``create_bag`` produces a bag and a structured description of it. ``verify_bag``
returns a structured report instead of raising for problems found in a received
bag, so a caller can decide whether to accept it. A bag is reported as valid
only when every manifest entry matches the bytes on disk, every payload file is
listed in every manifest, no extra payload file is present, all ``fetch.txt``
entries have been materialised, and no path is unsafe. Nothing is downloaded:
``fetch.txt`` is parsed for validation, never followed.

This module uses only the Python standard library and performs no network I/O.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

__all__ = ["BagItError", "create_bag", "verify_bag"]


class BagItError(ValueError):
    """Invalid bag creation request or unsafe bag path.

    Verification of a received bag does not raise for content problems; it
    returns a report with ``valid=False``. Callers mapping this module into an
    HTTP layer can translate that flag however the layer requires.
    """


VERSIONS = ("0.97", "1.0")
DEFAULT_VERSION = "1.0"
ENCODING = "UTF-8"
PAYLOAD_DIR = "data"
DIGESTS: dict[str, Any] = {"sha256": hashlib.sha256, "sha512": hashlib.sha512}
_CHUNK = 1024 * 1024
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Paths are written one per line in manifests/fetch.txt. Tabs, CR and LF break
# that line-oriented format, so they are unsafe in bag paths even though they
# are legal characters in tag values and URLs (which use _CONTROL).
_PATH_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_DRIVE = re.compile(r"^[A-Za-z]:")
_ENCODED_TRAVERSAL = ("%2e", "%2f", "%5c", "%00")
_INFO_KEY = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*$")
_CANONICAL_INFO = {
    "bagging-date": "Bagging-Date",
    "bag-size": "Bag-Size",
    "payload-oxum": "Payload-Oxum",
}
_SKIP_INFO = {"tag-file-character-encoding", "bagit-version"}


def _as_path(value: object, field: str) -> Path:
    try:
        return Path(os.fspath(value))  # type: ignore[arg-type]
    except TypeError as exc:
        raise BagItError(f"{field} must be a filesystem path") from exc


def _validate_path_text(value: str, field: str) -> str:
    """Reject unsafe components; return the text unchanged."""
    if not isinstance(value, str) or not value:
        raise BagItError(f"{field}: empty path")
    if _PATH_CONTROL.search(value):
        raise BagItError(f"{field}: control characters are not allowed in a path")
    if "\\" in value:
        raise BagItError(f"{field}: BagIt paths must use '/' as separator")
    if value.startswith("/") or _DRIVE.match(value):
        raise BagItError(f"{field}: absolute paths are not allowed ({value!r})")
    parts = value.split("/")
    if ".." in parts:
        raise BagItError(f"{field}: '..' is not allowed in a bag path ({value!r})")
    if any(part in ("", ".") for part in parts):
        raise BagItError(f"{field}: empty or '.' path components are not allowed ({value!r})")
    return value


def _bagit_path(value: str, field: str) -> str:
    """Decode a manifest/fetch path safely and require it to be under data/."""
    raw = _validate_path_text(value, field)
    lowered = raw.lower()
    if any(marker in lowered for marker in _ENCODED_TRAVERSAL):
        raise BagItError(f"{field}: percent-encoded traversal is not allowed ({value!r})")
    decoded = unquote(raw)
    _validate_path_text(decoded, field)
    if not decoded.startswith(PAYLOAD_DIR + "/"):
        raise BagItError(f"{field}: payload paths must start with data/ ({value!r})")
    return decoded


def _encode_path(value: str, field: str) -> tuple[str, str]:
    """Return (encoded manifest path, decoded bag path) for a local payload path."""
    encoded = value.replace("%", "%25")
    return encoded, _bagit_path(encoded, field)


def _normalize_algorithms(algorithms: object) -> list[str]:
    if isinstance(algorithms, str):
        algorithms = [algorithms]
    try:
        items = list(algorithms)  # type: ignore[arg-type]
    except TypeError as exc:
        raise BagItError("algorithms must be an iterable of 'sha256'/'sha512'") from exc
    if not items:
        raise BagItError("at least one checksum algorithm is required")
    result: list[str] = []
    for item in items:
        if not isinstance(item, str) or item.lower() not in DIGESTS:
            raise BagItError(f"unsupported checksum algorithm: {item!r}")
        name = item.lower()
        if name not in result:
            result.append(name)
    return sorted(result)


def _digest_length(algorithm: str) -> int:
    return DIGESTS[algorithm]().digest_size * 2


def _write_lines(path: Path, lines: list[str]) -> None:
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8", newline="\n")


def _read_tag_file(path: Path) -> list[str]:
    try:
        text = path.read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise BagItError(f"cannot read UTF-8 tag file {path.name}: {exc}") from exc
    return text.splitlines()


def _parse_tag_lines(lines: Iterable[str], filename: str) -> dict[str, str]:
    """Parse label: value lines (with RFC 8493 continuation lines) case-insensitively."""
    fields: dict[str, str] = {}
    order: list[str] = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        if line[0] in (" ", "\t"):
            if not order:
                raise BagItError(f"{filename}:{number}: continuation without a label")
            fields[order[-1]] += " " + line.strip()
            continue
        if ":" not in line:
            raise BagItError(f"{filename}:{number}: expected 'label: value'")
        label, value = line.split(":", 1)
        label = label.strip()
        if not label:
            raise BagItError(f"{filename}:{number}: empty label")
        key = label.lower()
        fields[key] = value.strip()
        if key not in order:
            order.append(key)
    return fields


def _hash_file(path: Path, algorithms: list[str]) -> tuple[int, dict[str, str]]:
    hashers = {name: DIGESTS[name]() for name in algorithms}
    size = 0
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(_CHUNK), b""):
            size += len(chunk)
            for hasher in hashers.values():
                hasher.update(chunk)
    return size, {name: hasher.hexdigest() for name, hasher in hashers.items()}


def _human_size(size: int) -> str:
    if size < 1024:
        return f"{size} bytes"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    if size < 1024 * 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    return f"{size / (1024 * 1024 * 1024):.1f} GB"


def _validate_info(info: object) -> list[tuple[str, str]]:
    if info is None:
        return []
    if not isinstance(info, Mapping):
        raise BagItError("bag_info must be a mapping of label to value")
    result: list[tuple[str, str]] = []
    seen: set[str] = set()
    for key, value in info.items():
        if not isinstance(key, str) or not _INFO_KEY.fullmatch(key):
            raise BagItError(f"invalid bag-info label: {key!r}")
        if not isinstance(value, str) or _CONTROL.search(value) or "\n" in value or "\r" in value:
            raise BagItError(f"bag-info value for {key!r} must be a single line of text")
        if len(value) > 2000:
            raise BagItError(f"bag-info value for {key!r} exceeds 2000 characters")
        if key.lower() in seen:
            raise BagItError(f"duplicate bag-info label: {key!r}")
        seen.add(key.lower())
        result.append((key, value))
    return result


def _normalize_fetch(fetch: object, payload: set[str]) -> list[dict[str, Any]]:
    """Accept {path: url} or an iterable of (url, path[, size]) / mappings."""
    if fetch is None:
        return []
    if isinstance(fetch, Mapping):
        raw_items: list[Any] = [
            {"url": url, "path": path, "size": None} for path, url in fetch.items()
        ]
    elif isinstance(fetch, Iterable) and not isinstance(fetch, (str, bytes)):
        raw_items = list(fetch)
    else:
        raise BagItError("fetch must be a mapping or an iterable of fetch entries")

    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_items:
        if isinstance(item, Mapping):
            url, path, size = item.get("url"), item.get("path"), item.get("size")
        elif isinstance(item, (tuple, list)) and len(item) in (2, 3):
            url, path = item[0], item[1]
            size = item[2] if len(item) == 3 else None
        else:
            raise BagItError(f"invalid fetch entry: {item!r}")
        if (
            not isinstance(url, str)
            or not url
            or any(char.isspace() for char in url)
            or _CONTROL.search(url)
            or not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", url)
        ):
            raise BagItError(f"fetch URL must be an absolute URI without whitespace: {url!r}")
        if size is None or size == "-" or size == "":
            size_value = None
        elif isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise BagItError(f"fetch size must be a non-negative integer or '-': {size!r}")
        else:
            size_value = size
        encoded, canonical = _encode_path(str(path), "fetch path")
        if canonical in payload or canonical in seen:
            raise BagItError(f"fetch path is duplicated or already in the payload: {canonical!r}")
        seen.add(canonical)
        entries.append(
            {
                "url": url,
                "size": size_value,
                "path": canonical,
                "encoded_path": encoded,
            }
        )
    return entries


def create_bag(
    source_dir: str | os.PathLike[str],
    output_dir: str | os.PathLike[str],
    *,
    algorithms: Iterable[str] = ("sha256",),
    bag_info: Mapping[str, str] | None = None,
    fetch: object = None,
    version: str = DEFAULT_VERSION,
) -> dict[str, Any]:
    """Copy ``source_dir`` into a new BagIt directory at ``output_dir`` (G-0021).

    ``algorithms`` selects SHA-256 and/or SHA-512 manifests. ``bag_info`` adds
    label/value metadata to ``bag-info.txt``. ``fetch`` declares payload files
    that are not present locally, as ``{path: url}`` or as an iterable of
    ``(url, path)``/``(url, path, size)`` triples (mappings with ``url``,
    ``path`` and optional ``size`` keys are also accepted). Fetch entries are
    recorded only; no URL is contacted.

    The output must not exist or be empty and must be outside the source tree.
    Files inside the source are copied byte-for-byte and only read; symbolic
    links are refused so no path can escape the source.
    """
    source = _as_path(source_dir, "source_dir")
    output = _as_path(output_dir, "output_dir")
    if not source.is_dir():
        raise BagItError(f"source_dir is not a directory: {source}")
    if version not in VERSIONS:
        raise BagItError(f"unsupported BagIt version: {version!r}")
    selected = _normalize_algorithms(algorithms)
    info = _validate_info(bag_info)

    resolved_source = source.resolve()
    resolved_output = output.resolve()
    if resolved_output == resolved_source or resolved_output.is_relative_to(resolved_source):
        raise BagItError("output_dir must be outside source_dir: the source is never modified")
    if output.exists():
        if not output.is_dir():
            raise BagItError(f"output_dir is not a directory: {output}")
        if any(output.iterdir()):
            raise BagItError("output_dir must be empty before creating a bag")

    files: list[tuple[str, str, Path]] = []  # (encoded path, canonical path, source file)
    for base, dirnames, filenames in os.walk(source, followlinks=False):
        folder = Path(base)
        for name in dirnames:
            if (folder / name).is_symlink():
                raise BagItError("symbolic links in the source are not allowed")
        for name in filenames:
            item = folder / name
            if item.is_symlink() or not item.is_file():
                raise BagItError(f"unsupported or symbolic source entry: {item}")
            rel = (PAYLOAD_DIR + "/" + item.relative_to(source).as_posix())
            encoded, canonical = _encode_path(rel, "source file")
            files.append((encoded, canonical, item))
    files.sort(key=lambda entry: entry[1])
    canonical_paths = {entry[1] for entry in files}
    fetch_entries = _normalize_fetch(fetch, canonical_paths)

    output.mkdir(parents=True, exist_ok=True)
    (output / PAYLOAD_DIR).mkdir(exist_ok=True)
    file_report: list[dict[str, Any]] = []
    total_bytes = 0
    for encoded, canonical, item in files:
        target = output / Path(*canonical.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(item, target)
        size, digests = _hash_file(target, selected)
        total_bytes += size
        file_report.append({"path": canonical, "size": size, "digests": digests})

    _write_lines(
        output / "bagit.txt",
        [f"BagIt-Version: {version}", f"Tag-File-Character-Encoding: {ENCODING}"],
    )

    fields: list[tuple[str, str]] = list(info)
    present = {key.lower() for key, _ in fields}
    generated = {
        "bagging-date": datetime.now(timezone.utc).date().isoformat(),
        "payload-oxum": f"{total_bytes}.{len(files)}",
        "bag-size": _human_size(total_bytes),
    }
    for key, value in generated.items():
        if key not in present and key not in _SKIP_INFO:
            fields.append((_CANONICAL_INFO[key], value))
    info_report = {key.lower(): value for key, value in fields}
    _write_lines(output / "bag-info.txt", [f"{key}: {value}" for key, value in fields])

    manifest_files: dict[str, str] = {}
    for algorithm in selected:
        filename = f"manifest-{algorithm}.txt"
        manifest_files[algorithm] = filename
        _write_lines(
            output / filename,
            [
                f"{entry['digests'][algorithm]}  {encoded}"
                for entry, (encoded, _, _) in zip(file_report, files)
            ],
        )

    if fetch_entries:
        _write_lines(
            output / "fetch.txt",
            [
                f"{entry['url']} {entry['size'] if entry['size'] is not None else '-'} {entry['encoded_path']}"
                for entry in fetch_entries
            ],
        )

    return {
        "valid": True,
        "bag_dir": str(output),
        "bagit_version": version,
        "encoding": ENCODING,
        "algorithms": selected,
        "manifest_files": manifest_files,
        "bag_info": info_report,
        "files": file_report,
        "file_count": len(file_report),
        "payload_bytes": total_bytes,
        "payload_oxum": f"{total_bytes}.{len(file_report)}",
        "fetch": [
            {"url": entry["url"], "size": entry["size"], "path": entry["path"]}
            for entry in fetch_entries
        ],
    }


def _new_report(bag_dir: Path) -> dict[str, Any]:
    return {
        "valid": False,
        "bag_dir": str(bag_dir),
        "bagit_version": None,
        "encoding": None,
        "algorithms": [],
        "manifest_files": {},
        "bag_info": {},
        "files": [],
        "file_count": 0,
        "payload_bytes": 0,
        "missing": [],
        "unmanifested": [],
        "mismatched": [],
        "fetch": [],
        "errors": [],
        "warnings": [],
        "counts": {},
    }


def _finalize(report: dict[str, Any]) -> dict[str, Any]:
    files = report["files"]
    report["file_count"] = len(files)
    report["payload_bytes"] = sum(item["size"] for item in files)
    report["counts"] = {
        "verified": sum(1 for item in files if item["verified"]),
        "mismatched": len(report["mismatched"]),
        "missing": len(report["missing"]),
        "unmanifested": len(report["unmanifested"]),
        "fetch_pending": sum(1 for item in report["fetch"] if item["pending"]),
        "errors": len(report["errors"]),
        "files": len(files),
    }
    report["valid"] = not any(
        (
            report["errors"],
            report["missing"],
            report["unmanifested"],
            report["mismatched"],
            report["counts"]["fetch_pending"],
        )
    )
    return report


def verify_bag(bag_dir: str | os.PathLike[str]) -> dict[str, Any]:
    """Validate a received bag before it is accepted into a case (G-0022).

    ``fetch.txt`` is parsed but never followed: an entry whose file is not
    present makes the report invalid instead of triggering a download. Every
    problem becomes a structured finding; the function raises only for a
    non-path argument.
    """
    bag = _as_path(bag_dir, "bag_dir")
    report = _new_report(bag)

    def error(code: str, message: str, **extra: Any) -> None:
        item = {"code": code, "message": message}
        item.update(extra)
        report["errors"].append(item)

    def warning(code: str, message: str, **extra: Any) -> None:
        item = {"code": code, "message": message}
        item.update(extra)
        report["warnings"].append(item)

    if not bag.is_dir():
        error("BAG_NOT_FOUND", "bag directory does not exist")
        return _finalize(report)

    bagit_file = bag / "bagit.txt"
    if not bagit_file.is_file() or bagit_file.is_symlink():
        error("MISSING_BAGIT_TXT", "bagit.txt must be a regular file")
        return _finalize(report)
    try:
        declaration = _parse_tag_lines(_read_tag_file(bagit_file), "bagit.txt")
    except BagItError as exc:
        error("INVALID_BAGIT_TXT", str(exc))
        return _finalize(report)
    report["bagit_version"] = declaration.get("bagit-version")
    report["encoding"] = declaration.get("tag-file-character-encoding")
    if report["bagit_version"] not in VERSIONS:
        error("UNSUPPORTED_VERSION", f"unsupported BagIt version: {report['bagit_version']!r}")
    if (report["encoding"] or "").upper() != ENCODING:
        error("UNSUPPORTED_ENCODING", f"only UTF-8 tag files are supported: {report['encoding']!r}")
    if report["errors"]:
        return _finalize(report)

    bag_info_file = bag / "bag-info.txt"
    if bag_info_file.exists():
        if not bag_info_file.is_file() or bag_info_file.is_symlink():
            error("INVALID_BAG_INFO", "bag-info.txt must be a regular file")
        else:
            try:
                report["bag_info"] = _parse_tag_lines(_read_tag_file(bag_info_file), "bag-info.txt")
            except BagItError as exc:
                error("INVALID_BAG_INFO", str(exc))

    unsafe = False
    manifests: dict[str, dict[str, str]] = {}
    manifest_paths = sorted(
        path for path in bag.iterdir() if path.name.startswith("manifest-") and path.name.endswith(".txt")
    )
    if not manifest_paths:
        error("NO_MANIFEST", "no manifest-<algorithm>.txt file found")
        return _finalize(report)
    for path in manifest_paths:
        if path.is_symlink() or not path.is_file():
            error("UNSAFE_PATH", "manifest must be a regular file", file=path.name)
            unsafe = True
            continue
        algorithm = path.name[len("manifest-") : -len(".txt")]
        if algorithm not in DIGESTS:
            error("UNSUPPORTED_ALGORITHM", f"unsupported manifest algorithm {algorithm!r}", file=path.name)
            continue
        try:
            lines = _read_tag_file(path)
        except BagItError as exc:
            error("INVALID_MANIFEST", str(exc), file=path.name)
            continue
        entries: dict[str, str] = {}
        for number, line in enumerate(lines, 1):
            if not line.strip():
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                error("INVALID_MANIFEST_LINE", "expected 'checksum filepath'", file=path.name, line=number)
                continue
            digest, name = parts[0], parts[1].lstrip()
            if name.startswith("*") and name[1:].startswith(PAYLOAD_DIR + "/"):
                name = name[1:]
                warning("LEGACY_ASTERISK", "manifest uses the legacy '*' marker", file=path.name, line=number)
            if not re.fullmatch(r"[0-9a-fA-F]{" + str(_digest_length(algorithm)) + r"}", digest):
                error("INVALID_DIGEST", "checksum has the wrong format", file=path.name, line=number)
                continue
            try:
                canonical = _bagit_path(name, f"{path.name}:{number}")
            except BagItError as exc:
                error("UNSAFE_PATH", str(exc), file=path.name, line=number)
                unsafe = True
                continue
            if canonical in entries:
                error("DUPLICATE_ENTRY", "path listed twice in the manifest", file=path.name, path=canonical)
                continue
            entries[canonical] = digest.lower()
        manifests[algorithm] = entries
        report["manifest_files"][algorithm] = path.name
    report["algorithms"] = sorted(manifests)

    fetch_entries: list[dict[str, Any]] = []
    fetch_file = bag / "fetch.txt"
    if fetch_file.exists():
        if fetch_file.is_symlink() or not fetch_file.is_file():
            error("UNSAFE_PATH", "fetch.txt must be a regular file", file="fetch.txt")
            unsafe = True
        else:
            try:
                fetch_lines = _read_tag_file(fetch_file)
            except BagItError as exc:
                error("INVALID_FETCH", str(exc))
            else:
                fetch_seen: set[str] = set()
                for number, line in enumerate(fetch_lines, 1):
                    if not line.strip():
                        continue
                    fields = line.split()
                    if len(fields) < 3:
                        error("INVALID_FETCH_LINE", "expected 'url length filepath'", file="fetch.txt", line=number)
                        continue
                    url, length_text, name = fields[0], fields[1], " ".join(fields[2:])
                    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", url) or any(c.isspace() for c in url):
                        error("INVALID_FETCH_URL", "fetch URL must be an absolute URI", file="fetch.txt", line=number)
                        continue
                    if length_text == "-":
                        size = None
                    elif length_text.isdigit():
                        size = int(length_text)
                    else:
                        error("INVALID_FETCH_SIZE", "fetch length must be digits or '-'", file="fetch.txt", line=number)
                        continue
                    try:
                        canonical = _bagit_path(name, f"fetch.txt:{number}")
                    except BagItError as exc:
                        error("UNSAFE_PATH", str(exc), file="fetch.txt", line=number)
                        unsafe = True
                        continue
                    if canonical in fetch_seen:
                        error("DUPLICATE_ENTRY", "path listed twice in fetch.txt", file="fetch.txt", path=canonical)
                        continue
                    fetch_seen.add(canonical)
                    fetch_entries.append({"url": url, "size": size, "path": canonical})

    if unsafe:
        # Refuse the bag before touching any path supplied by its manifests.
        return _finalize(report)

    payload_dir = bag / PAYLOAD_DIR
    if not payload_dir.is_dir() or payload_dir.is_symlink():
        error("DATA_DIR_MISSING", "the bag must contain a data/ directory")
        return _finalize(report)

    actual: dict[str, Path] = {}
    for base, dirnames, filenames in os.walk(payload_dir, followlinks=False):
        folder = Path(base)
        for name in dirnames:
            if (folder / name).is_symlink():
                error("UNSAFE_PATH", "symbolic directories are not allowed in the payload", path=name)
                unsafe = True
        for name in filenames:
            item = folder / name
            if item.is_symlink() or not item.is_file():
                error("UNSAFE_PATH", "only regular files are allowed in the payload", path=name)
                unsafe = True
                continue
            rel = item.relative_to(bag).as_posix()
            try:
                _, canonical = _encode_path(rel, "payload file")
            except BagItError as exc:
                error("UNSAFE_PATH", str(exc), path=rel)
                unsafe = True
                continue
            actual[canonical] = item
    if unsafe:
        return _finalize(report)

    all_listed: set[str] = set()
    for entries in manifests.values():
        all_listed.update(entries)
    if len(manifests) > 1 and any(set(entries) != all_listed for entries in manifests.values()):
        error("INCONSISTENT_MANIFESTS", "manifests do not list exactly the same payload files")
    for entry in fetch_entries:
        for algorithm, entries in manifests.items():
            if entry["path"] not in entries:
                error(
                    "FETCH_NOT_IN_MANIFEST",
                    "every fetch.txt path must appear in every payload manifest",
                    path=entry["path"],
                    algorithm=algorithm,
                )

    pending = {entry["path"] for entry in fetch_entries if entry["path"] not in actual}
    missing_by_path: dict[str, list[str]] = {}
    for algorithm, entries in manifests.items():
        for path in sorted(set(entries) - set(actual) - pending):
            missing_by_path.setdefault(path, []).append(algorithm)
    report["missing"] = [
        {"path": path, "algorithms": algorithms} for path, algorithms in sorted(missing_by_path.items())
    ]
    report["unmanifested"] = sorted(set(actual) - all_listed)

    algorithms = sorted(manifests)
    for path, item in sorted(actual.items()):
        size, digests = _hash_file(item, algorithms)
        verified = True
        for algorithm, entries in sorted(manifests.items()):
            if path not in entries:
                continue
            expected = entries[path]
            if digests[algorithm] != expected:
                verified = False
                report["mismatched"].append(
                    {
                        "path": path,
                        "algorithm": algorithm,
                        "expected": expected,
                        "actual": digests[algorithm],
                    }
                )
        report["files"].append(
            {"path": path, "size": size, "digests": digests, "verified": verified}
        )

    sizes = {item["path"]: item["size"] for item in report["files"]}
    for entry in fetch_entries:
        is_present = entry["path"] in actual
        is_pending = not is_present
        if is_pending:
            error("FETCH_PENDING", "fetch.txt file is not present; no download is attempted", path=entry["path"])
        elif entry["size"] is not None and sizes[entry["path"]] != entry["size"]:
            error(
                "FETCH_SIZE_MISMATCH",
                "fetched file size differs from fetch.txt",
                path=entry["path"],
                expected=entry["size"],
                actual=sizes[entry["path"]],
            )
        report["fetch"].append(
            {
                "url": entry["url"],
                "size": entry["size"],
                "path": entry["path"],
                "present": is_present,
                "pending": is_pending,
            }
        )

    return _finalize(report)
