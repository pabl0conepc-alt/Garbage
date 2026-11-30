"""Generate and verify a versioned release manifest with SHA-256 hashes.

Standard library only, no network I/O and no private keys. An optional detached
Ed25519 signature can be *verified*; this tool never signs anything and never
reads secret key material. Release artifacts are the zipapp, the docs and the
native tree (plus any explicit --artifact path).

CLI:

    python3 tools/release_manifest.py create --output dist/release-manifest.json
    python3 tools/release_manifest.py verify --manifest dist/release-manifest.json
    python3 tools/release_manifest.py verify --manifest ... --signature ... --public-key ...
    python3 tools/release_manifest.py check-python --minimum 3.10
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import hmac
import json
import re
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_VERSION = 1
DEFAULT_MIN_PYTHON = (3, 10)
DEFAULT_OUTPUT = ROOT / "dist" / "release-manifest.json"

# Directories that hold release artifacts. Only .pyz files are taken from dist;
# docs and native are included recursively.
_ARTIFACT_DIRS = (("zipapp", "dist", ".pyz"), ("doc", "docs", None), ("native", "native", None))
_IGNORED_NAMES = frozenset(
    {".git", ".garbage", ".pytest_cache", ".mypy_cache", ".ruff_cache", "__pycache__"}
)
_IGNORED_SUFFIXES = (".pyc", ".pyo", ".pem", ".key", ".p12", ".pfx", ".kdbx")
_VERSION_RE = re.compile(r"^\s*(\d+)\.(\d+)(?:\.(\d+))?\s*$")
_INIT_VERSION_RE = re.compile(r'^__version__\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)


class ReleaseManifestError(Exception):
    """A user-facing failure in manifest generation or verification."""


# ---------------------------------------------------------------------------
# Hashing and artifact discovery
# ---------------------------------------------------------------------------


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase SHA-256 hex digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    """Stream a regular file through SHA-256 without loading it into memory."""
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _relative(path: Path, root: Path) -> str:
    """Return a safe POSIX relative path, refusing symlinks and root escapes."""
    if path.is_symlink():
        raise ReleaseManifestError(f"symlink is not an artifact: {path}")
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError as exc:
        raise ReleaseManifestError(f"artifact outside root: {path}") from exc


def _ignored(relative: str, exclude: Sequence[str]) -> bool:
    parts = relative.split("/")
    if any(part in _IGNORED_NAMES for part in parts):
        return True
    if parts[-1].endswith(_IGNORED_SUFFIXES):
        return True
    return any(
        fnmatch.fnmatchcase(relative, pattern) or fnmatch.fnmatchcase(parts[-1], pattern)
        for pattern in exclude
    )


def _classify(relative: str) -> str:
    if relative.startswith("dist/") and relative.endswith(".pyz"):
        return "zipapp"
    if relative.startswith("docs/"):
        return "doc"
    if relative.startswith("native/"):
        return "native"
    return "other"


def _artifact_entry(path: Path, root: Path, kind: str | None) -> dict[str, Any]:
    relative = _relative(path, root)
    return {
        "path": relative,
        "kind": kind or _classify(relative),
        "sha256": sha256_file(path),
        "size_bytes": path.stat().st_size,
    }


def collect_artifacts(
    root: Path | None = None,
    extra: Iterable[Path | str] = (),
    exclude: Sequence[str] = (),
) -> list[dict[str, Any]]:
    """Hash every default release artifact, plus explicitly supplied paths.

    Results are ordered by POSIX relative path so repeated runs produce the
    same manifest. ``exclude`` accepts fnmatch patterns matched against the
    relative path or the file name.
    """
    root = Path(root) if root is not None else ROOT
    root = root.resolve()
    found: dict[str, dict[str, Any]] = {}

    def add(path: Path, kind: str | None) -> None:
        entry = _artifact_entry(path, root, kind)
        found.setdefault(entry["path"], entry)

    for kind, directory, suffix in _ARTIFACT_DIRS:
        base = root / directory
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            if suffix is not None and not path.name.endswith(suffix):
                continue
            relative = _relative(path, root)
            if _ignored(relative, exclude):
                continue
            add(path, kind)

    for item in extra:
        path = Path(item)
        if not path.is_absolute():
            path = root / path
        path = path.resolve()
        if not path.exists():
            raise ReleaseManifestError(f"artifact not found: {item}")
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and not child.is_symlink():
                    relative = _relative(child, root)
                    if not _ignored(relative, exclude):
                        add(child, None)
        elif path.is_file():
            relative = _relative(path, root)
            if not _ignored(relative, exclude):
                add(path, None)
        else:
            raise ReleaseManifestError(f"not a regular file or directory: {item}")

    return [found[key] for key in sorted(found)]


# ---------------------------------------------------------------------------
# Python version compatibility
# ---------------------------------------------------------------------------


def parse_python_version(value: str | Sequence[int]) -> tuple[int, int, int]:
    """Parse ``3.10``, ``3.10.4`` or a sequence into a comparable triple."""
    if isinstance(value, str):
        match = _VERSION_RE.match(value)
        if not match:
            raise ReleaseManifestError(f"invalid Python version: {value!r}")
        numbers = [int(part) for part in match.groups() if part is not None]
    else:
        numbers = [int(part) for part in value]
        if len(numbers) < 2:
            raise ReleaseManifestError(f"invalid Python version: {value!r}")
    return numbers[0], numbers[1], numbers[2] if len(numbers) > 2 else 0


def _format_version(version: Sequence[int]) -> str:
    major, minor, patch = parse_python_version(version)
    return f"{major}.{minor}.{patch}"


def check_python_compatibility(
    version: str | Sequence[int] | None = None,
    minimum: str | Sequence[int] = DEFAULT_MIN_PYTHON,
    maximum: str | Sequence[int] | None = None,
) -> dict[str, Any]:
    """Compare a Python version (running interpreter by default) with bounds.

    The result is JSON-ready: ``current``, ``minimum``, ``maximum``,
    ``compatible`` and ``reason``. No interpreter is launched and no network
    lookup is made.
    """
    low = parse_python_version(minimum)
    high = parse_python_version(maximum) if maximum is not None else None
    if version is None:
        current = (sys.version_info[0], sys.version_info[1], sys.version_info[2])
    else:
        current = parse_python_version(version)
    compatible = current >= low and (high is None or current <= high)
    if compatible:
        reason = "version within the declared range"
    elif current < low:
        reason = f"version is older than the required {_format_version(low)}"
    else:
        reason = f"version is newer than the supported {_format_version(high)}"
    return {
        "current": _format_version(current),
        "minimum": _format_version(low),
        "maximum": _format_version(high) if high is not None else None,
        "compatible": compatible,
        "reason": reason,
    }


# Friendly aliases for callers that prefer the longer names.
check_python_version = check_python_compatibility
hash_file = sha256_file


# ---------------------------------------------------------------------------
# Manifest generation and loading
# ---------------------------------------------------------------------------


def _read_release(root: Path) -> str:
    init = root / "garbage_intel" / "__init__.py"
    try:
        match = _INIT_VERSION_RE.search(init.read_text(encoding="utf-8"))
    except OSError:
        return "unknown"
    return match.group(1) if match else "unknown"


def build_manifest(
    root: Path | None = None,
    release: str | None = None,
    artifacts: Sequence[dict[str, Any]] | None = None,
    extra: Iterable[Path | str] = (),
    exclude: Sequence[str] = (),
    minimum: str | Sequence[int] = DEFAULT_MIN_PYTHON,
    python_version: str | Sequence[int] | None = None,
) -> dict[str, Any]:
    """Build a manifest dictionary; use ``write_manifest`` to save it."""
    root = Path(root) if root is not None else ROOT
    root = root.resolve()
    check = check_python_compatibility(python_version, minimum)
    return {
        "manifest_version": MANIFEST_VERSION,
        "release": release or _read_release(root),
        "python_requires": f">={check['minimum']}",
        "python_check": check,
        "artifacts": list(artifacts) if artifacts is not None else collect_artifacts(root, extra, exclude),
    }


generate_manifest = build_manifest


def canonical_bytes(manifest: dict[str, Any]) -> bytes:
    """Deterministic JSON representation of the manifest data."""
    return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def write_manifest(destination: Path, manifest: dict[str, Any]) -> bytes:
    """Write a readable UTF-8 JSON manifest and return the exact bytes written.

    A detached signature covers these bytes, not ``canonical_bytes``.
    """
    destination = Path(destination)
    payload = (json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(payload)
    return payload


def load_manifest(source: Path) -> tuple[dict[str, Any], bytes]:
    """Return the parsed manifest and its exact on-disk bytes."""
    source = Path(source)
    raw = source.read_bytes()
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleaseManifestError(f"invalid JSON manifest: {source} ({exc})") from exc
    if not isinstance(manifest, dict):
        raise ReleaseManifestError("manifest must be a JSON object")
    if manifest.get("manifest_version") != MANIFEST_VERSION:
        raise ReleaseManifestError(
            f"unsupported manifest version: {manifest.get('manifest_version')!r}"
        )
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not all(isinstance(item, dict) for item in artifacts):
        raise ReleaseManifestError("manifest artifacts must be a list of objects")
    for item in artifacts:
        if not isinstance(item.get("path"), str) or not re.fullmatch(
            r"[0-9a-f]{64}", str(item.get("sha256", ""))
        ):
            raise ReleaseManifestError(f"invalid artifact entry: {item!r}")
    return manifest, raw


# ---------------------------------------------------------------------------
# Verification of artifacts and of an optional detached signature
# ---------------------------------------------------------------------------


def _safe_manifest_path(value: str) -> bool:
    return (
        bool(value)
        and not value.startswith("/")
        and "\\" not in value
        and ".." not in value.split("/")
        and not value.startswith("./")
    )


def verify_artifacts(manifest: dict[str, Any], root: Path | None = None) -> list[str]:
    """Recompute every SHA-256 in ``manifest``; return a list of problems."""
    root = Path(root) if root is not None else ROOT
    root = root.resolve()
    problems: list[str] = []
    seen: set[str] = set()
    for item in manifest.get("artifacts", []):
        relative = str(item["path"])
        if not _safe_manifest_path(relative):
            problems.append(f"unsafe artifact path: {relative}")
            continue
        if relative in seen:
            problems.append(f"duplicate artifact path: {relative}")
            continue
        seen.add(relative)
        path = root / relative
        if not path.is_file() or path.is_symlink():
            problems.append(f"missing artifact: {relative}")
            continue
        actual = sha256_file(path)
        if not hmac.compare_digest(actual, str(item["sha256"])):
            problems.append(
                f"hash mismatch: {relative} (expected {item['sha256']}, got {actual})"
            )
            continue
        size = item.get("size_bytes")
        if isinstance(size, int) and size != path.stat().st_size:
            problems.append(f"size mismatch: {relative} (expected {size}, got {path.stat().st_size})")
    return problems


# Ed25519 verification (RFC 8032), implemented with integer arithmetic so the
# tool stays dependency-free. Only public keys and signatures are consumed.
_P = 2**255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)
_L = 2**252 + 27742317777372353535851937790883648493
_BY = 4 * pow(5, _P - 2, _P) % _P


def _recover_x(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = x * _I % _P
    return _P - x if x % 2 else x


_BX = _recover_x(_BY)
_B = (_BX, _BY, 1, _BX * _BY % _P)
_IDENTITY = (0, 1, 1, 0)


def _point_add(left: tuple[int, int, int, int], right: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = left
    x2, y2, z2, t2 = right
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * _D * t1 * t2 % _P
    d = 2 * z1 * z2 % _P
    e, f, g, h = (b - a) % _P, (d - c) % _P, (d + c) % _P, (b + a) % _P
    return e * f % _P, g * h % _P, f * g % _P, e * h % _P


def _point_mul(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    result = _IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        scalar >>= 1
    return result


def _encode_point(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    inverse = pow(z, _P - 2, _P)
    x, y = x * inverse % _P, y * inverse % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode_public_key(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    sign = raw[31] >> 7
    y = int.from_bytes(raw[:31] + bytes([raw[31] & 0x7F]), "little")
    if y >= _P:
        return None
    x = _recover_x(y)
    if x % 2 != sign:
        x = _P - x
    if (y * y - x * x - 1 - _D * x * x * y * y) % _P != 0:
        return None
    return x, y, 1, x * y % _P


def _decode_material(value: bytes | str | Path, size: int) -> bytes | None:
    """Accept a file path, raw bytes or a hex string for keys/signatures."""
    try:
        if isinstance(value, Path):
            data = value.read_bytes()
        elif isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F\s]+", value or "") and len(
            "".join(value.split())
        ) == size * 2:
            data = bytes.fromhex("".join(value.split()))
        elif isinstance(value, str):
            data = Path(value).read_bytes()
        else:
            data = bytes(value)
    except (OSError, ValueError, TypeError):
        return None
    if len(data) == size * 2:
        try:
            data = bytes.fromhex(data.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            return None
    if len(data) != size:
        return None
    return data


def ed25519_verify(
    data: bytes, signature: bytes | str | Path, public_key: bytes | str | Path
) -> bool:
    """Verify a detached 64-byte Ed25519 signature over the exact ``data``.

    ``signature`` and ``public_key`` may be raw bytes, hex strings or file
    paths (raw 32/64 bytes or hex text). Returns False for any malformed input.
    This is verification only: no signing or private key is involved.
    """
    sig = _decode_material(signature, 64)
    key = _decode_material(public_key, 32)
    if sig is None or key is None:
        return False
    scalar = int.from_bytes(sig[32:], "little")
    if scalar >= _L:
        return False
    point = _decode_public_key(key)
    if point is None:
        return False
    digest = hashlib.sha512(sig[:32] + key + bytes(data)).digest()
    nonce = int.from_bytes(digest, "little") % _L
    expected = _encode_point(
        _point_add(_point_mul(_B, scalar), _point_mul(point, (-nonce) % _L))
    )
    return hmac.compare_digest(expected, sig[:32])


verify_detached_signature = ed25519_verify


def verify_manifest(
    source: Path,
    root: Path | None = None,
    signature: bytes | str | Path | None = None,
    public_key: bytes | str | Path | None = None,
    check_files: bool = True,
) -> dict[str, Any]:
    """Verify hashes, optional signature and Python compatibility.

    The report is JSON-ready and always contains ``ok`` and ``issues``; it
    never raises for a bad signature or a changed artifact.
    """
    manifest, raw = load_manifest(source)
    issues: list[str] = []
    signature_status = "not provided"

    if signature is not None:
        if public_key is None:
            issues.append("detached signature supplied without a public key")
            signature_status = "not checked"
        elif ed25519_verify(raw, signature, public_key):
            signature_status = "verified"
        else:
            signature_status = "invalid"
            issues.append("detached signature does not match the manifest")
    elif public_key is not None:
        issues.append("public key supplied without a detached signature")

    artifact_count = len(manifest["artifacts"])
    if check_files:
        issues.extend(verify_artifacts(manifest, root))

    default_required = f">={_format_version(DEFAULT_MIN_PYTHON)}"
    required = manifest.get("python_requires", default_required)
    if not isinstance(required, str):
        issues.append("invalid python_requires in manifest")
        required = default_required
    minimum = required[2:] if required.startswith(">=") else required
    try:
        python_check = check_python_compatibility(None, minimum)
    except ReleaseManifestError as exc:
        issues.append(f"invalid python_requires in manifest: {exc}")
        python_check = {
            "current": _format_version(sys.version_info[:3]),
            "minimum": required,
            "maximum": None,
            "compatible": False,
            "reason": "invalid declared requirement",
        }
    if not python_check["compatible"]:
        issues.append(f"incompatible Python: {python_check['reason']}")

    return {
        "manifest": str(source),
        "release": manifest.get("release"),
        "manifest_version": manifest["manifest_version"],
        "artifacts_checked": artifact_count if check_files else 0,
        "signature": signature_status,
        "python": python_check,
        "ok": not issues,
        "issues": issues,
    }


verify_release_manifest = verify_manifest


# ---------------------------------------------------------------------------
# Command line interface
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create", help="write a versioned manifest with SHA-256 hashes")
    create.add_argument("--root", type=Path, default=ROOT, help="release root (default: repository root)")
    create.add_argument("--output", type=Path, default=None, help="manifest path (default: dist/release-manifest.json)")
    create.add_argument("--release", default=None, help="release version (default: garbage_intel.__version__)")
    create.add_argument("--artifact", action="append", default=[], help="extra file or directory to hash (repeatable)")
    create.add_argument("--exclude", action="append", default=[], help="fnmatch pattern to skip (repeatable)")
    create.add_argument("--minimum", default=_format_version(DEFAULT_MIN_PYTHON), help="minimum Python version")
    create.add_argument("--python-version", default=None, help="pretend this Python version when checking compatibility")

    verify = sub.add_parser("verify", help="verify hashes, optional signature and Python version")
    verify.add_argument("--manifest", type=Path, default=None, help="manifest path (default: dist/release-manifest.json)")
    verify.add_argument("--root", type=Path, default=ROOT, help="release root (default: repository root)")
    verify.add_argument("--signature", default=None, help="detached Ed25519 signature file")
    verify.add_argument("--public-key", default=None, help="Ed25519 public key file")
    verify.add_argument("--no-check-files", action="store_true", help="skip re-hashing artifacts on disk")

    check = sub.add_parser("check-python", help="report Python version compatibility only")
    check.add_argument("--minimum", default=_format_version(DEFAULT_MIN_PYTHON), help="minimum Python version")
    check.add_argument("--version", dest="python_version", default=None, help="version to check (default: running interpreter)")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        root = Path(args.root).resolve() if hasattr(args, "root") else ROOT
        if args.command == "create":
            manifest = build_manifest(
                root=root,
                release=args.release,
                extra=args.artifact,
                exclude=args.exclude,
                minimum=args.minimum,
                python_version=args.python_version,
            )
            output = (args.output or root / "dist" / "release-manifest.json").resolve()
            write_manifest(output, manifest)
            check = manifest["python_check"]
            status = "ok" if check["compatible"] else "INCOMPATIBLE"
            print(
                f"Wrote {output}: {len(manifest['artifacts'])} artifact(s), "
                f"release {manifest['release']}, Python {check['current']} {status}"
            )
            for problem in verify_artifacts(manifest, root):
                print(f"warning: {problem}", file=sys.stderr)
            return 0 if check["compatible"] else 1

        if args.command == "verify":
            source = (args.manifest or root / "dist" / "release-manifest.json").resolve()
            report = verify_manifest(
                source,
                root=root,
                signature=args.signature,
                public_key=args.public_key,
                check_files=not args.no_check_files,
            )
            for problem in report["issues"]:
                print(f"verify: {problem}", file=sys.stderr)
            print(
                f"verify: {report['release']} v{report['manifest_version']}: "
                f"{report['artifacts_checked']} artifact(s) checked, "
                f"signature {report['signature']}, Python {report['python']['current']} "
                f"({'compatible' if report['python']['compatible'] else 'incompatible'}): "
                f"{'OK' if report['ok'] else 'FAILED'}"
            )
            return 0 if report["ok"] else 1

        check = check_python_compatibility(args.python_version, args.minimum)
        print(
            f"Python {check['current']} is {'compatible' if check['compatible'] else 'incompatible'} "
            f"with >={check['minimum']}: {check['reason']}"
        )
        return 0 if check["compatible"] else 1
    except (ReleaseManifestError, OSError) as exc:
        print(f"release_manifest: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
