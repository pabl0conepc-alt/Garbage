"""Build and verify a dependency-free GARBAGE zipapp with its local web assets."""

from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import sys
import tempfile
import zipapp
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_NAME = "MANIFEST.sha256"
MANIFEST_HEADER = "# GARBAGE zipapp manifest v1 (SHA-256)"
REQUIRED_MEMBERS = ("__main__.py", "garbage_intel/__init__.py", "web/index.html")

# Directories that never belong in a distributable archive. ``.garbage`` is the
# local workspace (cases, databases and stored keys); the others are tool caches.
EXCLUDED_DIRS = frozenset(
    {
        ".garbage",
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        "__pycache__",
    }
)

# Credential material. Matching is done on a whole file name (or its suffix),
# so source modules such as ``intel_keys.py`` are kept.
EXCLUDED_FILE_SUFFIXES = (".pyc", ".pyo", ".pem", ".key", ".p12", ".pfx", ".kdbx")
EXCLUDED_FILE_NAMES = frozenset(
    {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials.json"}
)


class ZipappError(Exception):
    """A user-facing failure with a clear message."""


def _is_excluded(name: str) -> bool:
    """True for a cache directory or a sensitive file name."""
    lowered = name.lower()
    return (
        lowered in EXCLUDED_DIRS
        or lowered in EXCLUDED_FILE_NAMES
        or lowered == ".env"
        or lowered.startswith(".env.")
        or lowered.endswith(EXCLUDED_FILE_SUFFIXES)
    )


def _ignore(_directory: str, names: list[str]) -> set[str]:
    return {name for name in names if _is_excluded(name)}


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_manifest(staging: Path) -> int:
    """Write the SHA-256 manifest for all staged files; return their count."""
    files = sorted(
        (path for path in staging.rglob("*") if path.is_file() and path.name != MANIFEST_NAME),
        key=lambda path: path.relative_to(staging).as_posix(),
    )
    lines = [
        MANIFEST_HEADER,
        "# Format: <sha256>  <POSIX relative path>",
        "# Verify with: python3 tools/build_zipapp.py --check <archive>",
    ]
    lines.extend(
        f"{_sha256_file(path)}  {path.relative_to(staging).as_posix()}"
        for path in files
    )
    (staging / MANIFEST_NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(files)


def _parse_manifest(text: str) -> tuple[dict[str, str], list[str]]:
    """Parse a manifest into ``{path: digest}`` plus any format problems."""
    entries: dict[str, str] = {}
    problems: list[str] = []
    if not text.startswith(MANIFEST_HEADER):
        problems.append("unrecognized manifest format")
        return entries, problems
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("  ", 1)
        if len(parts) != 2 or not parts[1]:
            problems.append(f"malformed manifest line: {line!r}")
            continue
        digest, name = parts
        if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
            problems.append(f"invalid manifest hash for {name!r}")
            continue
        if name in entries:
            problems.append(f"duplicate manifest entry: {name}")
            continue
        entries[name] = digest
    if not entries:
        problems.append("manifest has no entries")
    return entries, problems


def _unsafe_member(name: str) -> bool:
    return (
        name.startswith("/")
        or name.startswith("./")
        or "\\" in name
        or ".." in Path(name).parts
    )


def verify_archive(path: Path) -> list[str]:
    """Return integrity problems for a zipapp; an empty list means it is sound."""
    problems: list[str] = []
    try:
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        return [f"not a valid zipapp: {path}: {exc}"]

    with archive:
        corrupt = archive.testzip()
        if corrupt is not None:
            return [f"corrupt entry (CRC): {corrupt}"]

        names = archive.namelist()
        files = [name for name in names if not name.endswith("/")]
        for name in names:
            if _unsafe_member(name):
                problems.append(f"unsafe path in archive: {name}")
            if any(_is_excluded(part) for part in name.split("/") if part):
                problems.append(f"excluded file bundled in archive: {name}")
        for required in REQUIRED_MEMBERS:
            if required not in files:
                problems.append(f"missing required member: {required}")
        if MANIFEST_NAME not in files:
            problems.append(f"missing integrity manifest: {MANIFEST_NAME}")
            return problems

        try:
            text = archive.read(MANIFEST_NAME).decode("utf-8")
        except UnicodeDecodeError as exc:
            return [f"unreadable manifest {MANIFEST_NAME}: {exc}"]
        entries, format_problems = _parse_manifest(text)
        problems.extend(format_problems)

        listed = set(entries)
        actual = set(files) - {MANIFEST_NAME}
        for name in sorted(listed - actual):
            problems.append(f"manifest lists a missing file: {name}")
        for name in sorted(actual - listed):
            problems.append(f"file missing from manifest: {name}")
        for name in sorted(listed & actual):
            if _sha256_bytes(archive.read(name)) != entries[name]:
                problems.append(f"hash mismatch: {name}")
    return problems


def _build(output: Path) -> int:
    if output.exists() and output.is_dir():
        raise ZipappError(f"output is a directory, not a file: {output}")
    if output.exists():
        raise FileExistsError(f"output already exists: {output}")
    for source in (ROOT / "garbage_intel", ROOT / "web"):
        if output == source or source in output.parents:
            raise ZipappError(f"output must not be placed inside {source}")
    if not (ROOT / "garbage_intel").is_dir() or not (ROOT / "web").is_dir():
        raise ZipappError("incomplete source tree: garbage_intel/ or web/ is missing")

    output.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temp_name = tempfile.mkstemp(
        prefix=f".{output.name}.", suffix=".tmp", dir=output.parent
    )
    os.close(descriptor)
    temporary = Path(temp_name)
    try:
        with tempfile.TemporaryDirectory(prefix="garbage-zipapp-") as temp_dir:
            staging = Path(temp_dir)
            for source in ("garbage_intel", "web"):
                shutil.copytree(ROOT / source, staging / source, ignore=_ignore)
            (staging / "__main__.py").write_text(
                "from garbage_intel.cli import main\n"
                "raise SystemExit(main())\n",
                encoding="utf-8",
            )
            count = _write_manifest(staging)
            zipapp.create_archive(staging, temporary)

        problems = verify_archive(temporary)
        if problems:
            raise ZipappError(
                "generated archive failed verification:\n  - " + "\n  - ".join(problems)
            )
        os.replace(temporary, output)
    finally:
        if temporary.exists():
            temporary.unlink()

    print(f"Built {output} ({output.stat().st_size} bytes, {count} files, manifest verified)")
    return 0


def _check(path: Path) -> int:
    if not path.exists():
        raise ZipappError(f"archive not found: {path}")
    if path.is_dir():
        raise ZipappError(f"expected a zipapp file, got a directory: {path}")
    problems = verify_archive(path)
    if problems:
        print(
            f"build_zipapp: verification failed for {path} "
            f"({len(problems)} problem(s)):",
            file=sys.stderr,
        )
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print(f"Verified {path}: SHA-256 manifest and required members OK")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        type=Path,
        metavar="ARCHIVE",
        help="verify an existing zipapp instead of building one",
    )
    mode.add_argument(
        "--output",
        type=Path,
        help="new zipapp path (default: dist/garbage.pyz)",
    )
    args = parser.parse_args(argv)

    try:
        if args.check is not None:
            return _check(args.check.resolve())
        return _build((args.output or ROOT / "dist" / "garbage.pyz").resolve())
    except (OSError, zipfile.BadZipFile, ZipappError) as exc:
        print(f"build_zipapp: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
