"""Build and verify a dependency-free GARBAGE zipapp with its local web assets."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import sys
import tempfile
import zipapp
import zipfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MANIFEST_NAME = "MANIFEST.sha256"
REQUIRED_MEMBERS = ("__main__.py", "garbage_intel/__init__.py", "web/index.html")


def _build(output: Path) -> int:
    if output.exists():
        raise FileExistsError(f"output already exists: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="garbage-zipapp-") as temp_dir:
        staging = Path(temp_dir)
        shutil.copytree(
            ROOT / "garbage_intel",
            staging / "garbage_intel",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
        )
        shutil.copytree(ROOT / "web", staging / "web")
        (staging / "__main__.py").write_text(
            "from garbage_intel.cli import main\n"
            "raise SystemExit(main())\n",
            encoding="utf-8",
        )
        zipapp.create_archive(staging, output)
    print(f"Built {output} ({output.stat().st_size} bytes)")
    return 0


def _check(archive: Path) -> int:
    """Verify a local archive: structure, CRC and any SHA-256 manifest."""
    if not archive.is_file():
        print(f"build_zipapp: archive not found: {archive}", file=sys.stderr)
        return 2
    try:
        with zipfile.ZipFile(archive) as bundle:
            corrupt = bundle.testzip()
            if corrupt is not None:
                print(f"build_zipapp: corrupt archive member: {corrupt}", file=sys.stderr)
                return 1
            names = set(bundle.namelist())
            missing = [name for name in REQUIRED_MEMBERS if name not in names]
            if missing:
                print(
                    "build_zipapp: missing required members: " + ", ".join(missing),
                    file=sys.stderr,
                )
                return 1
            if MANIFEST_NAME in names:
                manifest = bundle.read(MANIFEST_NAME).decode("utf-8")
                entries = [
                    line.split("  ", 1)
                    for line in manifest.splitlines()
                    if line.strip() and not line.startswith("#")
                ]
                for parts in entries:
                    if len(parts) != 2:
                        print("build_zipapp: malformed manifest line", file=sys.stderr)
                        return 1
                    digest, name = parts
                    if name not in names:
                        print(f"build_zipapp: manifest lists missing file: {name}", file=sys.stderr)
                        return 1
                    actual = hashlib.sha256(bundle.read(name)).hexdigest()
                    if actual != digest:
                        print(f"build_zipapp: hash mismatch: {name}", file=sys.stderr)
                        return 1
    except (OSError, ValueError, UnicodeDecodeError, zipfile.BadZipFile) as exc:
        print(f"build_zipapp: cannot verify archive: {exc}", file=sys.stderr)
        return 2
    print(f"Verified {archive}: archive structure and integrity OK")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", type=Path, metavar="ARCHIVE", help="verify an existing zipapp")
    mode.add_argument(
        "--output",
        type=Path,
        default=ROOT / "dist" / "garbage.pyz",
        help="new zipapp path (default: dist/garbage.pyz)",
    )
    args = parser.parse_args(argv)
    try:
        if args.check is not None:
            return _check(args.check.resolve())
        return _build(args.output.resolve())
    except OSError as exc:
        print(f"build_zipapp: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
