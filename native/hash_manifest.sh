#!/bin/sh
# Deterministic SHA-256 manifest for the optional native shared libraries.
# Usage: hash_manifest.sh generate|verify [build-directory]
# The manifest is compatible with "sha256sum -c SHA256SUMS" inside build-dir.
set -eu

mode=${1:-}
dir=${2:-build}
manifest=SHA256SUMS

case "$mode" in
    generate|verify) ;;
    *) printf 'usage: %s generate|verify [build-directory]\n' "$0" >&2; exit 2 ;;
esac

base=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "$dir" in
    /*) ;;
    *) dir="$base/$dir" ;;
esac

if [ ! -d "$dir" ]; then
    if [ "$mode" = generate ]; then
        mkdir -p "$dir"
    else
        printf 'error: build directory not found: %s\n' "$dir" >&2
        exit 1
    fi
fi
cd "$dir"

if command -v sha256sum >/dev/null 2>&1; then
    digest() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
    digest() { shasum -a 256 "$1" | awk '{print $1}'; }
elif command -v python3 >/dev/null 2>&1; then
    digest() { python3 -c 'import hashlib, sys
with open(sys.argv[1], "rb") as handle:
    print(hashlib.sha256(handle.read()).hexdigest())' "$1"; }
else
    printf 'error: no SHA-256 utility found (sha256sum, shasum or python3)\n' >&2
    exit 127
fi

# Only the libraries loaded by garbage_intel.native are inventoried. The
# C-locale sort keeps the file stable across machines and locales.
files=$(LC_ALL=C find . -maxdepth 1 -type f -name 'libgarbage_*' | sed 's|^\./||' | LC_ALL=C sort)
count=0
for file in $files; do count=$((count + 1)); done

tmp="${manifest}.tmp.$$"
trap 'rm -f "$tmp"' 0 1 2 3 15
: > "$tmp"
for file in $files; do
    sum=$(digest "$file")
    printf '%s  %s\n' "$sum" "$file" >> "$tmp"
done

case "$mode" in
    generate)
        mv -f "$tmp" "$manifest"
        printf 'wrote %s (%s binary file(s))\n' "$manifest" "$count" >&2
        ;;
    verify)
        if [ ! -f "$manifest" ]; then
            printf 'error: manifest not found: %s\n' "$manifest" >&2
            exit 1
        fi
        if cmp -s "$manifest" "$tmp"; then
            printf 'manifest OK (%s binary file(s))\n' "$count" >&2
        else
            printf 'error: native build manifest mismatch in %s\n' "$dir" >&2
            diff -u "$manifest" "$tmp" >&2 || true
            exit 1
        fi
        ;;
esac
