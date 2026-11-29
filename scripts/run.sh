#!/bin/sh
# Launcher for the GARBAGE CLI (POSIX sh). Requires Python 3.10 or newer.
set -eu

MINIMUM_MAJOR=3
MINIMUM_MINOR=10
VERSION_SNIPPET='import sys; print("%d.%d" % sys.version_info[:2])'

fail() {
    # fail <exit-code> <message>
    printf '%s\n' "$2" >&2
    exit "$1"
}

# Resolve one interpreter, without ever splitting its name into words.
# GARBAGE_PYTHON overrides discovery (virtualenvs, tests, custom installs).
if [ -n "${GARBAGE_PYTHON:-}" ]; then
    python=$GARBAGE_PYTHON
    if ! command -v "$python" >/dev/null 2>&1 && [ ! -x "$python" ]; then
        fail 127 "GARBAGE_PYTHON is set to '$python', but it is not an executable. Fix the variable or unset it."
    fi
else
    python=
    for candidate in python3 python; do
        if command -v "$candidate" >/dev/null 2>&1; then
            python=$candidate
            break
        fi
    done
    if [ -z "$python" ]; then
        fail 127 "GARBAGE requires Python $MINIMUM_MAJOR.$MINIMUM_MINOR or newer. No Python interpreter was found on PATH. Install one or set GARBAGE_PYTHON."
    fi
fi

# A relative interpreter path must keep pointing at the same file after the
# launcher changes to the repository root. Bare command names stay as-is so
# PATH lookup still applies.
case "$python" in
    */*)
        case "$python" in
            /*) ;;
            *) python=$(CDPATH= cd -- "$(dirname -- "$python")" && pwd -P)/$(basename -- "$python") ;;
        esac
        ;;
esac

version=$("$python" -c "$VERSION_SNIPPET" 2>/dev/null) || version=
case "$version" in
    [0-9]*.[0-9]*) ;;
    *) fail 2 "Could not determine the Python version with '$python'. GARBAGE requires Python $MINIMUM_MAJOR.$MINIMUM_MINOR or newer." ;;
esac
major=${version%%.*}
minor=${version#*.}
minor=${minor%%.*}
case "$major" in ''|*[!0-9]*) fail 2 "Could not determine the Python version with '$python'; found '$version'. GARBAGE requires Python $MINIMUM_MAJOR.$MINIMUM_MINOR or newer." ;; esac
case "$minor" in ''|*[!0-9]*) fail 2 "Could not determine the Python version with '$python'; found '$version'. GARBAGE requires Python $MINIMUM_MAJOR.$MINIMUM_MINOR or newer." ;; esac
if [ "$major" -lt "$MINIMUM_MAJOR" ] || { [ "$major" -eq "$MINIMUM_MAJOR" ] && [ "$minor" -lt "$MINIMUM_MINOR" ]; }; then
    fail 2 "GARBAGE requires Python $MINIMUM_MAJOR.$MINIMUM_MINOR or newer; found $version from '$python'."
fi

# Inspect the user's arguments before adding any environment-derived flags.
# Only the first positional token is the subcommand; option values are skipped.
command=
explicit_database=0
explicit_port=0
skip_next=0
for arg in "$@"; do
    if [ "$skip_next" -eq 1 ]; then
        skip_next=0
        continue
    fi
    case "$arg" in
        --database) explicit_database=1; skip_next=1 ;;
        --database=*) explicit_database=1 ;;
        --port|--port=*) explicit_port=1 ;;
        -h|--help|--version) ;;
        -*) ;;
        *) [ -n "$command" ] || command=$arg ;;
    esac
done

# Explicit command-line flags win over the environment. Env flags are added
# around the user's arguments so argparse sees them in a valid position.
if [ -n "${GARBAGE_DATABASE:-}" ] && [ "$explicit_database" -eq 0 ]; then
    set -- --database "$GARBAGE_DATABASE" "$@"
fi
case "$command" in
    serve|app)
        if [ -n "${GARBAGE_PORT:-}" ] && [ "$explicit_port" -eq 0 ]; then
            case "$GARBAGE_PORT" in
                ''|*[!0-9]*) fail 2 "GARBAGE_PORT must be a number between 0 and 65535; found '$GARBAGE_PORT'." ;;
            esac
            if [ "$GARBAGE_PORT" -gt 65535 ]; then
                fail 2 "GARBAGE_PORT must be a number between 0 and 65535; found '$GARBAGE_PORT'."
            fi
            set -- "$@" --port "$GARBAGE_PORT"
        fi
        ;;
esac
set -- "$python" -m garbage_intel "$@"

# Test hook: emit the exact argv as NUL-separated tokens without running
# Python or starting a server. GARBAGE_RUN_DEBUG=1 enables it.
if [ "${GARBAGE_RUN_DEBUG:-}" = "1" ]; then
    for arg in "$@"; do
        printf '%s\0' "$arg"
    done
    exit 0
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
cd "$script_dir/.."
exec "$@"
