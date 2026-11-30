# Run scripts

`scripts/run.sh` (POSIX sh, Linux/macOS) and `scripts/run.ps1` (PowerShell,
Windows and PowerShell on Linux/macOS) are thin launchers for
`python -m garbage_intel`. They locate a suitable interpreter, build one argv,
and run the CLI from the repository root.

## Requirements and interpreter discovery

Both launchers require **Python 3.10 or newer** and check the version before
importing anything. The version snippet is the same in both scripts:
`sys.version_info` is read and printed as `major.minor`.

Interpreter selection:

| Platform | Discovery order |
| --- | --- |
| POSIX sh | `GARBAGE_PYTHON` (if set), then `python3`, then `python` |
| PowerShell | `GARBAGE_PYTHON` (if set), then `py -3`, then `python` |

`GARBAGE_PYTHON` must name **one executable** (a path with spaces or non-ASCII
characters is fine); it is never split into multiple words. This is also the
way to select a virtualenv interpreter. An invalid override exits with 127 and
a message naming the variable. If no interpreter is found on `PATH`, the
launchers exit with 127 and say so explicitly. A Python older than 3.10 exits
with 2 and reports the version that was found.

## Usage

```sh
./scripts/run.sh doctor
./scripts/run.sh init
./scripts/run.sh serve --port 8765
```

```powershell
.\scripts\run.ps1 doctor
.\scripts\run.ps1 init
.\scripts\run.ps1 serve --port 8765
```

Arguments are passed through verbatim: each argument stays a separate element,
so spaces, quotes, `&` and Unicode are preserved (for example
`--name "Relatório & Café"`). On PowerShell 7.3+ the launcher temporarily uses
`PSNativeCommandArgumentPassing = 'Standard'` so embedded quotes are not
re-quoted before reaching Python, and restores the previous value afterwards.
Relative `GARBAGE_PYTHON` paths are made absolute before the launcher changes
to the repository root; the CLI then also resolves relative arguments from
that root.

## Environment variables

| Variable | Effect |
| --- | --- |
| `GARBAGE_PYTHON` | Use this interpreter instead of discovering one. |
| `GARBAGE_DATABASE` | SQLite path; becomes `--database PATH` when no explicit `--database` is present. |
| `GARBAGE_PORT` | Port for the `serve` and `app` commands; becomes `--port N` when no explicit `--port` is present. Must be an integer from 0 to 65535. |
| `GARBAGE_RUN_DEBUG` | Testing hook (see below). |

The CLI itself also reads `GARBAGE_DATABASE` as its default, so the value works
with direct `python -m garbage_intel` invocations too. `GARBAGE_PORT` is a
launcher-level convenience: it is injected only when the subcommand is `serve`
or `app`, and only if the user did not pass `--port` explicitly. Other
commands (`doctor`, `report`, ...) are unaffected even when the variable is set.

Precedence is always **explicit command-line flag > environment variable**.
The launchers do not add a flag that the user already supplied, which avoids
duplicate options and surprising overrides:

```sh
GARBAGE_DATABASE=ambiente.sqlite3 GARBAGE_PORT=9123 \
  ./scripts/run.sh --database explicito.sqlite3 serve --port 4321
# argv: python -m garbage_intel --database explicito.sqlite3 serve --port 4321
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (the CLI or the debug hook finished). |
| 2 | Python version too old / undetectable, or `GARBAGE_PORT` invalid. |
| 127 | No usable Python interpreter (including a bad `GARBAGE_PYTHON`). |
| other | The exit status returned by `python -m garbage_intel`. |

Messages go to stderr; both platforms use the same wording and codes so
scripts and CI checks can treat them identically.

## Debug hook and tests

Set `GARBAGE_RUN_DEBUG=1` to print the resolved argv as NUL-separated tokens
and exit **without importing the CLI, opening the database or starting a
server**. Interpreter discovery and version checks still run.

```sh
GARBAGE_RUN_DEBUG=1 ./scripts/run.sh serve --port 8765 | tr '\0' '\n'
```

`tests/test_run_scripts.py` uses this hook with a stub interpreter that only
reports a version. It checks syntax (`sh -n`, `bash -n`), preservation of
spaces and Unicode, environment-derived flags, explicit-flag precedence,
subcommand scoping of `GARBAGE_PORT`, and the error messages/exit codes for a
missing or too-old interpreter. PowerShell tests run automatically when
`pwsh` or `powershell` is on `PATH`; otherwise they are skipped. No test starts
the web server.
