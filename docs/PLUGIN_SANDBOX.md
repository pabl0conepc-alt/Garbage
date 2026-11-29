# Local plugin sandbox

GARBAGE can load analyst-written plugins as connectors. A plugin is a folder
with `plugin.json` and a Python entry point exposing `run(ctx)`. This document
describes the controls in `garbage_intel/plugins.py` (host) and
`garbage_intel/plugin_runner.py` (child). The controls are **stdlib-only** and
apply to both `run_query` and transforms.

## Threat model and non-goals

The controls contain mistakes: a plugin that loops forever, prints too much,
opens a socket, or fetches a host the analyst did not approve. They also make
approval bind to the exact bytes reviewed: a later edit sends the plugin back
to `changed` and stops it from running.

They are **not** a sandbox for hostile code. A plugin is Python running in the
child process with the analyst's privileges; it can read files the analyst can
read and execute anything available to that user. There is no authentication,
no separate user, no container and no OS-level syscall filter. On Windows the
POSIX resource caps do not apply; the time limit, output limits, minimal
environment and network broker still do. Install only plugins you have read.

## Manifest validation

`plugin.json` is decoded strictly: UTF-8, at most 64 KiB, no duplicate object
keys, no `NaN`/`Infinity`. `validate_manifest` then requires:

- `id`: 2–41 lowercase letters, digits or hyphens; unique across all plugin
  folders (two folders claiming the same id are both reported as invalid).
- `name`, `version`, `description` (required) and `author` (optional): bounded
  strings; `entry`: a plain `.py` file name in the folder (no paths).
- `accepts`: a non-empty list of non-personal artifact types. Person, username
  and profile inputs are refused everywhere.
- `outputs`: declared result types, optional non-personal entity types and
  known relationship types.
- `permissions`, with only these keys:

  | Key | Default | Maximum | Meaning |
  | --- | --- | --- | --- |
  | `network` | `[]` | 10 hosts | Exact host names the broker may fetch |
  | `contacts_target` | `false` | — | Whether the connector may pivot from a target |
  | `max_requests` | 10 | 50 | Fetch requests per run |
  | `timeout_seconds` | 20 | 60 | Wall-clock budget for the run |
  | `max_output_kb` | 256 | 1024 | Size budget for protocol output |

Hosts must be DNS names (`example.org`, `api.example.org`), not IP literals,
`localhost`, wildcards or URLs. Unknown fields and wrong types are errors, not
silently ignored. An invalid folder is listed with `state: "invalid"` and a
short reason; it can never be enabled.

## Approval by SHA-256

`list_plugins` reports a `sha256` digest for each valid folder. The digest
covers the manifest bytes plus **every regular file** in the folder, keyed by
its relative path, in sorted order. Data files and templates are covered too:
changing one invalidates approval. Symlinks are refused because they could
point outside the reviewed folder. Bytecode caches and hidden directories are
ignored; folder size is capped at 50 files and 2 MiB.

`enable(database, id, sha256=<digest>)` requires an exact 64-hex-character
digest (compared in constant time). It stores the digest and the canonical
manifest in `plugin_registry` with an activity-log entry, then registers the
`plugin-<id>` connector. At **every run** the current digest is recomputed; if
it differs from the approved one, the run reports "the plugin changed after
approval". `load_approved` re-registers only plugins whose digest still
matches; `disable` unregisters them immediately.

## Subprocess isolation

Each run is a fresh `python -I -X utf8 -c <runner source>` process:

- `-I` ignores environment Python settings and user site-packages; the child
  gets a minimal environment (no `PATH`, `HOME` or case/API keys) and `PYTHONDONTWRITEBYTECODE=1`.
- The runner redirects stdout to stderr before importing the plugin. The
  protocol uses its own descriptor (fd 9) and a random per-run token, so
  `print()` or a direct `os.write(1, ...)` cannot forge a result line.
- Other inherited descriptors are closed. Direct sockets are replaced with a
  function that raises `PermissionError` before the plugin is imported.
- The host is a separate process group on POSIX. On timeout or error it kills
  the whole group, so helper processes started by a plugin do not survive.
- Protocol lines are bounded (one reply per network response) and a session
  token plus strictly increasing request ids are required; malformed or
  oversized output fails the run instead of being parsed.

## Network allowlist

A plugin never opens a connection itself. `ctx.fetch(url, headers)` sends a
request to the host, which calls the same SSRF-safe `net.fetch` used by
built-in connectors:

- the URL must be HTTPS, public, credential-free and within the size budget;
- the destination host must be **exactly** one of the `permissions.network`
  entries, including after redirects;
- resolved addresses must be public, so DNS rebinding and private/metadata
  addresses are refused;
- `Host`, `Cookie`, `Set-Cookie`, `Authorization`, `Proxy-Authorization`,
  API-key and hop-by-hop headers are stripped before the request;
- one response is capped by `max_output_kb` and must fit in one protocol line;
- `max_requests` is counted by the host, and the child also stops locally;
- undeclared hosts, policy errors and limits come back as a `RuntimeError` the
  plugin can catch.

`contacts_target` is a separate gate for pivots from an entity, enforced by
the connector registry. A plugin with no declared hosts cannot fetch at all.

## Resource limits

| Limit | Where | Value |
| --- | --- | --- |
| Wall clock | host | `timeout_seconds` (1–60 s); kills the process group |
| Request count | host and child | `max_requests` (1–50) |
| Output | host | `max_output_kb` (1–1024 KiB), line and stream caps |
| Findings | host | at most 200, values ≤2000 chars, data ≤8000 bytes |
| Address space (`RLIMIT_AS`) | child, POSIX | 192–768 MiB, derived from output budget |
| CPU (`RLIMIT_CPU`) | child, POSIX | timeout + 2 s |
| File size (`RLIMIT_FSIZE`) | child, POSIX | 256 KiB–4 MiB |
| Core dumps (`RLIMIT_CORE`) | child, POSIX | 0 |
| Open files (`RLIMIT_NOFILE`) | child, POSIX | 64 |

Limits are applied before the plugin module is imported. A platform that does
not support a specific limit simply skips it.

## Operating a plugin

1. Put the folder under `GARBAGE_PLUGINS_DIR` (or `plugins/` next to the
   database) and read its code and manifest.
2. List plugins and copy the `sha256` shown for the reviewed folder.
3. Enable it with that digest. Re-approve after any edit or permission change.
4. Use it as the connector `plugin-<id>` in queries and transforms.

## Tests

`tests/test_plugin_sandbox.py` covers manifest strictness, digest coverage,
approval, the broker, the protocol and the child helpers. Plugins in tests are
inert files; the child protocol, fetch replies and `setrlimit` are exercised
with in-process fakes, so no suspicious code is executed. Run only that module:

```sh
python -m unittest discover -s tests -p 'test_plugin_sandbox.py'
```
