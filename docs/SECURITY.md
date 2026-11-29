# Security

GARBAGE is a **local, single-analyst workstation**. It is not a hardened
multi-user service and must not be exposed directly to a network.

## 1. Threat model

Assets:

- Investigation records, notes and source provenance.
- Evidence bytes and their integrity records.
- Uploaded files submitted for static analysis.
- API keys or URLs an analyst may paste into source records.

Adversaries and hazards:

- Malicious files crafted to exploit a parser, archive bomb or path traversal.
- Malformed JSON, oversized bodies, invalid IDs and injection attempts.
- A local process or malicious webpage trying to reach the loopback API.
- A user pasting sensitive material into an unencrypted local database.
- Operator error: exposing the server, sharing the database or evidence folder.

Out of scope:

- Remote multi-user authentication and authorization.
- TLS termination and internet-facing deployment.
- Endpoint compromise or a malicious local user with filesystem access.
- Offensive operations, exploitation or unauthorized collection.

## 2. Implemented controls

### Network

- The HTTP server binds to `127.0.0.1` only; there is no bind-address option.
- Requests must carry a loopback `Host`. Cross-origin requests with a present
  `Origin` must match the bound origin; foreign origins receive 403.
- Response headers deny framing, MIME sniffing and referrer leakage, and set a
  same-origin Content Security Policy for the UI.
- Body limits: 1 MiB for ordinary JSON, 6 MiB for the base64 file-analysis
  endpoint. Oversized bodies receive 413.
- Static asset serving is an explicit allowlist; there is no directory traversal
  through the static handler.

### File intelligence

- Input is capped at 4 MiB **after** base64 decoding; base64 must be valid.
- Nothing is executed, emulated, mounted or automatically extracted.
- PDF, ZIP/OOXML, TAR, GZIP, image and executable handling is read-only.
- Archive member count is capped at 500; string output is capped; GZIP output
  is decompressed into a 1 MiB in-memory preview and never written to disk.
- Path-traversal names are reported, not followed.
- Binary parsers bound offsets and lengths against the actual buffer and stop at
  section/member limits. A parser exception is contained and reported as a
  limitation instead of crashing the request.
- Indicators are syntactic. The UI labels them as not reputation-checked.

### Live URL check

- Runs only on an explicit request with network sources allowed; the site
  sees this machine's IP. Redirect hops go through the SSRF-safe fetch one
  at a time (private and local destinations refused) with a browser-like
  User-Agent, since phishing kits hide from tools.
- The page is parsed as text; nothing on it runs in GARBAGE. The screenshot
  uses a headless Chromium or Firefox with a temporary profile deleted
  afterwards, a 45-second limit and JavaScript off by default. A real browser
  loads the page's resources: with JavaScript on, a hostile page runs code in
  that browser, so turn it on only for pages you accept that risk for.

### MISP and OpenCTI

- Requests go only to the configured host. Private, loopback, http and other
  ports are accepted only when the analyst marks the server as internal, and
  never without that host allowlist; link-local (cloud metadata), multicast
  and unspecified addresses stay refused. Redirects stay on the same host.
- The keys are stored with the other API keys, never returned, and scrubbed
  from error messages. Sending a case follows the same personal-data rules
  as the MISP export (people's records are left out).

### Antivirus

- ClamAV is optional. The bytes go to a clamd on this machine (a local socket
  or a loopback TCP port; other hosts are refused) or to `clamscan` on its
  standard input. Nothing is written to disk and nothing leaves the machine.
- A detection is shown first among the findings; a clean result means only
  that the installed signatures did not match.

### Evidence

- Evidence is capped at 4 MiB.
- Stored bytes use generated names; the original filename is metadata only.
- SHA-256 is computed at upload and re-checked by the verification route.
- Downloads and previews use explicit content types and attachment disposition
  where appropriate.
- Preview does not execute HTML or SVG as active content.

### AI assistant

- Off until the analyst stores an OpenRouter key and picks a model. The key
  sits with the other API keys, is sent only to `openrouter.ai` and is scrubbed
  from errors; the API never returns it.
- Conversation text and tool results (search dossiers, case and entity
  records the model reads) are sent to OpenRouter and the chosen model. The
  panel says so before the first message.
- The model has no direct database, file-system or network access. It can
  only call the listed tools, which use the workstation's own functions and
  their validation; it cannot create person, username or profile records,
  and searches keep the orchestrator's limits (CPF and phone offline only).
- Tool results are framed to the model as data; destructive tools
  (`delete_entity`, `delete_file`) wait for the analyst's confirmation, so a
  prompt injected through a search result cannot delete anything by itself.
- Its files are limited to one folder, plain names, `.md/.txt/.json/.csv`,
  1 MiB each and 200 in total, and are always served as downloads.
- Every tool call is stored with its arguments and outcome; writes are also
  recorded in the activity log.

### Data handling

- SQL uses bound parameters.
- HTML report values and UI text are escaped.
- CSV exports prefix cells that begin with formula characters.
- Errors are structured and do not include Python tracebacks or secrets.
- The CISA KEV refresh is explicit, bounded, cached with a content hash and
  records its origin and failure state.

### Error and log redaction

- Connector errors pass through `garbage_intel.redaction.mask_secrets` before
  they are stored or shown. Known keys are removed verbatim, URL-encoded,
  double-encoded and base64-encoded; credential-shaped headers, JSON fields
  and query parameters (`Authorization`, `api_key`, `token`, `password`,
  ...) are masked even when the value is unknown. The surrounding message is
  kept so the operator can still see which source failed and why.
- The same helper covers MISP/OpenCTI errors, AI assistant errors, webhook
  delivery errors, redirect URLs recorded as provenance and API error
  responses, replacing the scattered one-off `replace(key, "***")` calls.
- Application log lines (loopback API request lines, database errors and CLI
  errors) pass through `sanitize_log`: secrets are masked, newlines are
  flattened to prevent log forging and each line is bounded to 600 characters.
  Request bodies are not logged at all.
- This is local text scrubbing: no lookup, no network call and no attempt to
  identify a person. It cannot protect a credential the operator pastes into
  a case note or an evidence file; those records remain plaintext on disk.

### Fixture hygiene

- `python3 tools/check_fixtures.py` scans `tests/fixtures` (or paths passed as
  arguments) for labelled CPF/CNPJ values with valid check digits and for a
  short list of live credential prefixes. It exits 1 when a line needs
  review and prints only file, line and reason, never the value.
- Text fixtures and gzipped JSON are read up to 8 MiB; binary fixtures are
  skipped. Known synthetic Brazilian examples are allowlisted. The check is
  deliberately narrow and produces no identity information: it does not
  resolve a document to a person, consult leaked databases or reach the
  network.

## 3. Known limitations

- **No authentication.** Any local process or user that can reach the loopback
  port can use the API.
- **No TLS and no encryption at rest.** The SQLite database, evidence folder and
  reports are plaintext on disk.
- **No CSRF token.** Origin checks reduce browser-driven cross-origin requests,
  but they are not a substitute for authentication.
- **No antivirus or sandbox.** Static analysis does not prove a file is safe.
- **Passive lookups are on by default; target contact is opt-in.** Third-party
  lookups run while `intel.allow_network` is true (the default for a new
  workspace): those services see the searched value. Contact with the
  artifact's own servers also needs `intel.allow_target_contact`, off by
  default. All requests go through the SSRF-safe client in
  `net.py`.
- **API keys are stored in plaintext** in the workspace database, like every
  other record. They are never returned by the API, are sent only to their own
  provider and are removed from error text, but anyone who can read the
  database file can read them. Use keys you can revoke.
- **Optional native code.** C, C++ and Rust helpers parse only caller-supplied
  buffers with explicit bounds. A missing or incompatible library falls back to
  Python; builds are not downloaded. Native builds are memory-unsafe by nature,
  so their fixtures and parity tests matter; see `native/README.md`.
- **No audit log integrity.** Activity records are ordinary rows; an attacker
  with database write access can alter them.

## 4. Safe operating guidance

- Keep the server on loopback. Do not port-forward it, reverse-proxy it or bind
  it to `0.0.0.0`.
- Store the database and evidence folder on an encrypted volume if the material
  is sensitive.
- Treat every submitted file as untrusted even after analysis.
- Do not paste credentials into notes or source URLs.
- Back up the database and evidence directory before upgrades.
- Review the `planned` module states; do not enable a module merely to see a
  page.

## 5. Reporting a vulnerability

Do not open a public issue with exploit details or sensitive sample data.
Contact the repository owner privately with:

- affected version/commit,
- reproduction steps,
- impact,
- a minimal sample if safe to share.

There is no bug bounty or response-time guarantee.
