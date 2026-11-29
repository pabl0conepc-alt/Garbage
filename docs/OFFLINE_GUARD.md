# Offline guard (G-1035, G-1036, G-1037)

`garbage_intel/offline_guard.py` is a self-contained, standard-library-only
module implementing catalogue area 21 items G-1035 (no-network mode), G-1036
(permanent transmit indicators) and G-1037 (application-produced egress
report). It performs no network I/O of its own: no socket, DNS lookup or
transmission happens inside it.

The guard is a process-wide singleton. `OfflineGuard()` and `get_guard()`
return the same object; the module-level helpers `enable()`, `disable()`,
`is_enabled()`, `assert_network_allowed()`, `egress_log()`, `egress_report()`
and `capability_labels()` delegate to it. `configure(enabled=..., max_entries=...)`
and `reset()` exist for explicit reconfiguration and test isolation. By default
offline mode is off and the log is empty.

## G-1035: offline mode

`assert_network_allowed(label)` returns `None` when the network is allowed.
When offline mode is on it raises `OfflineModeError` (`code = "OFFLINE_MODE"`,
the offending `label` is attached to the exception) **before** the caller
resolves a name or opens a connection, and records a refused attempt in the
egress log.

`garbage_intel/net.py` calls this hook at the start of `fetch()` and
`tls_peer_certificate()`, so the shared SSRF-safe HTTP client and its TLS
certificate lookup are blocked before DNS and before HTTP. The change is
additive: with offline mode off (the default), every existing call and test
behaves as before.

Any other code that can reach the network must call `assert_network_allowed()`
with its own label before doing so. This is a local policy hook, not an
operating-system firewall: an external tool or a library that bypasses the
hook is not stopped by it, and the guard does not prevent a local process from
using the network on its own.

## G-1036: permanent capability labels

`capability_labels()` returns fresh JSON-ready copies of six stable labels
(`connectors`, `live_url_check`, `misp_opencti`, `ai_assistant`, `taxii_cti`,
`plugins`). Each has `key`, `text`, `description` and `always_visible = True`.
They are meant to be rendered by the UI whenever the corresponding feature is
present, whether or not it is currently active, and they do not change when
offline mode is toggled. The frozen source of truth is `CAPABILITIES`.

The UI was intentionally left untouched: labels are data for a later,
non-invasive UI integration, not a silent behaviour change here.

## G-1037: egress report

`egress_log(label, host, purpose)` records one egress reported by the
application. Only a bounded, sanitised label, host name and purpose are kept —
no URL, query string, payload, credential or response body. The host is
reduced to a name, control characters are collapsed and each field is capped.
An egress reported while offline mode is on is recorded with `allowed = False`.

`egress_report()` returns a detached snapshot with `offline_mode`,
`generated_at`, `max_entries`, `recorded`, `dropped`, `blocked_attempts`,
`entries` (newest last, each with `seq`, `at`, `label`, `host`, `purpose`,
`allowed`), `by_label` and `by_host`. Counts are computed over retained
entries; `recorded` and `dropped` describe the lifetime of the buffer.

The default buffer holds the newest 512 events; `configure(max_entries=n)`
accepts 1 to 10000. The log lives only in memory. It is not written to disk,
not persisted in the workspace database and never transmitted — it is an
operator-facing audit view, not telemetry. Because it is filled by callers,
it reports only egresses that the application actually reported; it is not a
packet capture.

## Tests

`python3 -m unittest tests.test_offline_guard -v`

Tests use recorded/fake resolvers and connections; no test opens a socket or
contacts a real host. The singleton is reset in `setUp`/`tearDown` so state
does not leak into other modules.
