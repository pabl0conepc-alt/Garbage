# Outbound network hardening (`garbage_intel/net.py`)

`net.py` is the single outbound HTTP client used by the intelligence
connectors, TAXII/CTI integrations, the AI assistant, monitoring and the
plugin network broker. It is standard-library only. It performs no I/O at
import time, and its tests use an injected resolver and connection factory: no
DNS lookup, socket or HTTP request happens in the test suite.

## Threat model

The analyst can paste a URL, a server address or a redirect target supplied by
a third party into a connector. A hostile value must not be able to reach a
loopback service, cloud metadata, a private LAN, a non-standard local port, or
a different origin with the caller's credentials. A hostile DNS answer or
redirect chain must not be able to change the destination after validation.

This is application-level policy, not an OS firewall: only code that goes
through `fetch()` / `tls_peer_certificate()` is covered.

## Controls

### URL and host validation (`validate_url`)

- Only `https` by default; `http` requires `allow_http=True`.
- `ftp`, credentials in the URL, control characters (including DEL/C1),
  over-long URLs (> 4096), malformed bracketed authorities, percent-encoded
  hosts and invalid host labels are rejected as `NetworkPolicyError`.
- Hosts are lower-cased, de-dotted and IDNA-encoded before comparison, so an
  allowlist entry such as `API.example.` matches the URL host `api.example`.
  Invalid allowlist entries never match; they do not disable the allowlist.
- `localhost` and the `.localhost`, `.local` and `.internal` suffixes are
  refused unless `allow_private=True`.
- Port `0` is rejected (it used to silently become the default port). Ports
  other than 80/443 require `allow_private=True`; an optional `allowed_ports`
  iterable narrows the ports further and is forwarded across redirects.

### Address policy and DNS rebinding (`_resolve_public`)

- Every DNS answer is parsed as a plain IP literal. Scoped addresses
  (`fe80::1%eth0`), hostnames returned by a broken resolver and more than 64
  answers are refused. Answers are canonicalised with `ipaddress`.
- Each answer must be globally routable. One private/loopback/link-local
  answer in a mixed set is enough to refuse the whole set.
- The socket is created against the validated IP string, never against the
  hostname: a second DNS answer cannot rebind the connection. TLS uses the
  validated hostname for SNI and certificate verification.
- IPv6 transition forms are checked through the embedded IPv4 address:
  IPv4-mapped (`::ffff:a.b.c.d`), IPv4-translated (`::ffff:0:0/96`), NAT64
  (`64:ff9b::/96`), Teredo (`2001::/32`) and 6to4 (`2002::/16`). A mapped or
  embedded private address cannot masquerade as a public IPv6 address.
- `allow_private=True` remains the explicit opt-in for an analyst-registered
  internal server: it requires a host allowlist, accepts private and loopback
  answers, and still refuses link-local (cloud metadata), multicast,
  unspecified, reserved and scoped addresses.

### Request headers and the `Host` header

The client owns `Host`, `Connection`, `Accept-Encoding`, `Content-Length`,
`Transfer-Encoding`, `Expect`, `TE`, `Trailer`, `Upgrade` and
`Proxy-Authorization`; a caller supplying one gets `NetworkPolicyError`. This
prevents a caller (or an untrusted plugin) from replacing the validated origin
in `Host`, smuggling a body, or requesting compressed content that bypasses
the byte budget. `User-Agent`, `Accept`, `Authorization` and ordinary custom
headers still work. Names must be valid HTTP tokens, values must be free of
control characters (HTAB is allowed), and count/length limits apply.

`Host` and SNI are derived from the validated host passed to the connection
factory, so they cannot diverge from the address that was pinned and checked.

### Redirects

Redirects are followed manually and each hop repeats URL, allowlist and DNS
validation. Additional rules:

- HTTPS → HTTP is refused, even when `allow_http=True`.
- Multiple or over-long `Location` headers are refused instead of being
  joined into an ambiguous target.
- `Authorization`, `Cookie` and `Proxy-Authorization` are dropped when the
  scheme, host or port changes; same-origin redirects keep them.
- `max_redirects` is capped (0–20, default 3). With `follow_redirects=False`
  the `Location` header is preserved in `FetchResult.headers`, which is what
  the live URL check relies on.

### Limits and deadline

`timeout` must be finite and in `(0, 300]` seconds (the long bundle download
uses 180 s), `max_bytes` in `[1, 96 MiB]`, `max_redirects` in `[0, 20]`.
`time.monotonic()` gives one deadline for the whole exchange; the remaining
budget is refreshed on the connection and its socket before connecting,
sending, reading the response and reading the body. Declared `Content-Length`
and the actual stream are both capped; responses are requested with
`Accept-Encoding: identity`. Response headers are capped in count and length.

### Offline guard integration

`assert_network_allowed("net.fetch")` runs before DNS **and again before each
redirect hop**, so enabling offline mode during a chain stops further egress.
`tls_peer_certificate()` checks before resolution and before its unverified
fallback handshake. Every hop is reported to `egress_log()` by host only, so
`egress_report()` shows the real redirect chain without URLs or payloads.

## Compatibility

The public API is unchanged: `fetch`, `validate_url`, `is_public_address`,
`tls_context`, `tls_peer_certificate`, `FetchResult`, `TlsPeer`,
`NetworkError` and `NetworkPolicyError` keep their signatures and semantics.
The new keyword `allowed_ports` is optional. Existing connectors (standard
ports, plain host allowlists, `Authorization`/custom headers, long timeouts,
`keep_all_headers`, `follow_redirects=False`) continue to work unchanged.

## Tests

`tests/test_net_hardening.py` (23 tests) covers the address policy, IPv6
transition prefixes, scoped literals, canonical pinning, URL/host/port
normalisation, header ownership and bounds, redirect and credential handling,
limits/deadline and offline-guard integration. All transport is faked; no
real network call is made.
