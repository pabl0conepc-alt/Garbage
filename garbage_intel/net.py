"""Bounded outbound HTTP client for explicit intelligence connectors.

Every request is resolved once, every resolved address must be globally
routable (or explicitly registered as private), and the socket is pinned to the
validated address so a second DNS answer cannot redirect the connection (DNS
rebinding). Redirects are followed manually and each hop is validated again.
Bodies are read with a hard byte limit and the whole exchange shares one
deadline.

The request headers are owned by this module: a caller cannot replace ``Host``
or the framing headers, and credentials are dropped when a redirect leaves the
original origin. ``offline_guard`` is consulted before *every* hop, so enabling
offline mode in the middle of a redirect chain stops further egress.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import math
import os
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping
from urllib.parse import urljoin, urlsplit

from .offline_guard import assert_network_allowed as _assert_network_allowed
from .offline_guard import egress_log as _egress_log

DEFAULT_TIMEOUT_SECONDS = 10.0
# One connector legitimately downloads a 180 s bundle; keep the ceiling above it.
MAX_TIMEOUT_SECONDS = 300.0
DEFAULT_MAX_BYTES = 2 * 1024 * 1024
MAX_ALLOWED_BYTES = 96 * 1024 * 1024
MAX_REDIRECTS = 3
MAX_ALLOWED_REDIRECTS = 20
MAX_URL_LENGTH = 4096
MAX_ADDRESSES = 64
MAX_REQUEST_HEADERS = 64
MAX_HEADER_NAME_LENGTH = 256
MAX_HEADER_VALUE_LENGTH = 8192
MAX_RESPONSE_HEADERS = 100
MAX_RESPONSE_HEADER_VALUE_LENGTH = 4096
ALLOWED_PORTS = {"http": 80, "https": 443}
USER_AGENT = "GARBAGE-intel/0.1 (+local analyst workstation)"
_KEPT_HEADERS = (
    "content-type",
    "content-length",
    "etag",
    "last-modified",
    "retry-after",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
)
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}

_HEADER_NAME_RE = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_HOST_LABEL_RE = re.compile(r"[a-z0-9_-]+")
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal")

# Owned by the client. Silently overriding them would either inject a Host
# header unrelated to the validated origin or enable request smuggling.
_PROTECTED_HEADERS = frozenset({"accept-encoding", "connection", "content-length", "expect", "host", "proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade"})
# Never forwarded to a different origin after a redirect.
_CREDENTIAL_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})

Resolver = Callable[[str, int], Iterable[str]]


class NetworkPolicyError(ValueError):
    """The request was refused before any byte left the machine."""


class NetworkError(ValueError):
    """The remote side failed, timed out or exceeded a limit."""


@dataclass(frozen=True)
class FetchResult:
    url: str
    final_url: str
    status: int
    headers: dict[str, str]
    body: bytes
    sha256: str
    address: str
    elapsed_ms: int
    redirects: list[str] = field(default_factory=list)

    def text(self, encoding: str = "utf-8") -> str:
        return self.body.decode(encoding, errors="replace")


def _parse_ip(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Parse a plain IP literal; scoped/trimmed/encoded spellings are refused."""
    if not isinstance(value, str) or not value or "%" in value or value != value.strip():
        raise ValueError("not a plain IP literal")
    return ipaddress.ip_address(value)


_IPV_FUTURE = re.compile(r"\Av[a-fA-F0-9]+\..+\Z")


def check_bracketed_host(netloc: str) -> None:
    """Raise ``ValueError`` for a bracketed host that is not IPv6 or IPvFuture.

    CPython 3.11.4 / 3.10.12 and later reject ``https://[8.8.8.8]evil.com/``
    inside ``urlsplit`` (gh-103848); older patch releases still in use (the
    Windows runners ship 3.10.11) accept it. Running the same check here keeps
    URL validation identical on every supported interpreter.
    """
    if "[" in netloc and "]" in netloc:
        host = netloc.partition("[")[2].partition("]")[0]
        if host.startswith("v"):
            if not _IPV_FUTURE.match(host):
                raise ValueError("IPvFuture address is invalid")
        elif isinstance(ipaddress.ip_address(host), ipaddress.IPv4Address):
            raise ValueError("An IPv4 address cannot be in brackets")
    elif "[" in netloc or "]" in netloc:
        raise ValueError("Invalid IPv6 URL")


def _system_resolver(host: str, port: int) -> list[str]:
    """Resolve through the operating system; answers are validated by the caller.

    The hardening rewrite of this module removed this helper while keeping the
    calls to it, which made every request without an explicit resolver fail
    with ``NameError``. Restoring the small wrapper keeps the SSRF checks in
    :func:`_resolve_public` as the single validation point.
    """
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise NetworkError(f"could not resolve host: {host}") from exc
    return [str(info[4][0]) for info in infos]


def _embedded_ipv4(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """IPv4 carried inside the common IPv6 transition prefixes.

    ``::ffff:a.b.c.d`` is already exposed as ``ipv4_mapped``. The other forms
    can still steer an IPv6 socket towards a private IPv4 endpoint, so the
    embedded address is checked with the same policy as a direct literal.
    """
    if not isinstance(address, ipaddress.IPv6Address):
        return None
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    number = int(address)
    prefix96 = number >> 32
    if prefix96 in (0xFFFF0000, 0x64FF9B):  # IPv4-translated, NAT64 well-known
        return ipaddress.IPv4Address(number & 0xFFFFFFFF)
    if number >> 96 == 0x20010000:  # Teredo (client address is inverted)
        return ipaddress.IPv4Address((number & 0xFFFFFFFF) ^ 0xFFFFFFFF)
    if number >> 112 == 0x2002:  # 6to4
        return ipaddress.IPv4Address((number >> 80) & 0xFFFFFFFF)
    return None


def _is_public_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    embedded = _embedded_ipv4(address)
    if embedded is not None and not _is_public_ip(embedded):
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        # The mapped IPv4 address was checked above. IPv6's own flags for
        # ::ffff:0:0/96 differ by Python release (3.12 reports it as reserved).
        return True
    return bool(
        address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_private
        and not address.is_unspecified
    )


def is_public_address(value: str) -> bool:
    """True only for globally routable unicast addresses."""
    try:
        address = _parse_ip(value)
    except ValueError:
        return False
    return _is_public_ip(address)


def _private_ok(value: str) -> bool:
    """Private or loopback, never link-local (cloud metadata), multicast, or a scoped/encoded literal."""
    try:
        address = _parse_ip(value)
    except ValueError:
        return False
    embedded = _embedded_ipv4(address)
    if embedded is not None:
        return _private_ok(str(embedded))
    return (address.is_private or address.is_loopback) and not (
        address.is_link_local or address.is_multicast or address.is_unspecified or address.is_reserved
    )


def _address_allowed(value: str, allow_private: bool) -> bool:
    return is_public_address(value) or (allow_private and _private_ok(value))


def _normalize_host(host: str) -> str:
    """Lower-case, de-dot and IDNA-encode a host; keep IP literals intact."""
    host = host.rstrip(".").lower()
    if not host:
        raise NetworkPolicyError("url has no host")
    try:
        _parse_ip(host)
        return host
    except ValueError:
        pass
    if "%" in host:
        raise NetworkPolicyError("percent-encoded hosts are not allowed")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError) as exc:
        raise NetworkPolicyError("invalid host name") from exc
    if not ascii_host or len(ascii_host) > 253:
        raise NetworkPolicyError("invalid host name")
    for label in ascii_host.split("."):
        if (
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not _HOST_LABEL_RE.fullmatch(label)
        ):
            raise NetworkPolicyError(f"invalid host label: {label[:64]!r}")
    return ascii_host


def _normalize_allowlist(allowed_hosts: Iterable[str] | None) -> frozenset[str] | None:
    """Invalid allowlist entries never match; they do not disable the policy."""
    if allowed_hosts is None:
        return None
    result: set[str] = set()
    for item in allowed_hosts:
        if not isinstance(item, str):
            continue
        try:
            result.add(_normalize_host(item))
        except NetworkPolicyError:
            continue
    return frozenset(result)


def _normalize_ports(values: Iterable[int]) -> frozenset[int]:
    ports: set[int] = set()
    for value in values:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
            raise NetworkPolicyError("allowed_ports must contain TCP ports (1-65535)")
        ports.add(value)
    return frozenset(ports)


def _checked_timeout(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 < value <= MAX_TIMEOUT_SECONDS:
        raise NetworkPolicyError(f"timeout must be a finite number between 0 and {MAX_TIMEOUT_SECONDS:g} seconds")
    return float(value)


def validate_url(
    url: str,
    *,
    allowed_hosts: Iterable[str] | None = None,
    allow_http: bool = False,
    allow_private: bool = False,
    allowed_ports: Iterable[int] | None = None,
) -> tuple[str, str, int, str]:
    """Return (scheme, host, port, request_target) or raise NetworkPolicyError.

    ``allow_private`` is for a server the analyst registered by hand (an
    internal MISP or OpenCTI): private and loopback addresses and any port
    are accepted, but only together with an explicit host allowlist. When
    supplied, ``allowed_ports`` narrows the ports further on top of that.
    """
    if allow_private and not allowed_hosts:
        raise NetworkPolicyError("private destinations need an explicit host allowlist")
    if not isinstance(url, str) or len(url) > MAX_URL_LENGTH:
        raise NetworkPolicyError(f"url must be a string of at most {MAX_URL_LENGTH} characters")
    if any(ord(character) < 33 or ord(character) == 127 or 0x80 <= ord(character) <= 0x9F for character in url):
        raise NetworkPolicyError("url contains whitespace or control characters")
    try:
        parts = urlsplit(url)
        check_bracketed_host(parts.netloc)
    except ValueError as exc:
        raise NetworkPolicyError("malformed url") from exc
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_PORTS or (scheme == "http" and not allow_http):
        raise NetworkPolicyError(f"scheme is not allowed: {scheme or 'none'}")
    if parts.username or parts.password:
        raise NetworkPolicyError("credentials in the url are not allowed")
    host = _normalize_host(parts.hostname or "")
    try:
        # `parts.port or default` would silently turn the invalid port 0 into 443.
        port = parts.port if parts.port is not None else ALLOWED_PORTS[scheme]
    except ValueError as exc:
        raise NetworkPolicyError("url has an invalid port") from exc
    if not 1 <= port <= 65535:
        raise NetworkPolicyError("url has an invalid port")
    if port != ALLOWED_PORTS[scheme] and not allow_private:
        raise NetworkPolicyError(f"port is not allowed: {port}")
    if allowed_ports is not None and port not in _normalize_ports(allowed_ports):
        raise NetworkPolicyError(f"port is not allowed for this connector: {port}")
    try:
        literal = _parse_ip(host)
    except ValueError:
        literal = None
    if literal is not None and not _address_allowed(str(literal), allow_private):
        raise NetworkPolicyError("destination address is not publicly routable")
    if not allow_private and (host == "localhost" or host.endswith(_LOCAL_SUFFIXES)):
        raise NetworkPolicyError("destination host is local")
    allowed = _normalize_allowlist(allowed_hosts)
    if allowed is not None and host not in allowed:
        raise NetworkPolicyError(f"host is not allowed for this connector: {host}")
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"
    return scheme, host, port, target


def _resolve_public(host: str, port: int, resolver: Resolver, allow_private: bool = False) -> str:
    """Validate every DNS answer and return one canonical, pinned IP literal."""
    addresses: list[str] = []
    for raw in resolver(host, port):
        if len(addresses) >= MAX_ADDRESSES:
            raise NetworkPolicyError(f"resolver returned more than {MAX_ADDRESSES} addresses")
        try:
            address = _parse_ip(raw)
        except ValueError as exc:
            raise NetworkPolicyError(f"resolver returned an invalid address for {host}") from exc
        if not _address_allowed(str(address), allow_private):
            # One private answer is enough to refuse: a mixed answer set is the
            # usual shape of a rebinding attempt.
            raise NetworkPolicyError("destination resolves to a non-public address")
        canonical = str(address)
        if canonical not in addresses:
            addresses.append(canonical)
    if not addresses:
        raise NetworkError(f"could not resolve host: {host}")
    return addresses[0]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, address: str, port: int, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port), self.timeout)


_CA_BUNDLE_CANDIDATES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
    "/etc/ssl/ca-bundle.pem",
)


def tls_context() -> ssl.SSLContext:
    """Verified TLS context; finds the system CA bundle when the interpreter's
    compiled-in default path does not exist (standalone Python on NixOS)."""
    context = ssl.create_default_context()
    if context.cert_store_stats().get("x509_ca", 0) == 0:
        for candidate in _CA_BUNDLE_CANDIDATES:
            if os.path.isfile(candidate):
                context.load_verify_locations(cafile=candidate)
                break
    return context


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, address: str, port: int, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout, context=tls_context())
        self._address = address

    def connect(self) -> None:
        raw = socket.create_connection((self._address, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


ConnectionFactory = Callable[[str, str, str, int, float], http.client.HTTPConnection]


def _default_connection(
    scheme: str, host: str, address: str, port: int, timeout: float
) -> http.client.HTTPConnection:
    if scheme == "https":
        return _PinnedHTTPSConnection(host, address, port, timeout)
    return _PinnedHTTPConnection(host, address, port, timeout)


def _require_budget(deadline: float, connection: object | None = None) -> float:
    """Remaining seconds in the shared budget; refresh the socket deadline."""
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NetworkError("request exceeded its time budget")
    if connection is not None:
        try:
            setattr(connection, "timeout", remaining)
            sock = getattr(connection, "sock", None)
            if sock is not None:
                sock.settimeout(remaining)
        except (AttributeError, OSError, ValueError):
            pass
    return remaining


def _validate_request_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for key, value in (headers or {}).items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise NetworkPolicyError("header names and values must be strings")
        name = key.lower()
        if name in _PROTECTED_HEADERS:
            raise NetworkPolicyError(f"header is owned by the client: {name}")
        if not _HEADER_NAME_RE.fullmatch(key) or len(key) > MAX_HEADER_NAME_LENGTH:
            raise NetworkPolicyError(f"invalid header name: {key[:64]!r}")
        if len(value) > MAX_HEADER_VALUE_LENGTH:
            raise NetworkPolicyError(f"header value is too long: {name}")
        if any(ord(character) < 32 and character != "\t" or ord(character) == 127 for character in value):
            raise NetworkPolicyError(f"header contains a control character: {name}")
        if len(result) >= MAX_REQUEST_HEADERS and name not in result:
            raise NetworkPolicyError("too many request headers")
        result[key] = value
    result["User-Agent"] = result.get("User-Agent") or USER_AGENT
    result["Accept-Encoding"] = "identity"
    result["Connection"] = "close"
    return result


def fetch(
    url: str,
    *,
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    allowed_hosts: Iterable[str] | None = None,
    allow_http: bool = False,
    allow_private: bool = False,
    max_redirects: int = MAX_REDIRECTS,
    follow_redirects: bool = True,
    keep_all_headers: bool = False,
    resolver: Resolver | None = None,
    connection_factory: ConnectionFactory | None = None,
    allowed_ports: Iterable[int] | None = None,
) -> FetchResult:
    """Perform one bounded request; raise NetworkPolicyError or NetworkError.

    Offline mode (``offline_guard``) refuses the request before name
    resolution and again before each redirect hop. Each hop is reported to the
    local egress log by host only.
    """
    _assert_network_allowed("net.fetch")
    if method not in {"GET", "HEAD", "POST"}:
        raise NetworkPolicyError(f"method is not allowed: {method}")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1 <= max_bytes <= MAX_ALLOWED_BYTES:
        raise NetworkPolicyError(f"max_bytes must be between 1 byte and {MAX_ALLOWED_BYTES} bytes")
    if isinstance(max_redirects, bool) or not isinstance(max_redirects, int) or not 0 <= max_redirects <= MAX_ALLOWED_REDIRECTS:
        raise NetworkPolicyError(f"max_redirects must be between 0 and {MAX_ALLOWED_REDIRECTS}")
    timeout = _checked_timeout(timeout)
    resolver = resolver or _system_resolver
    connection_factory = connection_factory or _default_connection
    allowed = list(allowed_hosts) if allowed_hosts is not None else None
    # Both iterables are consumed on every redirect hop; materialise them once.
    ports = list(allowed_ports) if allowed_ports is not None else None
    request_headers = _validate_request_headers(headers)

    started = time.monotonic()
    deadline = started + timeout
    current = url
    parsed = validate_url(
        current,
        allowed_hosts=allowed,
        allow_http=allow_http,
        allow_private=allow_private,
        allowed_ports=ports,
    )
    redirects: list[str] = []
    while True:
        scheme, host, port, target = parsed
        # A redirect chain can outlive an operator's decision to go offline.
        _assert_network_allowed("net.fetch")
        _egress_log("net.fetch", host, f"HTTP {method}")
        address = _resolve_public(host, port, resolver, allow_private)
        remaining = _require_budget(deadline)
        connection = connection_factory(scheme, host, address, port, remaining)
        try:
            _require_budget(deadline, connection)
            connection.request(method, target, body=body, headers=request_headers)
            _require_budget(deadline, connection)
            response = connection.getresponse()
            status = response.status
            kept: dict[str, str] = {}
            locations: list[str] = []
            for key, value in response.getheaders():
                name = key.lower()
                if not (keep_all_headers or name in _KEPT_HEADERS or name == "location"):
                    continue
                if len(kept) >= MAX_RESPONSE_HEADERS and name not in kept:
                    continue
                if name == "location" and len(value) > MAX_URL_LENGTH:
                    raise NetworkPolicyError("redirect target is too long")
                value = value[:MAX_RESPONSE_HEADER_VALUE_LENGTH]
                if name == "location":
                    locations.append(value)
                # Repeated headers (Set-Cookie) are kept line by line.
                kept[name] = f"{kept[name]}\n{value}" if name in kept else value
            if status in _REDIRECT_STATUSES and follow_redirects:
                _require_budget(deadline, connection)
                response.read(64 * 1024)
                if len(redirects) >= max_redirects:
                    raise NetworkError("too many redirects")
                if len(locations) != 1:
                    raise NetworkPolicyError("ambiguous or missing redirect target")
                try:
                    next_url = urljoin(current, locations[0])
                    next_scheme = urlsplit(next_url).scheme.lower()
                except ValueError as exc:
                    raise NetworkPolicyError("malformed redirect target") from exc
                if next_scheme == "http" and scheme == "https":
                    raise NetworkPolicyError("refused redirect from https to http")
                next_parsed = validate_url(
                    next_url,
                    allowed_hosts=allowed,
                    allow_http=allow_http,
                    allow_private=allow_private,
                    allowed_ports=ports,
                )
                if next_parsed[:3] != (scheme, host, port):
                    for name in list(request_headers):
                        if name.lower() in _CREDENTIAL_HEADERS:
                            del request_headers[name]
                redirects.append(next_url)
                current = next_url
                parsed = next_parsed
                if status == 303:
                    method, body = "GET", None
                continue
            declared = kept.get("content-length", "")
            if declared.isdigit() and int(declared) > max_bytes:
                raise NetworkError(f"response exceeds the {max_bytes}-byte limit")
            _require_budget(deadline, connection)
            payload = response.read(max_bytes + 1) if method != "HEAD" else b""
            if len(payload) > max_bytes:
                raise NetworkError(f"response exceeds the {max_bytes}-byte limit")
        except (socket.timeout, TimeoutError) as exc:
            raise NetworkError("request timed out") from exc
        except ssl.SSLError as exc:
            raise NetworkError(f"TLS verification failed for {host}") from exc
        except (OSError, http.client.HTTPException) as exc:
            raise NetworkError(f"connection to {host} failed") from exc
        finally:
            connection.close()
        if follow_redirects:
            kept.pop("location", None)
        return FetchResult(
            url=url,
            final_url=current,
            status=status,
            headers=kept,
            body=payload,
            sha256=hashlib.sha256(payload).hexdigest(),
            address=address,
            elapsed_ms=int((time.monotonic() - started) * 1000),
            redirects=redirects,
        )


@dataclass(frozen=True)
class TlsPeer:
    host: str
    address: str
    der: bytes
    verified: bool
    verification_error: str
    protocol: str
    cipher: str
    elapsed_ms: int


def tls_peer_certificate(
    host: str,
    *,
    port: int = 443,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    resolver: Resolver | None = None,
) -> TlsPeer:
    """Complete one TLS handshake with a public host and return its leaf
    certificate. Nothing is sent after the handshake.

    The handshake is verified first. When verification fails, a second
    handshake without verification retrieves the certificate so it can be
    analysed; the result records that it was not trusted. Offline mode refuses
    the operation before name resolution and again before the fallback.
    """
    _assert_network_allowed("net.tls_peer_certificate")
    timeout = _checked_timeout(timeout)
    if port != 443:
        raise NetworkPolicyError("only port 443 is allowed for certificate retrieval")
    _, clean_host, _, _ = validate_url(f"https://{host}/")
    _egress_log("net.tls_peer_certificate", clean_host, "TLS certificate retrieval")
    address = _resolve_public(clean_host, port, resolver or _system_resolver)
    started = time.monotonic()
    deadline = started + timeout

    def handshake(context: ssl.SSLContext) -> tuple[bytes, str, str]:
        raw = socket.create_connection((address, port), _require_budget(deadline))
        try:
            with context.wrap_socket(raw, server_hostname=clean_host) as tls:
                der = tls.getpeercert(binary_form=True) or b""
                cipher = tls.cipher()
                return der, tls.version() or "", cipher[0] if cipher else ""
        finally:
            raw.close()

    verification_error = ""
    try:
        der, protocol, cipher = handshake(tls_context())
        verified = True
    except ssl.SSLCertVerificationError as exc:
        verification_error = str(exc.verify_message or exc.reason or "verification failed")
        _assert_network_allowed("net.tls_peer_certificate")
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        try:
            der, protocol, cipher = handshake(unverified)
        except (OSError, ssl.SSLError) as inner:
            raise NetworkError(f"TLS handshake with {clean_host} failed") from inner
        verified = False
    except (socket.timeout, TimeoutError) as exc:
        raise NetworkError("TLS handshake timed out") from exc
    except (OSError, ssl.SSLError) as exc:
        raise NetworkError(f"TLS handshake with {clean_host} failed") from exc
    if not der:
        raise NetworkError(f"{clean_host} did not present a certificate")
    return TlsPeer(
        host=clean_host,
        address=address,
        der=der,
        verified=verified,
        verification_error=verification_error,
        protocol=protocol,
        cipher=cipher,
        elapsed_ms=int((time.monotonic() - started) * 1000),
    )
