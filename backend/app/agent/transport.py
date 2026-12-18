"""Windows agent LAN HTTPS client with certificate pinning (design windows-agent-lan-v1 §4.2, §10 step 7).

The agent talks to exactly one server, over HTTPS, on the local network. This module does that with the Python
standard library only, and in a fixed order that never changes:

1. The target is checked BEFORE any socket is opened: scheme `https`, an explicit port, and a literal IP address
   for which `locality(ip, local_nets) == 'local'`. A host name, a public address or any other scheme is refused
   with `transport_target_not_lan`.
2. The TCP and TLS connection is made. The server certificate is NOT validated by a certificate authority: the
   agent pins the server's leaf certificate instead, so a self-signed or company-CA certificate works.
3. Straight after the handshake, and BEFORE a single HTTP byte is written, the SHA-256 of the DER leaf certificate
   is compared (`hmac.compare_digest`) with the `primary` pin and the optional `next` pin. If it matches neither,
   the socket is closed and `tls_pin_mismatch` is raised. The `Authorization` header, the pairing code and the
   Findings are therefore never sent to a server that is not the pinned one.
4. Only then is the request written. Redirects are an error, no cookies are kept, no system proxy is used, the
   request has a 15 second timeout, and request and response bodies are capped at 1 MB.

Every failure is a `TransportError` with a fixed code. No message, URL, token or body is put in an error.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import re
import socket
import ssl
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

from app.engines.host.pseudonyms import locality

TIMEOUT_SECONDS = 15
MAX_REQUEST_BYTES = 1024 * 1024
MAX_RESPONSE_BYTES = 1024 * 1024
PIN = re.compile(r'^[0-9a-f]{64}$')

NOT_LAN = 'transport_target_not_lan'
PIN_MISMATCH = 'tls_pin_mismatch'
PIN_INVALID = 'pin_invalid'
TLS_ERROR = 'tls_error'
UNREACHABLE = 'server_unreachable'
TIMEOUT = 'server_timeout'
REDIRECT = 'transport_redirect_refused'
TOO_LARGE = 'request_too_large'
BAD_RESPONSE = 'bad_response'


class TransportError(Exception):
    """A fixed reason code; never carries a URL, token or body."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code

    def __repr__(self) -> str:
        return f'TransportError({self.code!r})'


@dataclass(frozen=True)
class Pins:
    """The leaf-certificate fingerprints: 64 lower-case hex characters each (the `next` pin is optional)."""
    primary: str
    next: str | None = None

    def __post_init__(self):
        if not isinstance(self.primary, str) or not PIN.fullmatch(self.primary):
            raise TransportError(PIN_INVALID)
        if self.next is not None and (not isinstance(self.next, str) or not PIN.fullmatch(self.next)):
            raise TransportError(PIN_INVALID)

    def matches(self, digest: str) -> bool:
        """Constant-time comparison with both pins. Both are always compared."""
        candidate = digest.encode('ascii')
        first = hmac.compare_digest(candidate, self.primary.encode('ascii'))
        second = self.next is not None and hmac.compare_digest(candidate, self.next.encode('ascii'))
        return first or second


@dataclass(frozen=True)
class Target:
    host: str
    port: int


@dataclass(frozen=True)
class Response:
    status: int
    body: dict | None       # parsed JSON object, or None when the body was empty or not a JSON object


def parse_target(server_url: str, local_nets: tuple = ()) -> Target:
    """Check the server URL BEFORE any connection. Raises `TransportError('transport_target_not_lan')`."""
    try:
        parts = urlsplit(server_url)
        port = parts.port
        host = parts.hostname
    except ValueError:
        raise TransportError(NOT_LAN) from None
    if parts.scheme != 'https' or port is None or not host or parts.username or parts.password:
        raise TransportError(NOT_LAN)
    if parts.path not in ('', '/') or parts.query or parts.fragment:
        raise TransportError(NOT_LAN)
    try:
        ipaddress.ip_address(host)              # a literal IP only: no name is ever resolved
    except ValueError:
        raise TransportError(NOT_LAN) from None
    if locality(host, local_nets) != 'local':
        raise TransportError(NOT_LAN)
    return Target(host=host, port=port)


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def _tls_context() -> ssl.SSLContext:
    """TLS 1.2 or newer. The certificate is checked by its pin, not by a certificate authority or a name."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def _default_connect(target: Target) -> ssl.SSLSocket:
    raw = socket.create_connection((target.host, target.port), timeout=TIMEOUT_SECONDS)
    try:
        return _tls_context().wrap_socket(raw, server_hostname=None)     # an IP address: no SNI is sent
    except BaseException:
        raw.close()
        raise


Connector = Callable[[Target], 'ssl.SSLSocket']


class PinnedClient:
    """One pinned server. `request` makes one connection per call (`Connection: close`)."""

    def __init__(self, server_url: str, pins: Pins, *, local_nets: tuple = (), connect: Connector | None = None):
        self.target = parse_target(server_url, local_nets)          # refused here, before any socket exists
        self.pins = pins
        self._connect = connect or _default_connect

    def __repr__(self) -> str:
        return 'PinnedClient()'

    def request(self, method: str, path: str, payload: bytes | None = None, *, token: str | None = None) -> Response:
        if payload is not None and len(payload) > MAX_REQUEST_BYTES:
            raise TransportError(TOO_LARGE)
        if not path.startswith('/') or any(ch in path for ch in ' \r\n'):
            raise TransportError(BAD_RESPONSE)
        sock = self._open()
        try:
            return self._exchange(sock, method, path, payload, token)
        finally:
            _close(sock)

    def post_json(self, path: str, document: dict, *, token: str | None = None) -> Response:
        return self.request('POST', path, json.dumps(document, separators=(',', ':')).encode('utf-8'), token=token)

    def post_raw(self, path: str, payload: bytes, *, token: str | None = None) -> Response:
        """Send an already-built JSON body (used for queued batches)."""
        return self.request('POST', path, payload, token=token)

    # ------------------------------------------------------------ internals

    def _open(self):
        """Connect, then check the pin. Nothing is written to the socket here."""
        try:
            sock = self._connect(self.target)
        except TimeoutError:
            raise TransportError(TIMEOUT) from None
        except ssl.SSLError:
            raise TransportError(TLS_ERROR) from None
        except OSError:
            raise TransportError(UNREACHABLE) from None
        try:
            der = sock.getpeercert(binary_form=True)
        except (ssl.SSLError, OSError, ValueError):
            _close(sock)
            raise TransportError(TLS_ERROR) from None
        if not der or not self.pins.matches(fingerprint(der)):
            _close(sock)
            raise TransportError(PIN_MISMATCH)
        return sock

    def _exchange(self, sock, method: str, path: str, payload: bytes | None, token: str | None) -> Response:
        connection = http.client.HTTPConnection(self.target.host, self.target.port, timeout=TIMEOUT_SECONDS)
        connection.sock = sock                    # the already-pinned TLS socket; http.client never reconnects
        headers = {'Accept': 'application/json', 'Cache-Control': 'no-store', 'Connection': 'close',
                   'User-Agent': 'etis-agent'}
        if payload is not None:
            headers['Content-Type'] = 'application/json'
        if token is not None:
            headers['Authorization'] = f'Bearer {token}'
        try:
            connection.request(method, path, body=payload, headers=headers)
            reply = connection.getresponse()
            if 300 <= reply.status < 400:
                raise TransportError(REDIRECT)
            raw = reply.read(MAX_RESPONSE_BYTES + 1)
        except TransportError:
            raise
        except TimeoutError:
            raise TransportError(TIMEOUT) from None
        except ssl.SSLError:
            raise TransportError(TLS_ERROR) from None
        except (OSError, http.client.HTTPException):
            raise TransportError(UNREACHABLE) from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise TransportError(BAD_RESPONSE)
        return Response(status=reply.status, body=_json_object(raw))


def _json_object(raw: bytes) -> dict | None:
    if not raw:
        return None
    try:
        value = json.loads(raw.decode('utf-8'))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def _close(sock) -> None:
    try:
        sock.close()
    except OSError:
        pass


__all__ = ['PinnedClient', 'Pins', 'Response', 'Target', 'TransportError', 'fingerprint', 'parse_target',
           'NOT_LAN', 'PIN_MISMATCH', 'PIN_INVALID', 'TLS_ERROR', 'UNREACHABLE', 'TIMEOUT', 'REDIRECT', 'TOO_LARGE',
           'BAD_RESPONSE']