"""Test helper: an invented local TLS server and a throw-away self-signed certificate (windows-agent-lan-v1 §10 step 7).

Nothing here is committed as a key or certificate: the certificate is generated into a temp folder for each test run
with the `openssl` command line (found on PATH, or in the usual Git for Windows folders), and discarded afterwards.
When no `openssl` is found the real-TLS tests skip with a clear reason; the fake-socket tests still run.
"""
from __future__ import annotations

import hashlib
import shutil
import socket
import ssl
import subprocess
import threading
from pathlib import Path

GIT_FOR_WINDOWS = (r'C:\Program Files\Git\usr\bin\openssl.exe', r'C:\Program Files\Git\mingw64\bin\openssl.exe',
                   r'C:\Program Files (x86)\Git\usr\bin\openssl.exe')


def find_openssl() -> str | None:
    found = shutil.which('openssl')
    if found:
        return found
    return next((path for path in GIT_FOR_WINDOWS if Path(path).exists()), None)


def make_certificate(folder: Path, name: str = 'server') -> tuple[Path, Path, str]:
    """(certificate PEM, key PEM, SHA-256 of the DER certificate) for 127.0.0.1, valid for one day."""
    openssl = find_openssl()
    if openssl is None:
        raise FileNotFoundError('openssl')
    cert, key = folder / f'{name}.pem', folder / f'{name}.key'
    subprocess.run([openssl, 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
                    '-keyout', str(key), '-out', str(cert), '-days', '1', '-subj', '/CN=etis-invented-test',
                    '-addext', 'subjectAltName=IP:127.0.0.1'], check=True, capture_output=True)
    der = ssl.PEM_cert_to_DER_cert(cert.read_text(encoding='ascii'))
    return cert, key, hashlib.sha256(der).hexdigest()


class TlsServer:
    """A one-thread HTTPS server on 127.0.0.1 that records every byte it is sent and answers with a fixed reply."""

    def __init__(self, cert: Path, key: Path, status: int = 200, body: bytes = b'{"ok":true}',
                 headers: dict | None = None):
        self.status, self.body, self.headers = status, body, headers or {}
        self.received: list[bytes] = []            # the raw request of each connection that sent anything
        self.connections = 0
        self.handshake_failures = 0
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        self._context = context
        self._listener = socket.socket()
        self._listener.bind(('127.0.0.1', 0))
        self._listener.listen(8)
        self._listener.settimeout(0.2)
        self.port = self._listener.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        return f'https://127.0.0.1:{self.port}'

    def _serve(self):
        while not self._stop.is_set():
            try:
                raw, _ = self._listener.accept()
            except (TimeoutError, OSError):
                continue
            self.connections += 1
            raw.settimeout(2)
            try:
                tls = self._context.wrap_socket(raw, server_side=True)
            except (ssl.SSLError, OSError):
                self.handshake_failures += 1
                raw.close()
                continue
            try:
                data = b''
                while b'\r\n\r\n' not in data:
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                head, _, rest = data.partition(b'\r\n\r\n')
                length = 0
                for line in head.split(b'\r\n')[1:]:
                    if line.lower().startswith(b'content-length:'):
                        length = int(line.split(b':', 1)[1])
                while len(rest) < length:
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    rest += chunk
                if data:
                    self.received.append(data + (b'' if rest in data else rest))
                    reply = b'HTTP/1.1 %d X\r\n' % self.status
                    for key, value in {**self.headers, 'Content-Length': str(len(self.body)),
                                       'Connection': 'close'}.items():
                        reply += f'{key}: {value}\r\n'.encode()
                    tls.sendall(reply + b'\r\n' + self.body)
            except (ssl.SSLError, OSError):
                pass
            finally:
                try:
                    tls.close()
                except OSError:
                    pass

    def close(self):
        self._stop.set()
        self._thread.join(timeout=2)
        self._listener.close()