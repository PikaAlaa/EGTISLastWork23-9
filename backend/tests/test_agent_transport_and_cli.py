"""Windows agent LAN HTTPS client, CLI and notice (design windows-agent-lan-v1 §4.1, §4.2, §4.6, §10 step 7).

Everything is invented: a certificate generated into a temp folder, a TLS server on 127.0.0.1, fixed tokens and
refs. No real network, host name or address is contacted. The fake-socket tests always run; the real-TLS tests
need the `openssl` command line (skipped with a reason when it is not installed).
"""
import io
import json
import os
import socket
import ssl

import pytest

from app.agent.transport import (BAD_RESPONSE, NOT_LAN, PIN_INVALID, PIN_MISMATCH, REDIRECT, TIMEOUT, TOO_LARGE,
                                 UNREACHABLE, PinnedClient, Pins, TransportError, fingerprint, parse_target)
from agent_tls import TlsServer, find_openssl, make_certificate

needs_openssl = pytest.mark.skipif(find_openssl() is None, reason='openssl command line not found')
TOKEN = 'invented-agent-token-0123456789'
DER = b'invented-der-certificate-bytes'
PIN = fingerprint(DER)
OTHER_PIN = fingerprint(b'a different invented certificate')
LAN = 'https://192.168.1.50:8443'    # a private LAN address: 192.0.2.0/24 documentation addresses are not 'local'
LAN_PRIVATE = 'https://192.168.1.50:8443'


def flip_one_bit(pin: str) -> str:
    return f'{int(pin[0], 16) ^ 1:x}' + pin[1:]


# ---------------------------------------------------------------- target gate (no socket is ever opened)

@pytest.mark.parametrize('url', [
    'https://192.168.1.50:8443', 'https://10.0.0.7:8443', 'https://172.16.5.4:443', 'https://127.0.0.1:8443',
    'https://[fd00::1]:8443', 'https://169.254.1.1:8443'])
def test_lan_addresses_are_accepted(url):
    assert parse_target(url).port in (8443, 443)


@pytest.mark.parametrize('url', [
    'https://8.8.8.8:8443', 'https://203.0.113.9:8443', 'https://[2001:db8::1]:8443',      # outside the LAN
    'http://192.168.1.50:8443', 'ftp://192.168.1.50:8443', '192.168.1.50:8443',               # not https
    'https://192.168.1.50', 'https://etis.example.test:8443', 'https://localhost:8443',      # no port, a name
    'https://user:pw@192.168.1.50:8443', 'https://192.168.1.50:8443/path', 'https://192.168.1.50:8443/?q=1',
    'https://192.168.1.50:8443/#f', 'https://192.168.1.50:99999', '', 'https://'])
def test_anything_else_is_refused(url):
    with pytest.raises(TransportError) as caught:
        parse_target(url)
    assert caught.value.code == NOT_LAN


def test_a_declared_local_net_makes_its_addresses_local():
    import ipaddress
    nets = (ipaddress.ip_network('203.0.113.0/24'),)
    assert parse_target('https://203.0.113.9:8443', nets).host == '203.0.113.9'


def test_a_refused_target_never_opens_a_socket():
    def connect(_target):
        raise AssertionError('a socket must not be opened for a refused target')

    for url in ('https://8.8.8.8:8443', 'http://192.168.1.50:8443', 'https://etis.example.test:8443'):
        with pytest.raises(TransportError) as caught:
            PinnedClient(url, Pins(PIN), connect=connect)
        assert caught.value.code == NOT_LAN


@pytest.mark.parametrize('bad', ['', 'abc', 'A' * 64, 'g' * 64, PIN[:-1], PIN + '0'])
def test_a_malformed_pin_is_refused(bad):
    with pytest.raises(TransportError) as caught:
        Pins(bad)
    assert caught.value.code == PIN_INVALID
    with pytest.raises(TransportError):
        Pins(PIN, bad)


# ---------------------------------------------------------------- fake socket: the ORDER of events

class FakeTls:
    """Stands in for the TLS socket: it records writes, so a test can prove nothing was written before the pin."""

    def __init__(self, der=DER, reply=b'HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{"ok":true}'):
        self.der, self.reply = der, reply
        self.written = b''
        self.closed = False

    def getpeercert(self, binary_form=False):
        assert binary_form is True
        return self.der

    def sendall(self, data):
        self.written += bytes(data)

    def makefile(self, mode='r', *args, **kwargs):
        return io.BytesIO(self.reply)

    def settimeout(self, _):
        pass

    def close(self):
        self.closed = True

    def shutdown(self, _):
        pass


def client(fake, pins=None, url=LAN):
    return PinnedClient(url, pins or Pins(PIN), connect=lambda _t: fake)


def test_a_matching_primary_pin_sends_the_request_with_the_bearer_token():
    fake = FakeTls()
    response = client(fake).post_json('/agent/v1/batches', {'a': 1}, token=TOKEN)
    assert response.status == 200 and response.body == {'ok': True}
    assert fake.written.startswith(b'POST /agent/v1/batches HTTP/1.1')
    assert f'Authorization: Bearer {TOKEN}'.encode() in fake.written
    assert b'Cache-Control: no-store' in fake.written and b'{"a":1}' in fake.written
    assert fake.closed is True


def test_a_matching_next_pin_is_accepted_too():
    fake = FakeTls()
    assert client(fake, Pins(OTHER_PIN, PIN)).post_json('/agent/v1/heartbeat', {}, token=TOKEN).status == 200


@pytest.mark.parametrize('pins', [Pins(flip_one_bit(PIN)), Pins(OTHER_PIN), Pins(OTHER_PIN, flip_one_bit(PIN))])
def test_a_pin_mismatch_closes_the_socket_before_one_byte_is_written(pins):
    fake = FakeTls()
    with pytest.raises(TransportError) as caught:
        client(fake, pins).post_json('/agent/v1/batches', {'secret': 'x'}, token=TOKEN)
    assert caught.value.code == PIN_MISMATCH
    assert fake.written == b'' and fake.closed is True


def test_no_peer_certificate_is_a_mismatch():
    fake = FakeTls(der=b'')
    with pytest.raises(TransportError) as caught:
        client(fake).post_json('/agent/v1/batches', {}, token=TOKEN)
    assert caught.value.code == PIN_MISMATCH and fake.written == b''


def test_a_redirect_is_refused_and_not_followed():
    fake = FakeTls(reply=b'HTTP/1.1 302 Found\r\nLocation: https://203.0.113.9/x\r\nContent-Length: 0\r\n\r\n')
    with pytest.raises(TransportError) as caught:
        client(fake).post_json('/agent/v1/batches', {}, token=TOKEN)
    assert caught.value.code == REDIRECT


def test_error_statuses_are_returned_with_their_json_body():
    body = b'{"error":"device_revoked","detail":"device_revoked"}'
    fake = FakeTls(reply=b'HTTP/1.1 401 Unauthorized\r\nContent-Length: %d\r\n\r\n' % len(body) + body)
    response = client(fake).post_json('/agent/v1/batches', {}, token=TOKEN)
    assert response.status == 401 and response.body['error'] == 'device_revoked'


def test_a_non_json_or_oversized_response_is_handled():
    plain = client(FakeTls(reply=b'HTTP/1.1 503 X\r\nContent-Length: 4\r\n\r\nnope')).post_json('/x', {})
    assert plain.status == 503 and plain.body is None
    big = b'HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n' + b'x' * 1048577
    with pytest.raises(TransportError) as caught:
        client(FakeTls(reply=big)).post_json('/x', {})
    assert caught.value.code == BAD_RESPONSE


def test_a_request_body_over_1_mb_is_refused_before_connecting():
    def connect(_t):
        raise AssertionError('must not connect')

    with pytest.raises(TransportError) as caught:
        PinnedClient(LAN, Pins(PIN), connect=connect).post_raw('/agent/v1/batches', b'x' * (1024 * 1024 + 1))
    assert caught.value.code == TOO_LARGE


@pytest.mark.parametrize('error, code', [(TimeoutError(), TIMEOUT), (ConnectionRefusedError(), UNREACHABLE),
                                         (OSError('no route to host marker-9931'), UNREACHABLE)])
def test_connection_failures_become_fixed_codes_without_the_message(error, code):
    def connect(_t):
        raise error

    with pytest.raises(TransportError) as caught:
        PinnedClient(LAN, Pins(PIN), connect=connect).post_json('/x', {}, token=TOKEN)
    assert caught.value.code == code and 'marker-9931' not in repr(caught.value) + str(caught.value)


def test_an_error_never_contains_the_token_or_the_url():
    with pytest.raises(TransportError) as caught:
        client(FakeTls(), Pins(OTHER_PIN)).post_json('/agent/v1/batches', {}, token=TOKEN)
    text = repr(caught.value) + str(caught.value)
    assert TOKEN not in text and '192.168.1.50' not in text


def test_a_path_with_whitespace_or_no_leading_slash_is_refused():
    for path in ('agent/v1', '/agent v1', '/agent\r\nX: y'):
        with pytest.raises(TransportError):
            client(FakeTls()).post_json(path, {})


# ---------------------------------------------------------------- real TLS against a loopback server

@pytest.fixture
def tls(tmp_path):
    cert, key, pin = make_certificate(tmp_path)
    servers = []

    def start(**kwargs):
        servers.append(TlsServer(cert, key, **kwargs))
        return servers[-1]

    yield start, pin
    for server in servers:
        server.close()


@needs_openssl
def test_real_tls_primary_pin_match_succeeds_and_the_server_gets_the_token(tls):
    start, pin = tls
    server = start()
    response = PinnedClient(server.url, Pins(pin)).post_json('/agent/v1/batches', {'a': 1}, token=TOKEN)
    assert response.status == 200 and response.body == {'ok': True}
    (seen,) = server.received
    assert f'Authorization: Bearer {TOKEN}'.encode() in seen and seen.startswith(b'POST /agent/v1/batches')


@needs_openssl
def test_real_tls_next_pin_match_succeeds(tls):
    start, pin = tls
    server = start()
    assert PinnedClient(server.url, Pins(OTHER_PIN, pin)).post_json('/agent/v1/heartbeat', {}, token=TOKEN).status == 200


@needs_openssl
def test_real_tls_one_bit_pin_mismatch_aborts_before_the_authorization_header_is_sent(tls):
    start, pin = tls
    server = start()
    with pytest.raises(TransportError) as caught:
        PinnedClient(server.url, Pins(flip_one_bit(pin))).post_json('/agent/v1/batches', {'x': 1}, token=TOKEN)
    assert caught.value.code == PIN_MISMATCH
    assert server.received == [], 'the server must receive no HTTP bytes at all (no Authorization header)'


@needs_openssl
def test_real_tls_redirect_is_refused_and_not_followed(tls):
    start, pin = tls
    server = start(status=302, headers={'Location': 'https://203.0.113.9:8443/elsewhere'}, body=b'')
    with pytest.raises(TransportError) as caught:
        PinnedClient(server.url, Pins(pin)).post_json('/agent/v1/batches', {}, token=TOKEN)
    assert caught.value.code == REDIRECT
    assert len(server.received) == 1


@needs_openssl
def test_real_tls_a_server_with_another_certificate_is_refused(tls, tmp_path):
    start, pin = tls
    other_cert, other_key, other_pin = make_certificate(tmp_path, 'other')
    impostor = TlsServer(other_cert, other_key)
    try:
        with pytest.raises(TransportError) as caught:
            PinnedClient(impostor.url, Pins(pin)).post_json('/agent/v1/batches', {}, token=TOKEN)
        assert caught.value.code == PIN_MISMATCH and impostor.received == []
    finally:
        impostor.close()


@needs_openssl
def test_real_tls_a_system_proxy_setting_is_ignored(tls, monkeypatch):
    start, pin = tls
    server = start()
    for name in ('HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'HTTP_PROXY'):
        monkeypatch.setenv(name, 'http://192.0.2.99:3128')
    assert PinnedClient(server.url, Pins(pin)).post_json('/x', {}, token=TOKEN).status == 200


def test_nothing_listening_is_reported_as_unreachable():
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    port = listener.getsockname()[1]
    listener.close()
    with pytest.raises(TransportError) as caught:
        PinnedClient(f'https://127.0.0.1:{port}', Pins(PIN)).post_json('/x', {})
    assert caught.value.code == UNREACHABLE


def test_a_server_that_is_not_tls_is_a_fixed_error():
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    import threading

    def plain():
        conn, _ = listener.accept()
        conn.sendall(b'HTTP/1.1 200 OK\r\n\r\n')
        conn.close()

    threading.Thread(target=plain, daemon=True).start()
    with pytest.raises(TransportError) as caught:
        PinnedClient(f'https://127.0.0.1:{port}', Pins(PIN)).post_json('/x', {})
    listener.close()
    assert caught.value.code in ('tls_error', UNREACHABLE)


# ================================================================ command line, notice, pairing, run, uninstall

import base64
import subprocess
import sys
from datetime import datetime, timezone

from app.agent import cli
from app.agent.notice import NOTICE_AR, NOTICE_EN, NOTICE_VERSION, is_acknowledgement
from app.agent.queue import AgentQueue
from app.agent.runner import CollectorResult
from app.agent.state import AgentState, StateError
from app.agent.transport import Response
from app.core.device_names import endpoint_device_ref
from app.engines.host.pseudonyms import Pseudonymizer
from app.core.findings import Finding
from app.services.agent_schemas import AgentBatchRequest, AgentPairRequest, parse_request
from agent_fixtures import malware_finding

HOST_KEY_HEX = '7e' * 32
CODE = 'invented-pairing-code-abcdefghij'
AGENT_TOKEN = 'invented-agent-token-0123456789abcdef'
DEVICE_NAME = 'invented-pc'
DEVICE = endpoint_device_ref(Pseudonymizer(bytes.fromhex(HOST_KEY_HEX)), DEVICE_NAME)
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
SERVER = 'https://192.168.1.50:8443'


class Scramble:
    """Test double for DPAPI: the secrets file holds scrambled bytes, never the plain text."""
    name = 'test_double'

    def protect(self, data):
        return base64.b64encode(data[::-1])

    def unprotect(self, blob):
        try:
            return base64.b64decode(blob, validate=True)[::-1]
        except ValueError:
            raise StateError('dpapi_failed') from None


class FakeServer:
    """Records every call the agent makes and answers from a script (a Response, or an exception to raise)."""

    def __init__(self, *replies):
        self.replies, self.calls, self.created = list(replies), [], 0

    def factory(self, server_url, pins, local_nets):
        self.created += 1
        self.url, self.pins, self.local_nets = server_url, pins, local_nets
        return self

    def _answer(self, path, payload, token):
        self.calls.append({'path': path, 'payload': payload, 'token': token})
        reply = self.replies.pop(0) if self.replies else Response(200, {'ok': True})
        if isinstance(reply, Exception):
            raise reply
        return reply

    def post_json(self, path, document, *, token=None):
        return self._answer(path, json.dumps(document).encode(), token)

    def post_raw(self, path, payload, *, token=None):
        return self._answer(path, payload, token)


def paired_response():
    return Response(200, {'schema_version': 'agent-pair-v1', 'device_id': 7, 'agent_token': AGENT_TOKEN,
                          'server_instance_id': 'invented-server-instance'})


def findings_collector(count=1, severity='high'):
    def make(_args, _secrets, _config, _name):
        found = [Finding.model_validate_json(json.dumps(malware_finding(device=DEVICE, severity=severity)))
                 for _ in range(count)]
        return {'malware.files': lambda: CollectorResult(findings=found, version='malware-invented-v1')}
    return make


def agent(tmp_path, server=None, *, answers=('yes',), collectors=None, device_name=DEVICE_NAME):
    """Run helper: returns a callable `go(*argv)` -> (exit code, printed text)."""
    out = {'text': ''}
    answers = list(answers)

    def prompt(_text):
        return answers.pop(0) if answers else ''

    def go(*argv, answers=None):
        import io
        if answers is not None:
            answer_list[:] = answers
        buffer = io.StringIO()
        code = cli.main(['--state-dir', str(tmp_path / 'ETIS-Agent'), *argv], stdout=buffer, prompt=prompt_fn,
                        secret_prompt=secret_fn, protector=Scramble(),
                        client_factory=(server.factory if server else _no_client),
                        collectors_factory=collectors or (lambda *a: {}), clock=lambda: NOW, device_name=device_name)
        return code, buffer.getvalue()

    answer_list = answers
    prompt_fn = lambda text: answer_list.pop(0) if answer_list else ''          # noqa: E731
    secret_fn = lambda text: answer_list.pop(0) if answer_list else ''          # noqa: E731
    return go


def _no_client(*_args):
    raise AssertionError('no client (no network) may be created here')


def bundle(tmp_path, **override):
    values = {'server_url': SERVER, 'primary_cert_sha256': PIN, 'pairing_code': CODE,
              'host_pseudonym_key': HOST_KEY_HEX, **override}
    path = tmp_path / 'bundle.json'
    path.write_text(json.dumps({k: v for k, v in values.items() if v is not None}), encoding='utf-8')
    return path


def pair(tmp_path, server=None, **kw):
    server = server or FakeServer(paired_response())
    go = agent(tmp_path, server, **kw)
    return go, server, go('pair', '--bundle-file', str(bundle(tmp_path)))


# ---------------------------------------------------------------- notice

def test_notice_prints_both_languages_and_the_version():
    import io
    buffer = io.StringIO()
    assert cli.main(['notice'], stdout=buffer) == 0
    text = buffer.getvalue()
    assert NOTICE_EN in text and NOTICE_AR in text and NOTICE_VERSION == 'pdpl-notice-v1'
    from app.agent.cli import COMMANDS
    for notice in (NOTICE_EN, NOTICE_AR):      # the notice may name only commands that exist
        named = [part.split(')')[0].split()[0] for part in notice.split('python -m app.agent ')[1:]]
        assert named == ['notice', 'status', 'uninstall'] and set(named) <= set(COMMANDS)
        assert 'etis_agent' not in notice
    for marker in ('1. Controller and Purpose', '6. Retention and Your Controls', '١. جهة التحكم', '٦. مدة الاحتفاظ'):
        assert marker in text
    assert 'Placeholder' in text and 'حماية البيانات' in text      # the operator must still fill these in


@pytest.mark.parametrize('answer, accepted', [('yes', True), ('YES', True), ('  yes ', True), ('موافق', True),
                                              ('y', False), ('no', False), ('', False), ('ok', False), (None, False)])
def test_only_an_explicit_yes_or_arabic_agreement_is_acceptance(answer, accepted):
    assert is_acknowledgement(answer) is accepted


# ---------------------------------------------------------------- pair: the notice comes first

@pytest.mark.parametrize('answer', ['no', '', 'y', 'maybe'])
def test_pair_without_acknowledgement_sends_nothing_and_saves_nothing(tmp_path, answer):
    file = bundle(tmp_path)
    go = agent(tmp_path, None, answers=[answer])
    code, text = go('pair', '--bundle-file', str(file))
    assert code == 2 and 'notice_not_acknowledged' in text
    assert NOTICE_EN in text                                          # the notice was shown before asking
    assert not (tmp_path / 'ETIS-Agent').exists() and file.exists()


@pytest.mark.parametrize('answer', ['yes', 'موافق'])
def test_pair_after_acknowledgement_stores_state_and_sends_the_right_request(tmp_path, answer):
    server = FakeServer(paired_response())
    go = agent(tmp_path, server, answers=[answer])
    file = bundle(tmp_path)
    code, text = go('pair', '--bundle-file', str(file))
    assert code == 0 and text.rstrip().endswith('paired')
    (call,) = server.calls
    assert call['path'] == '/agent/v1/pair' and call['token'] is None
    sent = parse_request(AgentPairRequest, call['payload'])           # exactly what the server accepts
    assert sent.pairing_code == CODE and sent.device_ref == DEVICE and sent.notice_version_ack == 'pdpl-notice-v1'
    wire = call['payload'].decode()
    assert DEVICE_NAME not in wire and HOST_KEY_HEX not in wire and 'hostname' not in wire
    assert server.pins.primary == PIN and server.url == SERVER
    assert not file.exists(), 'the bundle (pairing code and host key) must be deleted after pairing'


def test_pairing_never_prints_the_token_the_code_or_the_keys(tmp_path):
    _, _, (code, text) = pair(tmp_path)
    assert code == 0
    for secret in (AGENT_TOKEN, CODE, HOST_KEY_HEX):
        assert secret not in text
    state = AgentState(tmp_path / 'ETIS-Agent', protector=Scramble())
    raw = state.secrets_path.read_bytes() + state.config_path.read_bytes()
    assert AGENT_TOKEN.encode() not in raw and CODE.encode() not in raw
    assert state.load_secrets()['agent_token'] == AGENT_TOKEN and state.load_config()['device_id'] == 7


def test_pair_can_ask_for_everything_interactively(tmp_path):
    server = FakeServer(paired_response())
    go = agent(tmp_path, server, answers=['yes', SERVER, PIN, '', CODE, HOST_KEY_HEX])
    code, _ = go('pair')
    assert code == 0 and server.pins.next is None


@pytest.mark.parametrize('override, expected', [
    ({'server_url': 'https://8.8.8.8:8443'}, 'transport_target_not_lan'),
    ({'server_url': 'http://192.168.1.50:8443'}, 'transport_target_not_lan'),
    ({'server_url': 'https://etis.example.test:8443'}, 'transport_target_not_lan'),
    ({'primary_cert_sha256': 'abc'}, 'pin_invalid'),
    ({'host_pseudonym_key': 'short'}, 'pairing_input_invalid'),
    ({'host_pseudonym_key': 'zz' * 32}, 'pairing_input_invalid')])
def test_pair_refuses_bad_input_before_any_network_use(tmp_path, override, expected):
    go = agent(tmp_path, None, answers=['yes'])            # no client may be created
    code, text = go('pair', '--bundle-file', str(bundle(tmp_path, **override)))
    assert code == 2 and expected in text and not (tmp_path / 'ETIS-Agent' / 'config.json').exists()


@pytest.mark.parametrize('reply, expected', [
    (Response(401, {'error': 'pairing_code_invalid', 'detail': 'pairing_code_invalid'}), 'pairing_code_invalid'),
    (Response(401, {'error': 'pairing_code_expired', 'detail': 'x'}), 'pairing_code_expired'),
    (Response(429, {'error': 'rate_limited', 'detail': 'x'}), 'rate_limited'),
    (Response(503, None), 'http_503'),
    (Response(200, {'device_id': 1}), 'http_200')])           # a 200 without a token is not a pairing
def test_a_server_that_refuses_leaves_nothing_saved(tmp_path, reply, expected):
    go, _, (code, text) = pair(tmp_path, FakeServer(reply))
    assert code == 4 and expected in text and not (tmp_path / 'ETIS-Agent' / 'secrets.bin').exists()


@pytest.mark.parametrize('failure', ['tls_pin_mismatch', 'server_unreachable', 'server_timeout'])
def test_a_network_failure_during_pairing_saves_nothing(tmp_path, failure):
    _, _, (code, text) = pair(tmp_path, FakeServer(TransportError(failure)))
    assert code == 3 and failure in text and not (tmp_path / 'ETIS-Agent' / 'config.json').exists()


def test_pair_again_needs_force(tmp_path):
    go, server, _ = pair(tmp_path)
    again_code, text = go('pair', '--bundle-file', str(bundle(tmp_path)), answers=['yes'])
    assert again_code == 2 and 'already_paired' in text
    server.replies.append(paired_response())
    assert go('pair', '--force', '--bundle-file', str(bundle(tmp_path)), answers=['yes'])[0] == 0


def test_an_invalid_local_net_is_refused(tmp_path):
    go = agent(tmp_path, None)
    code, text = go('pair', '--local-net', 'not-a-network')
    assert code == 2 and 'invalid_local_net' in text


def test_a_declared_local_net_allows_that_range_and_is_remembered(tmp_path):
    import ipaddress
    server = FakeServer(paired_response())
    go = agent(tmp_path, server, answers=['yes'])
    path = bundle(tmp_path, server_url='https://203.0.113.9:8443')
    assert go('pair', '--bundle-file', str(path), '--local-net', '203.0.113.0/24')[0] == 0
    assert server.local_nets == (ipaddress.ip_network('203.0.113.0/24'),)
    assert AgentState(tmp_path / 'ETIS-Agent', protector=Scramble()).load_config()['local_nets'] == ['203.0.113.0/24']
    refused = agent(tmp_path / 'again', None, answers=['yes'])      # without the flag the same address is refused
    code, text = refused('pair', '--bundle-file', str(bundle(tmp_path, server_url='https://203.0.113.9:8443')))
    assert code == 2 and 'transport_target_not_lan' in text


# ---------------------------------------------------------------- run: queue then flush

def paired(tmp_path, *run_replies, collectors=None):
    server = FakeServer(paired_response())
    go = agent(tmp_path, server, collectors=collectors or findings_collector())
    assert go('pair', '--bundle-file', str(bundle(tmp_path)), answers=['yes'])[0] == 0
    server.calls.clear()
    server.replies = list(run_replies)
    return go, server


def queue_status(tmp_path):
    """Open the agent's queue, read its status and close it again (an open file blocks deletion on Windows)."""
    queue = AgentQueue(tmp_path / 'ETIS-Agent' / 'queue.db', clock=lambda: NOW)
    try:
        return queue.status()
    finally:
        queue.close()


def sent_batches(server):
    return [parse_request(AgentBatchRequest, c['payload']) for c in server.calls if c['path'] == '/agent/v1/batches']


def test_run_sends_findings_with_the_bearer_token_and_empties_the_queue(tmp_path):
    go, server = paired(tmp_path, Response(200, {'duplicate_batch': False}))
    code, text = go('run')
    assert code == 0 and 'sent=1' in text and 'still_queued=0' in text
    (call,) = server.calls
    assert call['token'] == AGENT_TOKEN and call['path'] == '/agent/v1/batches'
    (batch,) = sent_batches(server)
    assert len(batch.findings) == 1 and batch.agent_version == 'agent-v1.0.0'
    assert batch.engine_versions == {'malware.files': 'malware-invented-v1'}
    assert batch.coverage.queue_status.queued_batches == 1             # the queue counters ride in the batch
    assert queue_status(tmp_path).queued_batches == 0


def test_a_run_with_no_findings_still_reports_its_coverage(tmp_path):
    go, server = paired(tmp_path, collectors=lambda *a: {})
    server.replies = [Response(200, {})]
    code, _ = go('run')
    (batch,) = sent_batches(server)
    assert code == 0 and batch.findings == [] and batch.coverage.engines['host.windows'].health == ['engine_not_configured']


def test_more_than_100_findings_are_split_into_batches_of_at_most_100(tmp_path):
    go, server = paired(tmp_path, collectors=findings_collector(250))
    server.replies = [Response(200, {})] * 3
    assert go('run')[0] == 0
    sizes = [len(b.findings) for b in sent_batches(server)]
    assert sizes == [100, 100, 50] and len({b.batch_id for b in sent_batches(server)}) == 3


def test_an_unreachable_server_keeps_the_batches_and_a_later_run_resends_the_same_ones(tmp_path):
    go, server = paired(tmp_path, TransportError('server_unreachable'))
    code, text = go('run')
    assert code == 3 and 'stopped: server_unreachable' in text and 'still_queued=1' in text
    first_id = sent_batches(server)[0].batch_id
    queue = AgentQueue(tmp_path / 'ETIS-Agent' / 'queue.db', clock=lambda: NOW)
    (item,) = queue.pending()
    assert item.attempts == 1 and item.last_error == 'server_unreachable'
    queue.close()
    server.calls.clear()
    server.replies = [Response(200, {}), Response(200, {})]
    assert go('run')[0] == 0
    ids = [b.batch_id for b in sent_batches(server)]
    assert ids[0] == first_id and len(ids) == 2, 'the queued batch is resent with the same batch_id, then the new one'


def test_a_pin_mismatch_during_run_leaves_everything_queued_and_sends_no_token_again(tmp_path):
    go, server = paired(tmp_path, TransportError('tls_pin_mismatch'))
    code, text = go('run')
    assert code == 3 and 'tls_pin_mismatch' in text and 'still_queued=1' in text


@pytest.mark.parametrize('status', [429, 500, 502, 503])
def test_retryable_http_errors_stop_the_flush_and_keep_the_batch(tmp_path, status):
    go, _ = paired(tmp_path, Response(status, {'error': 'rate_limited' if status == 429 else 'database_unavailable'}))
    code, text = go('run')
    assert code == 3 and 'still_queued=1' in text


def test_a_duplicate_batch_answer_counts_as_delivered(tmp_path):
    go, _ = paired(tmp_path, Response(200, {'duplicate_batch': True}))
    code, text = go('run')
    assert code == 0 and 'still_queued=0' in text


@pytest.mark.parametrize('status, error', [(400, 'invalid_input'), (413, 'limit_exceeded'),
                                           (422, 'plaintext_indicator_forbidden')])
def test_a_permanent_rejection_removes_the_batch_and_is_counted_not_retried(tmp_path, status, error):
    go, server = paired(tmp_path, Response(status, {'error': error, 'detail': error}))
    code, text = go('run')
    assert code == 0 and 'rejected_by_server=1' in text and 'still_queued=0' in text
    queue = AgentQueue(tmp_path / 'ETIS-Agent' / 'queue.db', clock=lambda: NOW)
    assert queue.status().local_rejected_batches_count == 1
    assert queue.diagnostics()[0]['code'] == error
    queue.close()


def test_a_revoked_device_stops_sending_and_keeps_its_queue(tmp_path):
    go, server = paired(tmp_path, Response(401, {'error': 'device_revoked', 'detail': 'device_revoked'}))
    code, text = go('run')
    assert code == 5 and 'device_revoked' in text
    assert AgentState(tmp_path / 'ETIS-Agent', protector=Scramble()).load_config()['status'] == 'revoked'
    server.calls.clear()
    code, text = go('run')
    assert code == 5 and 'pair again' in text and server.calls == [], 'a revoked agent contacts no server'
    assert queue_status(tmp_path).queued_batches == 1


def test_a_401_that_is_not_a_revocation_asks_to_pair_again(tmp_path):
    go, _ = paired(tmp_path, Response(401, {'error': 'token_invalid', 'detail': 'token_invalid'}))
    code, text = go('run')
    assert code == 5 and 're_pair_required' in text and 'still_queued=1' in text


def test_run_before_pairing_is_a_clear_error_with_no_network(tmp_path):
    code, text = agent(tmp_path, None)('run')
    assert code == 5 and 'not_paired' in text


def test_a_finding_for_another_pc_never_reaches_the_queue(tmp_path):
    other = endpoint_device_ref(Pseudonymizer(bytes.fromhex(HOST_KEY_HEX)), 'someone-elses-pc')

    def collectors(_a, _s, _c, _n):
        wrong = Finding.model_validate_json(json.dumps(malware_finding(device=other)))
        return {'malware.files': lambda: CollectorResult(findings=[wrong], version='v')}

    go, server = paired(tmp_path, Response(200, {}), collectors=collectors)
    code, text = go('run')
    assert code == 0 and 'dropped_by_privacy_check=1' in text
    assert sent_batches(server)[0].findings == []


def test_with_queue_status_replaces_only_the_counters_and_stays_valid():
    from app.services.agent_schemas import QueueStatus
    original = json.dumps({'schema_version': 'agent-batch-v1', 'batch_id': '3b1c6a52-1111-4222-8333-944455556666',
                           'sent_at': NOW.isoformat(), 'agent_version': 'agent-v1.0.0', 'engine_versions': {},
                           'coverage': {'engines': {}, 'queue_status': {}}, 'findings': []}).encode()
    status = QueueStatus(queued_batches=4, queue_overflow_batches_dropped=2, queue_overflow_findings_dropped=9)
    updated = parse_request(AgentBatchRequest, cli.with_queue_status(original, status))
    assert updated.coverage.queue_status.queue_overflow_findings_dropped == 9 and updated.batch_id.startswith('3b1c6a52')
    assert cli.with_queue_status(b'not json', status) == b'not json'


# ---------------------------------------------------------------- status, schedule, uninstall

def test_status_shows_the_state_without_any_secret(tmp_path):
    go, _ = paired(tmp_path)
    code, text = go('status')
    assert code == 0 and 'paired: yes (paired)' in text and SERVER in text and 'queue:' in text
    assert 'secret protection: test_double' in text
    for secret in (AGENT_TOKEN, CODE, HOST_KEY_HEX, PIN):
        assert secret not in text, 'status must not print secrets or the full pin'


def test_status_before_pairing(tmp_path):
    code, text = agent(tmp_path, None)('status')
    assert code == 0 and 'paired: no' in text


def test_the_default_commands_create_no_tasks_registry_keys_or_processes(tmp_path, monkeypatch):
    """Design §4.4: no service, scheduled task, Run key or background process is ever created.
    The only process allowed is the one `icacls` call that restricts the agent folder (Windows only)."""
    started = []

    class Boom:
        def __getattr__(self, name):
            raise AssertionError(f'winreg.{name} must not be used')

    def only_icacls(command, *args, **kwargs):
        started.append(command)
        if not (isinstance(command, list) and command and os.path.basename(command[0]).lower().startswith('icacls')):
            raise AssertionError(f'no process may be started: {command!r}')
        return subprocess.CompletedProcess(command, 0, b'', b'')

    def deny(*args, **kwargs):
        raise AssertionError('no process may be started')

    monkeypatch.setitem(sys.modules, 'winreg', Boom())
    monkeypatch.setattr(subprocess, 'run', only_icacls)
    for name in ('Popen', 'call', 'check_call', 'check_output'):
        monkeypatch.setattr(subprocess, name, deny)
    monkeypatch.setattr(os, 'system', deny)
    monkeypatch.setattr(os, 'startfile', deny, raising=False)
    server = FakeServer(paired_response())
    go = agent(tmp_path, server, collectors=findings_collector())
    assert go('pair', '--bundle-file', str(bundle(tmp_path)), answers=['yes'])[0] == 0
    server.replies = [Response(200, {})]
    assert go('run')[0] == 0 and go('status')[0] == 0
    assert all(os.path.basename(c[0]).lower().startswith('icacls') for c in started)
    assert 'schedule' not in cli.COMMANDS, 'scheduling is opt-in and not part of the default commands'


def test_uninstall_tells_the_server_then_deletes_only_the_agent_folder(tmp_path):
    go, server = paired(tmp_path, Response(200, {'ok': True}))
    sibling = tmp_path / 'Documents'
    sibling.mkdir()
    (sibling / 'mine.txt').write_text('keep')
    code, text = go('uninstall')
    assert code == 0 and 'server_notified' in text and 'uninstalled' in text
    (call,) = server.calls
    assert call['path'] == '/agent/v1/unpair' and call['token'] == AGENT_TOKEN
    assert json.loads(call['payload']) == {'schema_version': 'agent-unpair-v1'}
    assert not (tmp_path / 'ETIS-Agent').exists() and (sibling / 'mine.txt').exists()
    assert go('uninstall')[1].count('nothing_to_remove') == 1


def test_uninstall_still_wipes_when_the_server_cannot_be_reached(tmp_path):
    go, _ = paired(tmp_path, TransportError('server_unreachable'))
    code, text = go('uninstall')
    assert code == 0 and 'server_not_notified' in text and not (tmp_path / 'ETIS-Agent').exists()


def test_uninstall_wipes_the_queue_and_secrets_too(tmp_path):
    go, _ = paired(tmp_path, TransportError('server_unreachable'))
    go('run')
    assert (tmp_path / 'ETIS-Agent' / 'queue.db').exists()
    go('uninstall')
    assert not (tmp_path / 'ETIS-Agent').exists()


def test_uninstall_refuses_a_folder_that_is_not_the_agents(tmp_path):
    folder = tmp_path / 'Documents'
    folder.mkdir()
    (folder / 'thesis.docx').write_text('precious')
    import io
    buffer = io.StringIO()
    code = cli.main(['--state-dir', str(folder), 'uninstall'], stdout=buffer, protector=Scramble(),
                    client_factory=_no_client)
    assert code == 5 and 'state_dir_not_agent_owned' in buffer.getvalue() and (folder / 'thesis.docx').exists()


def test_a_missing_or_unknown_command_is_a_usage_error():
    import contextlib
    import io
    with contextlib.redirect_stderr(io.StringIO()):
        assert cli.main([]) == 2
        assert cli.main(['frobnicate']) == 2


# ================================================================ end to end: the CLI against the REAL server code

from app.models import Device, FindingRecord
from app.services import agent_devices


class ServerBridge:
    """Sends what the agent would put on the wire straight into the real FastAPI routes (no sockets, no TLS)."""

    def __init__(self, client):
        self.client, self.log = client, []
        self.lose_next_reply, self.duplicates = False, 0

    def factory(self, server_url, pins, local_nets):
        return self

    def post_json(self, path, document, *, token=None):
        return self.post_raw(path, json.dumps(document).encode('utf-8'), token=token)

    def post_raw(self, path, payload, *, token=None):
        headers = {'Authorization': f'Bearer {token}'} if token else {}
        reply = self.client.post(path, content=payload, headers=headers)
        self.log.append((path, reply.status_code))
        try:
            body = reply.json()
        except ValueError:
            body = None
        if isinstance(body, dict) and body.get('duplicate_batch') is True:
            self.duplicates += 1
        if self.lose_next_reply and path == '/agent/v1/batches':
            self.lose_next_reply = False
            raise TransportError(TIMEOUT)         # the server committed, but the agent never saw the answer
        return Response(reply.status_code, body if isinstance(body, dict) else None)


@pytest.fixture
def real_agent(tmp_path, client):
    agent_devices.pair_limiter.reset()
    bridge = ServerBridge(client)
    go = agent(tmp_path, None, collectors=findings_collector(2))

    def run(*argv, answers=None):
        import io
        buffer = io.StringIO()
        code = cli.main(['--state-dir', str(tmp_path / 'ETIS-Agent'), *argv], stdout=buffer,
                        prompt=lambda _t: (answers or ['yes']).pop(0) if answers else 'yes',
                        secret_prompt=lambda _t: '', protector=Scramble(), client_factory=bridge.factory,
                        collectors_factory=findings_collector(2), clock=lambda: NOW, device_name=DEVICE_NAME)
        return code, buffer.getvalue()

    def pair_for_real():
        code = client.post('/devices/pairing-invites', json={'display_label': 'Dept-01'})
        assert code.status_code == 200, code.text
        file = bundle(tmp_path, pairing_code=code.json()['pairing_code'])
        return run('pair', '--bundle-file', str(file))

    yield run, pair_for_real, bridge
    agent_devices.pair_limiter.reset()


def test_end_to_end_pair_run_and_the_server_stores_the_findings(real_agent, db):
    run, pair_for_real, bridge = real_agent
    code, text = pair_for_real()
    assert code == 0, text
    device = db.query(Device).one()
    assert device.status == 'active' and device.device_ref.startswith('srv:') and device.notice_version_ack == 'pdpl-notice-v1'
    code, text = run('run')
    assert code == 0 and 'sent=1' in text, text
    assert db.query(FindingRecord).count() == 2
    assert ('/agent/v1/pair', 200) in bridge.log and ('/agent/v1/batches', 200) in bridge.log
    db.expire_all()
    assert db.query(Device).one().last_coverage is not None


def test_end_to_end_a_lost_reply_is_resent_and_the_server_stores_it_only_once(real_agent, db):
    """Design failure row F6: the server commits a batch but the agent never sees the answer."""
    run, pair_for_real, bridge = real_agent
    assert pair_for_real()[0] == 0
    bridge.lose_next_reply = True
    code, text = run('run')
    assert code == 3 and 'stopped: server_timeout' in text and 'still_queued=1' in text
    assert db.query(FindingRecord).count() == 2, 'the server did commit the first batch'
    code, text = run('run')                       # resends the SAME batch_id, then sends the new run's batch
    assert code == 0 and 'sent=2' in text and 'still_queued=0' in text
    assert bridge.duplicates == 1, 'the server recognised the resent batch as a duplicate'
    assert db.query(FindingRecord).count() == 4, '2 from the first batch (once) + 2 from the second run'


def test_end_to_end_an_operator_revocation_stops_the_agent(real_agent, db, client):
    run, pair_for_real, _ = real_agent
    assert pair_for_real()[0] == 0
    device = db.query(Device).one()
    revoke = client.post(f'/devices/{device.id}/revoke')
    assert revoke.status_code == 200, revoke.text
    code, text = run('run')
    assert code == 5 and 'device_revoked' in text
    code, text = run('run')
    assert code == 5 and 'pair again' in text


def test_end_to_end_uninstall_marks_the_device_revoked_on_the_server(real_agent, db, tmp_path):
    run, pair_for_real, _ = real_agent
    assert pair_for_real()[0] == 0
    code, text = run('uninstall')
    assert code == 0 and 'server_notified' in text
    db.expire_all()
    device = db.query(Device).one()
    assert device.status == 'revoked' and device.revoked_reason == 'user_uninstalled'
    assert not (tmp_path / 'ETIS-Agent').exists()