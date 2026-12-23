"""Windows agent command line (design windows-agent-lan-v1 §4.1, §4.4, §4.6, §7.4, §10 step 7).

    python -m app.agent notice
    python -m app.agent pair   [--bundle-file F] [--local-net CIDR] [--force]
    python -m app.agent run    [--scan-path DIR] [--dns-evtx FILE] [--firewall-log FILE] [--sysmon-evtx FILE]
                            [--host-evtx FILE]
    python -m app.agent status
    python -m app.agent uninstall

(Run from the `backend` folder, or with `PYTHONPATH` set to it. The design calls the package `etis_agent`.)

What it never does: ask for administrator rights, install a service, create a scheduled task, write to the
registry, start in the background, or send anything before the user accepted the notice and the server's
certificate pin matched. `run` only reads files the current user can read.

Exit codes: 0 done, 2 usage or notice not accepted, 3 network or TLS problem (batches stay queued),
4 the server refused, 5 local state problem or revoked device.
"""
from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from app.agent.notice import NOTICE_VERSION, is_acknowledgement, notice_text
from app.agent.queue import AgentQueue
from app.agent.runner import AgentRunner, host_collector, malware_collector, network_collector
from app.agent.state import AgentState, StateError, default_state_dir, new_key_hex
from app.agent.transport import PinnedClient, Pins, TransportError, parse_target
from app.core.device_names import endpoint_device_ref, this_pc_name
from app.engines.host.pseudonyms import Pseudonymizer
from app.services.agent_schemas import AgentRequestError, MAX_BODY_BYTES, MAX_FINDINGS

AGENT_VERSION = 'agent-v1.0.0'
EXIT_OK, EXIT_USAGE, EXIT_NETWORK, EXIT_REJECTED, EXIT_STATE = 0, 2, 3, 4, 5
PERMANENT = (400, 413, 422)


class Context:
    """Everything the commands need; tests replace the pieces that touch the outside world."""

    def __init__(self, state, say, prompt, secret_prompt, client_factory, collectors_factory, clock, device_name):
        self.state, self.say, self.prompt, self.secret_prompt = state, say, prompt, secret_prompt
        self.client_factory, self.collectors_factory = client_factory, collectors_factory
        self.clock, self.device_name = clock, device_name


# ---------------------------------------------------------------- helpers

def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _nets(values) -> tuple:
    nets = []
    for value in values or ():
        try:
            nets.append(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise ValueError('invalid_local_net') from None
    return tuple(nets)


def _default_client(server_url: str, pins: Pins, local_nets: tuple):
    return PinnedClient(server_url, pins, local_nets=local_nets)


def _error_code(response) -> str:
    code = (response.body or {}).get('error') if response.body else None
    return code if isinstance(code, str) and 0 < len(code) <= 100 and code.replace('_', '').isalnum() else f'http_{response.status}'


def _read_bundle(path: str) -> dict:
    try:
        data = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise ValueError('bundle_unreadable') from None
    if not isinstance(data, dict):
        raise ValueError('bundle_unreadable')
    allowed = ('server_url', 'primary_cert_sha256', 'next_cert_sha256', 'pairing_code', 'host_pseudonym_key')
    return {key: data[key] for key in allowed if isinstance(data.get(key), str) and data[key]}


# ---------------------------------------------------------------- notice

def cmd_notice(args, ctx: Context) -> int:
    ctx.say(notice_text())
    return EXIT_OK


# ---------------------------------------------------------------- pair

def cmd_pair(args, ctx: Context) -> int:
    state = ctx.state
    if state.is_paired() and not args.force:
        ctx.say('already_paired (use --force to pair again)')
        return EXIT_USAGE
    try:
        local_nets = _nets(args.local_net)
        bundle = _read_bundle(args.bundle_file) if args.bundle_file else {}
    except ValueError as exc:
        ctx.say(str(exc))
        return EXIT_USAGE

    # The notice comes first. Nothing is sent, and no secret is asked for, until it is accepted.
    ctx.say(notice_text())
    if not is_acknowledgement(ctx.prompt('Type "yes" or "موافق" to accept this notice and continue: ')):
        ctx.say('notice_not_acknowledged: nothing was sent and nothing was saved.')
        return EXIT_USAGE

    server_url = bundle.get('server_url') or ctx.prompt('Server address (https://<LAN IP>:<port>): ').strip()
    primary = bundle.get('primary_cert_sha256') or ctx.prompt('Server certificate pin (64 hex): ').strip().lower()
    if args.bundle_file:
        next_pin = bundle.get('next_cert_sha256')
    else:
        next_pin = ctx.prompt('Next certificate pin (64 hex, optional, Enter to skip): ').strip().lower() or None
    code = bundle.get('pairing_code') or ctx.secret_prompt('Pairing code: ').strip()
    host_key = (bundle.get('host_pseudonym_key') or ctx.secret_prompt('Host pseudonym key (64 hex): ')).strip().lower()
    try:
        pins = Pins(primary.lower(), next_pin.lower() if next_pin else None)
        parse_target(server_url, local_nets)
        host_bytes = bytes.fromhex(host_key) if len(host_key) == 64 else b''
        if len(host_bytes) != 32 or not code:
            raise ValueError('pairing_input_invalid')
        device_ref = endpoint_device_ref(Pseudonymizer(host_bytes), ctx.device_name or this_pc_name())
        if device_ref is None:
            raise ValueError('device_name_missing')
        client = ctx.client_factory(server_url, pins, local_nets)
    except TransportError as exc:
        ctx.say(exc.code)
        return EXIT_USAGE
    except ValueError as exc:
        ctx.say(str(exc) if str(exc) in ('pairing_input_invalid', 'device_name_missing') else 'pairing_input_invalid')
        return EXIT_USAGE

    instance_id = str(uuid.uuid4())
    try:
        response = client.post_json('/agent/v1/pair', {
            'schema_version': 'agent-pair-v1', 'pairing_code': code, 'device_ref': device_ref,
            'agent_instance_id': instance_id, 'agent_version': AGENT_VERSION, 'notice_version_ack': NOTICE_VERSION})
    except TransportError as exc:
        ctx.say(exc.code)
        return EXIT_NETWORK
    body = response.body or {}
    if response.status != 200 or not isinstance(body.get('agent_token'), str) or not body['agent_token'] \
            or not isinstance(body.get('device_id'), int) or isinstance(body.get('device_id'), bool):
        ctx.say(f'pairing_refused: {_error_code(response)}')
        return EXIT_REJECTED
    try:
        state.save_secrets(agent_token=body['agent_token'], host_key=host_key, malware_key=new_key_hex())
        state.save_config({
            'status': 'paired', 'server_url': server_url, 'primary_cert_sha256': pins.primary,
            'next_cert_sha256': pins.next, 'device_id': body['device_id'],
            'server_instance_id': body.get('server_instance_id') if isinstance(body.get('server_instance_id'), str)
            else None, 'agent_instance_id': instance_id, 'notice_version_ack': NOTICE_VERSION,
            'paired_at': _iso(ctx.clock()), 'local_nets': [str(net) for net in local_nets]})
    except StateError as exc:
        ctx.say(exc.code)
        return EXIT_STATE
    if args.bundle_file:
        try:
            Path(args.bundle_file).unlink()          # the bundle held the pairing code and the host key
        except OSError:
            ctx.say('bundle_file_not_deleted: delete it yourself')
    ctx.say('paired')
    return EXIT_OK


# ---------------------------------------------------------------- run

def build_batches(result, now: datetime) -> list[bytes]:
    """Serialised `agent-batch-v1` bodies: at most 100 Findings and 512 KB each. Always at least one, so a run
    with no Findings still reports its coverage."""
    findings = [json.loads(f.model_dump_json()) for f in result.findings]
    coverage = json.loads(result.coverage.model_dump_json())

    def body(chunk: list) -> bytes:
        return json.dumps({
            'schema_version': 'agent-batch-v1', 'batch_id': str(uuid.uuid4()), 'sent_at': _iso(now),
            'agent_version': AGENT_VERSION, 'engine_versions': result.engine_versions, 'coverage': coverage,
            'findings': chunk}, separators=(',', ':')).encode('utf-8')

    def split(chunk: list) -> list[bytes]:
        raw = body(chunk)
        if len(raw) <= MAX_BODY_BYTES or len(chunk) <= 1:
            return [raw]
        middle = len(chunk) // 2
        return split(chunk[:middle]) + split(chunk[middle:])

    chunks = [findings[i:i + MAX_FINDINGS] for i in range(0, len(findings), MAX_FINDINGS)] or [[]]
    return [raw for chunk in chunks for raw in split(chunk)]


def with_queue_status(payload: bytes, status) -> bytes:
    """The queued body with the CURRENT queue counters in `coverage.queue_status` (design §4.3 point 3)."""
    try:
        document = json.loads(payload)
        document['coverage']['queue_status'] = json.loads(status.model_dump_json())
        updated = json.dumps(document, separators=(',', ':')).encode('utf-8')
    except (ValueError, KeyError, TypeError):
        return payload
    return updated if len(updated) <= MAX_BODY_BYTES else payload


def flush(queue: AgentQueue, client, state: AgentState, say) -> dict:
    """Send queued batches oldest first. Stops at the first problem that a retry could fix."""
    summary = {'sent': 0, 'rejected': 0, 'stopped': None}
    token = state.load_secrets()['agent_token']
    for item in queue.pending():
        payload = with_queue_status(item.payload, queue.status())
        try:
            response = client.post_raw('/agent/v1/batches', payload, token=token)
        except TransportError as exc:
            queue.record_failure(item.batch_id, exc.code)
            summary['stopped'] = exc.code
            break
        code = _error_code(response) if response.status != 200 else None
        if response.status == 200:
            queue.acknowledge(item.batch_id)         # also for `duplicate_batch: true` (design §4.3 point 4)
            summary['sent'] += 1
        elif response.status == 401 and code == 'device_revoked':
            state.mark_revoked()
            summary['stopped'] = 'device_revoked'
            break
        elif response.status in PERMANENT:
            queue.reject(item.batch_id, code)
            summary['rejected'] += 1
        else:
            queue.record_failure(item.batch_id, code if response.status != 401 else 'token_invalid')
            summary['stopped'] = 're_pair_required' if response.status == 401 else code
            break
    return summary


def default_collectors(args, secrets: dict, config: dict, device_name) -> dict:
    """Real engines from the local files. A part whose data files are missing is reported in the coverage."""
    collectors = {}
    nets = _nets(config.get('local_nets'))
    if args.host_evtx:
        from app.engines.host.engine import load_engine as load_host
        collectors['host.windows'] = host_collector(
            engine=load_host(), pseudonymizer=Pseudonymizer(bytes.fromhex(secrets['host_pseudonym_key'])),
            evtx=[Path(p) for p in args.host_evtx], local_nets=nets)
    if args.scan_path:
        from app.engines.malware.engine import load_engine
        from app.engines.malware.paths import PathContext, PathPseudonymizer
        context = PathContext.from_system()
        collectors['malware.files'] = malware_collector(
            [Path(p) for p in args.scan_path], engine=load_engine(), recursive=args.recursive, path_context=context,
            pseudonymizer=PathPseudonymizer(bytes.fromhex(secrets['malware_pseudonym_key']), context))
    if args.dns_evtx or args.firewall_log or args.sysmon_evtx:
        from app.engines.network_windows.engine import load_engine as load_network
        collectors['network.windows'] = network_collector(
            engine=load_network(url_scorer=None), pseudonymizer=Pseudonymizer(bytes.fromhex(secrets['host_pseudonym_key'])),
            dns_evtx=[Path(p) for p in args.dns_evtx or ()], firewall_logs=[Path(p) for p in args.firewall_log or ()],
            sysmon_evtx=[Path(p) for p in args.sysmon_evtx or ()], device_name=device_name, local_nets=nets)
    return collectors


def cmd_run(args, ctx: Context) -> int:
    state = ctx.state
    try:
        config, secrets = state.load_config(), state.load_secrets()
    except StateError as exc:
        ctx.say(exc.code)
        return EXIT_STATE
    if config['status'] == 'revoked':
        ctx.say('device_revoked: pair again with a new invitation')
        return EXIT_STATE
    try:
        pins = Pins(config['primary_cert_sha256'], config.get('next_cert_sha256'))
        nets = _nets(config.get('local_nets'))
        client = ctx.client_factory(config['server_url'], pins, nets)
    except (TransportError, ValueError, KeyError) as exc:
        ctx.say(getattr(exc, 'code', 'local_state_corrupt'))
        return EXIT_STATE

    collectors = ctx.collectors_factory(args, secrets, config, ctx.device_name)
    result = AgentRunner(bytes.fromhex(secrets['host_pseudonym_key']), collectors, device_name=ctx.device_name).run()
    queue = AgentQueue(state.queue_path, clock=ctx.clock)
    try:
        if queue.recovered_from_corruption:
            ctx.say('local_state_corrupt: the old queue file was set aside and a new one started')
        stored = refused = 0
        for raw in build_batches(result, ctx.clock()):
            try:
                queue.enqueue(raw)
                stored += 1
            except AgentRequestError as exc:
                refused += 1
                ctx.say(f'batch_refused_locally: {exc.code}')
        ctx.say(f'findings={len(result.findings)} dropped_by_privacy_check={sum(sum(v.values()) for v in result.dropped.values())}'
                f' batches_queued={stored} batches_refused={refused}')
        summary = flush(queue, client, state, ctx.say)
        left = queue.status()
        ctx.say(f'sent={summary["sent"]} rejected_by_server={summary["rejected"]} still_queued={left.queued_batches}'
                f' overflow_dropped_batches={left.queue_overflow_batches_dropped}')
        if summary['stopped']:
            ctx.say(f'stopped: {summary["stopped"]}')
            return EXIT_STATE if summary['stopped'] in ('device_revoked', 're_pair_required') else EXIT_NETWORK
        return EXIT_OK
    except StateError as exc:
        ctx.say(exc.code)
        return EXIT_STATE
    finally:
        queue.close()


# ---------------------------------------------------------------- status

def cmd_status(args, ctx: Context) -> int:
    state = ctx.state
    try:
        config = state.load_config()
    except StateError as exc:
        ctx.say(f'paired: no ({exc.code})')
        return EXIT_OK if exc.code == 'not_paired' else EXIT_STATE
    ctx.say(f'paired: yes ({config["status"]})')
    ctx.say(f'server: {config["server_url"]}')
    ctx.say(f'certificate pin: {config["primary_cert_sha256"][:16]}... next pin: {"set" if config.get("next_cert_sha256") else "none"}')
    ctx.say(f'device id: {config.get("device_id")}   notice accepted: {config.get("notice_version_ack")}')
    ctx.say(f'secret protection: {state.protector.name}')
    if state.queue_path.exists():
        queue = AgentQueue(state.queue_path, clock=ctx.clock)
        try:
            status = queue.status()
            ctx.say(f'queue: {status.queued_batches} batches, {status.queued_findings} findings; overflow dropped '
                    f'{status.queue_overflow_batches_dropped} batches / {status.queue_overflow_findings_dropped} findings; '
                    f'expired findings {status.queue_expired_findings_count}; rejected batches {status.local_rejected_batches_count}')
            for code in queue.health:
                ctx.say(f'health: {code}')
        finally:
            queue.close()
    else:
        ctx.say('queue: empty')
    return EXIT_OK


# ---------------------------------------------------------------- uninstall

def cmd_uninstall(args, ctx: Context) -> int:
    state = ctx.state
    try:
        config, secrets = state.load_config(), state.load_secrets()
        if config['status'] == 'paired':
            client = ctx.client_factory(config['server_url'], Pins(config['primary_cert_sha256'],
                                                                   config.get('next_cert_sha256')), _nets(config.get('local_nets')))
            response = client.post_json('/agent/v1/unpair', {'schema_version': 'agent-unpair-v1'},
                                        token=secrets['agent_token'])
            ctx.say('server_notified' if response.status == 200 else f'server_not_notified: {_error_code(response)}')
    except (StateError, TransportError, ValueError, KeyError):
        ctx.say('server_not_notified: uninstalling locally anyway')
    try:
        removed = state.wipe()
    except StateError as exc:
        ctx.say(exc.code)
        return EXIT_STATE
    ctx.say('uninstalled: the agent folder was deleted' if removed else 'nothing_to_remove')
    ctx.say('this agent never created a service, scheduled task or registry entry, so none had to be removed')
    return EXIT_OK


# ---------------------------------------------------------------- entry point

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog='python -m app.agent', description='ETIS Windows agent (standard user, LAN only)')
    parser.add_argument('--state-dir', help='agent folder (must be named ETIS-Agent); default %%LOCALAPPDATA%%\\ETIS-Agent')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('notice', help='show the employee privacy notice')
    pair = sub.add_parser('pair', help='pair with the ETIS LAN server (shows the notice first)')
    pair.add_argument('--bundle-file', help='pairing bundle JSON; deleted after pairing')
    pair.add_argument('--local-net', action='append', default=[], help='extra LAN range (CIDR), repeatable')
    pair.add_argument('--force', action='store_true', help='pair again even if already paired')
    run = sub.add_parser('run', help='run the engines on this PC and send Findings')
    run.add_argument('--scan-path', action='append', default=[], help='folder to scan for executables')
    run.add_argument('--recursive', action='store_true')
    run.add_argument('--dns-evtx', action='append', default=[])
    run.add_argument('--firewall-log', action='append', default=[])
    run.add_argument('--sysmon-evtx', action='append', default=[])
    run.add_argument('--host-evtx', action='append', default=[], help='exported Windows event log (.evtx) for the host engine')
    sub.add_parser('status', help='show the pairing and queue state (no secrets)')
    sub.add_parser('uninstall', help='tell the server (if reachable) and delete the agent folder')
    return parser


COMMANDS = {'notice': cmd_notice, 'pair': cmd_pair, 'run': cmd_run, 'status': cmd_status, 'uninstall': cmd_uninstall}


def main(argv=None, *, stdout=None, prompt=None, secret_prompt=None, protector=None, client_factory=None,
         collectors_factory=None, clock=None, device_name=None, environ=None) -> int:
    out = stdout or sys.stdout
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return EXIT_USAGE if exc.code else EXIT_OK
    if environ is None:
        import os
        environ = os.environ
    directory = Path(args.state_dir) if args.state_dir else default_state_dir(environ)
    ctx = Context(
        state=AgentState(directory, protector=protector),
        say=lambda text: print(text, file=out),
        prompt=prompt or input,
        secret_prompt=secret_prompt or getpass.getpass,
        client_factory=client_factory or _default_client,
        collectors_factory=collectors_factory or default_collectors,
        clock=clock or (lambda: datetime.now(timezone.utc)),
        device_name=device_name)
    return COMMANDS[args.command](args, ctx)