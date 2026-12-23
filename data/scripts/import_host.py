"""Import Windows event logs the owner exported into host.windows (design host-engine-v1 §1.2, §6, §7).

    python data/scripts/import_host.py --evtx C:\\exports\\Security.evtx C:\\exports\\System.evtx
        [--local-net 192.168.1.0/24]

Export the logs yourself, for example with Event Viewer (Save All Events As) or, from an
administrator prompt, `wevtutil epl Security C:\\exports\\Security.evtx`. Files are read in place
and never copied; the live event log is never read. The engine runs only the shipped rules, and
only when their manifest verifies. If the pinned Sigma package is not installed, the native rules
still run and the report says `sigma_backend_unavailable`.

Names become keyed references (ETIS_HOST_PSEUDONYM_KEY, created by scripts/initialize.py in the
ignored .env). Findings go through the core record_findings path, together with one host_imports
row that holds counts, digests and coverage only. Every other event is dropped with the import.

Read-only: it changes no audit or log setting and makes no network call. When run as a script,
socket connections are blocked in this process.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'backend'))

from app.core.device_names import load_host_key_optional  # noqa: E402
from app.engines.host import engine as host_engine  # noqa: E402
from app.engines.host.coverage import KNOWN_CHANNELS  # noqa: E402
from app.engines.host.pseudonyms import Pseudonymizer, parse_local_nets  # noqa: E402
from app.engines.host.reader import HostInputError, read_files  # noqa: E402
from app.engines.registry import Observation  # noqa: E402

EXIT_OK, EXIT_REFUSED, EXIT_UNAVAILABLE = 0, 2, 3
WARNING = ('Note: exported Windows event logs are personal data (accounts, logons, commands). Keep them private '
           'and never share them. ETIS stores only counts, digests, keyed references and hashed indicators.')


def block_network() -> None:
    """Process-wide: no socket may connect while the command runs."""
    import socket

    def blocked(*args, **kwargs):
        raise OSError('network_blocked_in_import_host')
    for name in ('connect', 'connect_ex', 'sendto'):
        setattr(socket.socket, name, blocked)
    socket.create_connection = blocked
    socket.getaddrinfo = blocked


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--evtx', nargs='+', action='extend', required=True, metavar='FILE')
    parser.add_argument('--local-net', action='append', default=[])
    return parser.parse_args(argv)


def _naive(value: str | datetime | None):
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace('Z', '+00:00'))
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def _event_counts(counts) -> dict:
    """Events per known channel and id. Other channels are only totalled: their names can reveal software."""
    out = {f'{channel}:{event_id}': n for (channel, event_id), n in counts.items() if channel in KNOWN_CHANNELS}
    other = sum(n for (channel, _), n in counts.items() if channel not in KNOWN_CHANNELS)
    return {**dict(sorted(out.items())), **({'other': other} if other else {})}


def run_import(args, *, db, engine, pseudonymizer, out, local_nets=()) -> dict:
    from app.models import HostImport
    from app.services.findings import record_findings

    started = datetime.now(timezone.utc)
    result = read_files(args.evtx)
    row = HostImport(started_at=_naive(started), engine_version=engine.version,
                     manifest_sha256=engine.shipped.sha256, files=[], counts={}, coverage={}, findings_by_kind={})
    db.add(row)
    db.flush()
    try:
        outcome = engine.process(Observation(
            kind=host_engine.OBSERVATION_KIND, source_ref=f'{host_engine.SOURCE_PREFIX}{row.id}', observed_at=started,
            data={'read': result, 'pseudonymizer': pseudonymizer, 'local_nets': local_nets}))
        record_findings(db, outcome.findings)
        span = outcome.coverage['span'] or {}
        row.finished_at = _naive(datetime.now(timezone.utc))
        row.span_first, row.span_last = _naive(span.get('first')), _naive(span.get('last'))
        row.files = [{'sha256': f.sha256, 'size': f.size, 'events': f.events} for f in result.files]
        row.counts = {'events': _event_counts(result.counts), 'alerts': outcome.alerts}
        row.coverage = outcome.coverage
        row.findings_by_kind = dict(sorted(Counter(f.kind for f in outcome.findings).items()))
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        result.records.clear()   # nothing below keeps an event (§7)
    states, reasons = row.coverage['detections'], row.coverage['reasons']
    report = {'host_import_id': row.id, 'engine_version': engine.version, 'health': engine.health()['reasons'],
              'findings_by_kind': row.findings_by_kind, 'events': row.counts['events'],
              'not_visible': sorted(r for r, state in states.items() if state == 'not_visible'),
              'no_events_seen': sorted(r for r, state in states.items() if state == 'partial'
                                       and reasons.get(r) != 'startup_events_only'),
              'startup_events_only': sorted(r for r, reason in reasons.items() if reason == 'startup_events_only')}
    print(json.dumps(report, indent=2), file=out)
    print(WARNING, file=out)
    return report


def main(argv=None, *, session_factory=None, engine=None, target_registry=None, out=None, env_file=None) -> int:
    args = parse_args(argv)
    out = out or sys.stdout
    key = load_host_key_optional(env_file)
    if key is None:
        print('refused: host_pseudonym_key_missing (run scripts/initialize.py to create it in the ignored .env)',
              file=sys.stderr)
        return EXIT_REFUSED
    try:
        local_nets = parse_local_nets(args.local_net)
    except ValueError as exc:   # fixed code: invalid_local_net
        print(f'refused: {exc}', file=sys.stderr)
        return EXIT_REFUSED
    engine = engine if engine is not None else host_engine.load_engine()
    if target_registry is None:
        from app.engines.registry import registry as target_registry
    if host_engine.ENGINE_NAME in target_registry.names():
        if target_registry.get(host_engine.ENGINE_NAME) is not engine:
            print('refused: engine_already_registered', file=sys.stderr)
            return EXIT_REFUSED
    elif host_engine.register(target_registry, engine) is None:
        print('unavailable: ' + json.dumps(engine.health()), file=sys.stderr)
        return EXIT_UNAVAILABLE
    if session_factory is None:
        from app.core.database import SessionLocal as session_factory
    try:
        with session_factory() as db:
            run_import(args, db=db, engine=engine, pseudonymizer=Pseudonymizer(key), out=out, local_nets=local_nets)
    except HostInputError as exc:
        print(f'refused: {exc}', file=sys.stderr)
        return EXIT_REFUSED
    return EXIT_OK


if __name__ == '__main__':
    block_network()
    sys.exit(main())
