"""Windows agent local runner (design windows-agent-lan-v1 §1, §10 step 5).

Runs the agent engines on this PC as a standard user and returns what the next steps need:
findings, engine versions and a coverage report. It does not talk to the network, does not use the
database and never asks for administrator rights.

How it works:

- Each engine is run by a *collector*: a function that takes no arguments and returns a
  `CollectorResult`. `malware_collector` and `network_collector` below build real ones from the
  existing engines. Tests pass invented collectors.
- A collector that raises `PermissionError`, `FileNotFoundError` or any other error does not stop
  the run. The engine is recorded as not visible or failed in the coverage report, never as
  "0 findings". Only fixed reason codes are kept: no message, path, name or value is logged or stored.
- Every finding gets this PC's endpoint device ref when it has none, then goes through the same
  privacy check the server applies (`agent_privacy.check_finding`) plus a check that the finding
  names *this* PC. A finding that fails is dropped and counted, so one bad finding cannot get a whole
  batch refused by the server.

An engine without a collector (no log or folder was given for it) is reported as `engine_not_configured`.
"""
from __future__ import annotations

import json
import logging
import os
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable, Mapping

from app.core.device_names import attach_device_ref, endpoint_device_ref, this_pc_name
from app.core.findings import Finding
from app.engines.host.pseudonyms import Pseudonymizer
from app.services.agent_privacy import check_finding, finding_device_ref
from app.services.agent_schemas import AGENT_ENGINES, AgentCoverage, AgentRequestError

log = logging.getLogger('etis.agent.runner')

# Fixed codes written into `coverage.engines[...].health`. They match agent_schemas.Code.
HEALTH_NOT_CONFIGURED = 'engine_not_configured'
HEALTH_NOT_VISIBLE = 'source_not_visible'
HEALTH_ABSENT = 'source_absent'
HEALTH_ENGINE_ERROR = 'engine_error'
HEALTH_DROPPED = 'findings_dropped_privacy_check'
HEALTH_INDICATOR_STORE = 'indicator_store_unavailable'
N3_RULE = 'N3'

SOURCE_READ = 'read'
SOURCE_UNREADABLE = 'unreadable_or_absent'
SOURCE_NOT_CONFIGURED = 'not_configured'


@dataclass
class CollectorResult:
    """What one collector hands back. Everything is already free of raw names, paths and values."""
    findings: list = field(default_factory=list)
    version: str | None = None
    sources: dict = field(default_factory=dict)        # key -> {'status', 'records', 'hours'}
    detections: dict = field(default_factory=dict)     # detection id -> visible/partial/not_visible/...
    health: list = field(default_factory=list)         # fixed codes


Collector = Callable[[], CollectorResult]


@dataclass
class RunResult:
    findings: list[Finding]
    engine_versions: dict
    coverage: AgentCoverage
    dropped: dict                                       # engine -> {reason code: count}; stays on this PC


def source_status(path, *, records: int = 0) -> dict:
    """`read` when the file can be opened for reading by this user, else `unreadable_or_absent`.

    Opens read-only with shared access and reads one byte. It never changes permissions.
    """
    try:
        with open(os.fspath(path), 'rb') as handle:
            handle.read(1)
    except OSError:
        return {'status': SOURCE_UNREADABLE, 'records': 0}
    return {'status': SOURCE_READ, 'records': records}


class AgentRunner:
    """Run the configured collectors once and return findings plus honest coverage."""

    def __init__(self, host_key: bytes | None, collectors: Mapping[str, Collector], *,
                 device_name: str | None = None):
        unknown = set(collectors) - set(AGENT_ENGINES)
        if unknown:
            raise ValueError('unknown_engine')
        self._host_key = host_key
        self._collectors = dict(collectors)
        self._device_name = device_name
        self._expected = None
        if host_key:
            raw = device_name if device_name is not None else this_pc_name()
            self._expected = endpoint_device_ref(Pseudonymizer(host_key), raw)

    def __repr__(self) -> str:
        return f'AgentRunner(engines={sorted(self._collectors)})'

    def run(self) -> RunResult:
        findings: list[Finding] = []
        versions: dict = {}
        coverage: dict = {}
        dropped: dict = {}
        for engine in AGENT_ENGINES:
            collector = self._collectors.get(engine)
            if collector is None:
                coverage[engine] = {'sources': {}, 'detections': {}, 'health': [HEALTH_NOT_CONFIGURED]}
                continue
            result, failure = self._collect(collector)
            health = list(result.health)
            if failure:
                health.append(failure)
            kept, drops = self._sanitise(engine, result.findings)
            if drops:
                dropped[engine] = drops
                health.append(HEALTH_DROPPED)
            if result.version:
                versions[engine] = result.version
            findings.extend(kept)
            coverage[engine] = {'sources': dict(result.sources), 'detections': dict(result.detections),
                                'health': sorted(set(health))}
        return RunResult(findings=findings, engine_versions=versions, coverage=_coverage_model(coverage),
                         dropped=dropped)

    # ------------------------------------------------------------ internals

    @staticmethod
    def _collect(collector: Collector) -> tuple[CollectorResult, str | None]:
        """Run one collector. Never raises; returns an empty result plus a fixed failure code."""
        try:
            result = collector()
        except PermissionError:
            return CollectorResult(), HEALTH_NOT_VISIBLE
        except FileNotFoundError:
            return CollectorResult(), HEALTH_ABSENT
        except Exception as exc:  # noqa: BLE001 - only the class name is logged, never the message
            log.warning('agent_engine_failed', extra={'error': type(exc).__name__})
            return CollectorResult(), HEALTH_ENGINE_ERROR
        if not isinstance(result, CollectorResult):
            return CollectorResult(), HEALTH_ENGINE_ERROR
        return result, None

    def _sanitise(self, engine: str, findings: Iterable) -> tuple[list[Finding], dict]:
        kept, drops = [], Counter()
        for finding in findings:
            if self._host_key and not _has_device(finding):
                finding = attach_device_ref(finding, self._host_key, self._device_name)
            try:
                if finding.engine.name != engine:
                    raise AgentRequestError(400, 'invalid_input')
                ref = check_finding(finding)
                if self._expected is None or ref != self._expected:
                    raise AgentRequestError(422, 'device_ref_mismatch')
            except AgentRequestError as exc:
                drops[exc.code] += 1
                continue
            kept.append(finding)
        return kept, dict(sorted(drops.items()))


def _has_device(finding) -> bool:
    details = finding.evidence.details
    return any(details.get(name) is not None for name in ('device_ref', 'host_ref'))


def _coverage_model(engines: dict) -> AgentCoverage:
    """Validate the coverage against the strict wire schema (it is parsed from JSON like on the server)."""
    return AgentCoverage.model_validate_json(json.dumps({'engines': engines}))


# ------------------------------------------------------------------ ready-made collectors

def malware_collector(folders: Iterable, *, engine, pseudonymizer, path_context, recursive: bool = True) -> Collector:
    """Scan user-readable folders with the `malware.files` engine, read-only. No database is used.

    `engine` is a loaded `MalwareFilesEngine` (see `data/scripts/scan_files.py: build_engine`).
    An unreadable or missing folder is counted as `unreadable_or_absent`; the others are still scanned.
    """
    from app.engines.malware.engine import OBSERVATION_KIND, SOURCE_PREFIX
    from app.engines.malware.walker import WalkError, walk
    from app.engines.registry import Observation
    targets = list(folders)

    def collect() -> CollectorResult:
        files, sources, walked_counts = [], {}, Counter()
        for index, folder in enumerate(targets):
            key = f'folder_{index + 1}'
            try:
                walked = walk(folder, recursive=recursive)
            except (WalkError, OSError):
                sources[key] = {'status': SOURCE_UNREADABLE, 'records': 0}
                continue
            files.extend(walked.files)
            walked_counts.update(walked.counts)
            sources[key] = {'status': SOURCE_READ, 'records': len(walked.files)}
        started = datetime.now(timezone.utc)
        outcome = engine.scan(Observation(
            kind=OBSERVATION_KIND, source_ref=f'{SOURCE_PREFIX}agent', observed_at=started,
            data={'files': files, 'pseudonymizer': pseudonymizer, 'path_context': path_context}))
        return CollectorResult(findings=list(outcome.findings), version=engine.version, sources=sources)

    return collect


def host_collector(*, engine, pseudonymizer, evtx=(), local_nets: tuple = ()) -> Collector:
    """Read exported Windows event logs with the `host.windows` engine. No database is used.

    A log the user cannot read is counted as `unreadable_or_absent` and the others are still used. Findings
    about another computer (an export copied from elsewhere) are dropped by the runner's device check.
    """
    from app.engines.host import engine as host_engine
    from app.engines.host.reader import read_files
    from app.engines.registry import Observation
    paths = list(evtx)

    def collect() -> CollectorResult:
        sources, usable = {}, []
        for index, path in enumerate(paths):
            sources[f'evtx_{index + 1}'] = source_status(path)
            if sources[f'evtx_{index + 1}']['status'] == SOURCE_READ:
                usable.append((f'evtx_{index + 1}', path))
        if not engine.registrable:
            return CollectorResult(version=engine.version, sources=sources, health=['engine_unavailable'])
        result = read_files([path for _, path in usable])
        for (key, _), summary in zip(usable, result.files):
            sources[key]['records'] = summary.events
        try:
            outcome = engine.process(Observation(
                kind=host_engine.OBSERVATION_KIND, source_ref=f'{host_engine.SOURCE_PREFIX}agent',
                observed_at=datetime.now(timezone.utc),
                data={'read': result, 'pseudonymizer': pseudonymizer, 'local_nets': local_nets}))
        finally:
            result.records.clear()
        return CollectorResult(findings=list(outcome.findings), version=engine.version, sources=sources,
                               detections=dict(outcome.coverage['detections']), health=engine.health()['reasons'])

    return collect


def network_collector(*, engine, pseudonymizer, dns_evtx=(), firewall_logs=(), sysmon_evtx=(), snapshots=(),
                      device_name: str | None = None, local_nets: tuple = (), local_tz=None) -> Collector:
    """Read user-readable network logs with the `network.windows` engine. No database is used.

    The agent has no indicator store, so rule N3 (phishing-domain lookup) has no domain hashes here: it is
    reported as `not_visible` with the health code `indicator_store_unavailable`.
    A log the user cannot read is counted as `unreadable_or_absent` and the others are still used.
    """
    from app.engines.network_windows import engine as nw_engine
    from app.engines.network_windows.devices import default_device_name, pseudonymise
    from app.engines.network_windows.readers import read_import
    from app.engines.registry import Observation
    groups = {'dns_client': list(dns_evtx), 'firewall': list(firewall_logs), 'sysmon': list(sysmon_evtx),
              'snapshot': list(snapshots)}

    def collect() -> CollectorResult:
        sources, usable = {}, {name: [] for name in groups}
        for name, paths in groups.items():
            for index, path in enumerate(paths):
                status = source_status(path)
                sources[f'{name}_{index + 1}'] = status
                if status['status'] == SOURCE_READ:
                    usable[name].append(path)
        if not engine.registrable:
            return CollectorResult(version=engine.version, sources=sources, health=['engine_unavailable'])
        result = read_import(usable['dns_client'], usable['firewall'], usable['sysmon'], usable['snapshot'],
                             local_nets=local_nets, local_tz=local_tz)
        pseudonymise(result, pseudonymizer, device_name or default_device_name())
        started = datetime.now(timezone.utc)
        try:
            outcome = engine.process(Observation(
                kind=nw_engine.OBSERVATION_KIND, source_ref=f'{nw_engine.SOURCE_PREFIX}agent', observed_at=started,
                data={'read': result, 'local_nets': local_nets, 'indicator_domain_hashes': frozenset()}))
        finally:
            result.dns.clear()
            result.connections.clear()
            result.process_hashes.clear()
        detections = {k: v for k, v in outcome.coverage.get('detections', {}).items()
                      if v in ('visible', 'partial', 'not_visible', 'no_baseline', 'inactive')}
        # The agent has no indicator store, so N3 (phishing-domain lookup) cannot see anything here. Say so
        # instead of reporting whatever the empty lookup produced (design §10 step 6).
        detections[N3_RULE] = 'not_visible'
        return CollectorResult(findings=list(outcome.findings), version=engine.version, sources=sources,
                               detections=detections, health=[HEALTH_INDICATOR_STORE])

    return collect