"""The `host.windows` engine (design host-engine-v1 §5, §6, §7; step 10).

Turns one import (reader -> records in memory) into `finding-v1` Findings. The caller persists
them through the unchanged core `record_findings`; this module never writes anything.

Only shipped rules run (§4.6): the engine is usable only when the shipped-rule manifest of the
step 9 report verifies against the frozen selection rule, technique manifest and FREEZE.json, and
repeats the code's constants. Native rules then run. The shipped Sigma rules run only when the
pinned SigmaHQ package and the pinned ATT&CK catalogue are installed and every shipped rule file
has its measured SHA-256; otherwise health reports `sigma_backend_unavailable` with a fixed detail
code, their coverage is `not_visible`, and the native rules still run (§6.7).

Severity (§6.2) and confidence (§6.3) are fixed tables; `confirmed` is never used. Interpretations
of the design, stated here because they are choices:
- the 1-hour window is the fixed UTC hour in which an alert starts;
- escalations use shipped rules only, so H9 rises to high after H2, never after the unshipped H1;
- native H8 (event 1102) and the Sigma rule "audit log cleared" are the same test of the same
  event, so they never corroborate each other.

The unchanged core opens an incident only for a medium or higher Finding with a shared indicator
(core-v1 §3.2). H4, H7 and H8 have none, so they appear on the host and device pages but open no
incident, whatever their severity.

Evidence and indicators follow §6.4-§6.5 and pass the LAN agent's allowlist
(`app.services.agent_privacy.HOST_DETAILS`): never a username, computer name, address, command
line, script text, path, service or task name. No shipped rule reads Sysmon 3 or 22, so the
design's indicators from those events are not produced.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from bisect import bisect_left
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from app.core.findings import Finding, severity_rank
from app.core.indicators import normalize_domain, normalize_hash, normalize_ip, normalize_url
from app.core.url_utils import extract_links, parse_url
from app.engines.host import detections, sigma_harness
from app.engines.host.coverage import (KNOWN_CHANNELS, POWERSHELL, PROCESS_CREATION, SECURITY, SOURCES, SYSMON,
                                       _parse, coverage_report)
from app.engines.host.pseudonyms import Pseudonymizer, locality
from app.engines.host.reader import ReadResult

log = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parents[4]
SHIPPED = ROOT / 'evaluation' / 'reports' / '2026-11-host-v1' / 'step9' / 'shipped_manifest.json'
ENGINE_NAME, DOMAIN = 'host.windows', 'host'
OBSERVATION_KIND = 'evtx_batch'
SOURCE_PREFIX = 'host_imports:'
MANIFEST_SCHEMA = 'host-shipped-v1'
ATTACK_MATRIX, ATTACK_VERSION = 'enterprise', '20.0'
MAX_INDICATORS, MAX_RECORD_IDS = 50, 20
MAX_SCRIPT_CHARS = 200_000
VALIDATIONS = ('samples', 'unvalidated_on_samples')
SIGMA = 'sigma'
SIGMA_KIND, SIGMA_REASON = 'sigma_rule_match', 'sigma_rule_match'
KINDS = {'H2': 'password_spraying', 'H4': 'new_local_admin', 'H7': 'new_scheduled_task', 'H8': 'audit_log_tampering',
         'H9': 'outside_rdp_logon', 'H11': 'office_spawned_shell'}
# (reason code, ATT&CK basis) of each native rule; H8 has one pair per technique.
REASONS = {'H2': ('password_spraying', 'h2_password_spraying'), 'H4': ('local_admin_added', 'h4_admin_group_add'),
           'H7': ('scheduled_task_created', 'h7_new_task'), 'H9': ('rdp_logon_from_outside', 'h9_rdp_outside'),
           'H11': ('office_child_shell', 'h11_office_child')}
H8_REASONS = {'T1685.005': ('audit_log_cleared', 'h8_log_cleared'),
              'T1685.001': ('audit_policy_disabled', 'h8_audit_disabled')}
REASON_CODES = frozenset({code for code, _ in [*REASONS.values(), *H8_REASONS.values()]} | {SIGMA_REASON})
# Detections that test the same condition on the same event: never independent of each other.
SAME_TEST = (frozenset({'H8', 'sigma:d99b79d2-0a6f-4f46-ad8b-260b6e17f982'}),)
# Channels a shipped Sigma rule reads, by its folder in the pinned package.
SIGMA_CHANNELS = (('rules/windows/process_creation/', (SECURITY, SYSMON)),
                  ('rules/windows/builtin/security/', (SECURITY,)),
                  ('rules/windows/powershell/powershell_script/', (POWERSHELL,)))
_QUERY_EVENT_IDS = re.compile(r'\bEventID\s*(?:=\s*(\d+)|IN\s*\(([\d,\s]+)\))', re.IGNORECASE)
CHANNEL_KEYS = dict(zip(KNOWN_CHANNELS, ('security', 'system', 'powershell', 'defender', 'task_scheduler', 'rdp',
                                         'sysmon')))
LOCAL_SUFFIXES = ('.local', '.lan', '.home', '.internal', '.intranet', '.corp', '.localdomain', '.arpa')


class HostEngineError(RuntimeError):
    """Raised with a fixed reason code; never carries names, addresses or paths."""


# ---------------------------------------------------------------- shipped-rule manifest

@dataclass(frozen=True)
class Shipped:
    sha256: str
    native: dict[str, str]             # rule id -> samples | unvalidated_on_samples
    sigma: dict[str, dict]             # 'sigma:<uuid>' -> {level, validation, path, file_sha256}

    def validation(self, detection: str) -> str:
        return self.native[detection] if detection in self.native else self.sigma[detection]['validation']


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _report_file(root: Path, relative) -> Path:
    path = (root / str(relative)).resolve()
    if (root / 'evaluation' / 'reports').resolve() not in path.parents:
        raise HostEngineError('shipped_manifest_invalid')
    return path


def _native_entry(entry: dict) -> tuple[str, str]:
    rule = entry['id']
    if rule not in KINDS or entry['validation'] not in VALIDATIONS:
        raise HostEngineError('shipped_manifest_invalid')
    code = detections.RULES[rule]
    if entry['level'] != code.level or entry['constants'] != json.loads(json.dumps(code.constants)):
        raise HostEngineError('shipped_rule_constants_mismatch')
    return rule, entry['validation']


def _sigma_entry(entry: dict) -> tuple[str, dict]:
    rule = entry['id']
    if not rule.startswith('sigma:') or str(uuid.UUID(rule[6:])) != rule[6:] or entry['validation'] not in VALIDATIONS \
            or entry['level'] not in sigma_harness.ACCEPTED_LEVELS or not _sigma_channels(entry['path']):
        raise HostEngineError('shipped_manifest_invalid')
    return rule, {'level': entry['level'], 'validation': entry['validation'], 'path': entry['path'],
                  'file_sha256': str(entry['file_sha256']).lower()}


def _sigma_channels(path: str) -> tuple[str, ...]:
    return next((channels for prefix, channels in SIGMA_CHANNELS if path.startswith(prefix)), ())


def verify_manifest(path: Path = SHIPPED, root: Path = ROOT) -> Shipped:
    """Verify the shipped-rule manifest written by evaluation/host_gates.py; raise a reason code otherwise."""
    path = Path(path)
    if not path.is_file():
        raise HostEngineError('shipped_manifest_missing')
    raw = path.read_bytes()
    try:
        manifest = json.loads(raw.decode('utf-8'))
        if manifest['schema'] != MANIFEST_SCHEMA or manifest['status'] != 'shipped':
            raise HostEngineError('shipped_manifest_invalid')
        rule_path = _report_file(root, manifest['selection_rule']['path'])
        freeze_path = _report_file(root, manifest['freeze']['path'])
        rule_sha = str(manifest['selection_rule']['sha256']).lower()
        techniques_sha = str(manifest['technique_manifest_sha256']).lower()
        native = dict(_native_entry(e) for e in manifest['native_rules'])
        sigma = dict(_sigma_entry(e) for e in manifest['sigma_rules'])
        if len(native) != len(manifest['native_rules']) or len(sigma) != len(manifest['sigma_rules']) or not native:
            raise HostEngineError('shipped_manifest_invalid')
    except HostEngineError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError):
        raise HostEngineError('shipped_manifest_invalid') from None
    try:
        files = json.loads(freeze_path.read_text(encoding='utf-8'))['files']
        frozen = {name: str(files[name]['sha256']).lower() for name in ('selection_rule.md', 'technique_manifest.json')}
    except (OSError, ValueError, KeyError, TypeError):
        raise HostEngineError('freeze_missing') from None
    if frozen != {'selection_rule.md': rule_sha, 'technique_manifest.json': techniques_sha}:
        raise HostEngineError('freeze_mismatch')
    for file, expected, code in ((rule_path, rule_sha, 'selection_rule_mismatch'),
                                 (freeze_path.parent / 'technique_manifest.json', techniques_sha,
                                  'technique_manifest_mismatch')):
        if not file.is_file() or _sha256_file(file) != expected:
            raise HostEngineError(code)
    return Shipped(sha256=hashlib.sha256(raw).hexdigest(), native=native, sigma=sigma)


# ---------------------------------------------------------------- shipped Sigma rules

@dataclass(frozen=True)
class SigmaRules:
    release: str
    candidates: tuple


def load_sigma(shipped: Shipped, rule_files=None, remap=None, release: str | None = None) -> SigmaRules:
    """The shipped rules from the pinned local package; all of them or none. Never downloads.

    Raises HostEngineError with a fixed code when a part is absent or does not verify.
    """
    try:
        if rule_files is None:
            release, rule_files = sigma_harness.load_release()
        by_path = {f.path: f for f in rule_files}
        wanted = []
        for entry in shipped.sigma.values():
            found = by_path.get(entry['path'])
            if found is None or found.sha256 != entry['file_sha256']:
                raise HostEngineError('shipped_sigma_rule_mismatch')
            wanted.append(found)
        remap = remap if remap is not None else sigma_harness.load_remap()
        candidates = sigma_harness.build_candidates(wanted, remap, release).candidates
    except HostEngineError:
        raise
    except (FileNotFoundError, ValueError) as exc:
        code = str(exc)
        known = {'sigma_rules_missing', 'sigma_rules_hash_mismatch', 'attack_catalogue_not_installed',
                 'attack_catalogue_hash_mismatch'}
        raise HostEngineError(code if code in known else 'sigma_load_failed') from None
    except Exception:  # noqa: BLE001 - a missing or broken pySigma must not stop the native rules
        log.warning('host_sigma_load_failed')
        raise HostEngineError('sigma_load_failed') from None
    if {('sigma:' + c.rule_id, c.level) for c in candidates} != {(k, v['level']) for k, v in shipped.sigma.items()}:
        raise HostEngineError('shipped_sigma_rule_mismatch')
    return SigmaRules(release=release, candidates=tuple(candidates))


# ---------------------------------------------------------------- grouping, severity, confidence

@dataclass
class Group:
    """Alerts of one detection, host, account and fixed UTC hour (§6.1): one Finding."""
    detection: str
    host_ref: str | None
    account_ref: str | None
    hour: str
    alerts: list = field(default_factory=list)

    @property
    def start(self) -> str:
        return min(a.start for a in self.alerts)

    @property
    def end(self) -> str:
        return max(a.end for a in self.alerts)


def group_alerts(alerts) -> list[Group]:
    groups, seen = {}, set()
    for alert in alerts:
        # The same log given twice (or in two exports) yields the same alert twice.
        same = (alert.detection, alert.host_ref, alert.account_ref, alert.start, alert.end, alert.record_ids)
        if same in seen:
            continue
        seen.add(same)
        key = (alert.detection, alert.host_ref, alert.account_ref, alert.start[:13])
        groups.setdefault(key, Group(*key)).alerts.append(alert)
    return sorted(groups.values(), key=lambda g: (g.start, g.detection, g.host_ref or '', g.account_ref or ''))


def severity(group: Group, alerts) -> str:
    """§6.2: the rule's level, raised only for H7 (Sigma on the same event) and H9 (after H2)."""
    level = group.alerts[0].level
    if group.detection == 'H7':
        events = {(a.host_ref, a.start, a.record_ids) for a in group.alerts}
        levels = [a.level for a in alerts if a.detection.startswith('sigma:')
                  and (a.host_ref, a.start, a.record_ids) in events]
        return max([level, *levels], key=severity_rank)
    if group.detection == 'H9' and any(
            other.detection == 'H2' and other.host_ref == mine.host_ref and other.end <= mine.start
            and set(other.remote_ips) & set(mine.remote_ips) for mine in group.alerts for other in alerts):
        return 'high'
    return level


def confidence(group: Group, groups, validation: str) -> str:
    """§6.3: corroborated when an independent detection fired on the same host in the same window."""
    if validation == 'unvalidated_on_samples' or group.host_ref is None:
        return 'single_signal'
    independent = any(
        other.detection != group.detection and other.host_ref == group.host_ref and other.hour == group.hour
        and frozenset({other.detection, group.detection}) not in SAME_TEST for other in groups)
    return 'corroborated' if independent else 'single_signal'


def reasons_and_attack(group: Group) -> tuple[list[str], list[dict]]:
    reasons, bases = [], {}
    for alert in group.alerts:
        for technique in alert.techniques:
            if group.detection.startswith('sigma:'):
                reason, basis = SIGMA_REASON, group.detection
            elif group.detection == 'H8':
                reason, basis = H8_REASONS[technique]
            else:
                reason, basis = REASONS[group.detection]
            bases.setdefault(technique, basis)
            if reason not in reasons:
                reasons.append(reason)
    return sorted(reasons), [{'technique_id': t, 'matrix': ATTACK_MATRIX, 'attack_version': ATTACK_VERSION, 'basis': b}
                             for t, b in sorted(bases.items())]


# ---------------------------------------------------------------- alerted events and indicators

class _Events:
    """The alerted records only, found again by record id, time and host."""

    def __init__(self, records, alerts, pseudo: Pseudonymizer):
        wanted = {i for a in alerts for i in a.record_ids}
        self._by_id, self._refs, self._pseudo = defaultdict(list), {}, pseudo
        for record in records:
            if record.get('EventRecordID') in wanted and record.get('TimeCreated'):
                self._by_id[record['EventRecordID']].append(record)

    def _host(self, computer):
        if computer not in self._refs:
            self._refs[computer] = self._pseudo.host_ref(computer)
        return self._refs[computer]

    def of(self, group: Group) -> list[dict]:
        native = SOURCES.get(group.detection)
        out = {}
        for alert in group.alerts:
            for record_id in alert.record_ids:
                for record in self._by_id.get(record_id, ()):
                    source = (record.get('Channel'), record.get('EventID'))
                    if alert.start <= record['TimeCreated'] <= alert.end and (native is None or source in native) \
                            and self._host(record.get('Computer')) == alert.host_ref:
                        out[(*source, record_id, record['TimeCreated'])] = record
        return list(out.values())


def _own_name(host: str, computer) -> bool:
    """True for a local-only name, this computer's name, or a name in its own DNS domain."""
    computer = str(computer or '').strip().rstrip('.').lower()
    parent = computer.partition('.')[2]
    return host.endswith(LOCAL_SUFFIXES) or host == computer or bool(
        parent and (host == parent or host.endswith('.' + parent)))


def _script_indicators(record, local_nets) -> list[dict]:
    """Download URLs and hosts in one alerted PowerShell script block (§6.4), hash-only."""
    out = []
    links, _ = extract_links(str(record.get('ScriptBlockText') or '')[:MAX_SCRIPT_CHARS])
    for link in links:
        if not link.lower().startswith(('http://', 'https://')):
            continue   # `System.Net.WebClient` and similar names look like domains but are not links
        try:
            host = parse_url(link).host.lower()
            url = normalize_url(link)
        except Exception:  # noqa: BLE001 - an unusable link is not an indicator
            continue
        ref = {'type': 'url', 'value_hash': url.value_hash, 'value': None, 'role': 'download_url'}
        try:
            domain = normalize_domain(host)
        except ValueError:
            if locality(host.strip('[]'), local_nets) == 'outside':
                out.append(ref)
            continue
        if _own_name(host, record.get('Computer')):
            continue
        out.append({**ref, 'registered_domain_hash': url.registered_domain_hash})
        out.append({'type': 'domain', 'value_hash': domain.value_hash, 'value': None, 'role': 'download_host',
                    'registered_domain_hash': domain.registered_domain_hash})
    return out


def indicators(group: Group, events: list[dict], local_nets: tuple = ()) -> list[dict]:
    """§6.4: outside addresses, executed-file hashes and script download links; always hash-only."""
    refs = []
    for ip in sorted({ip for a in group.alerts for ip in a.remote_ips}):
        refs.append({'type': 'ip', 'value_hash': normalize_ip(ip).value_hash, 'value': None, 'role': 'remote_endpoint'})
    for record in events:
        source = (record.get('Channel'), record.get('EventID'))
        if source == (SYSMON, 1):
            found = detections.best_hash(record.get('Hashes'))
            if found:
                algorithm, digest = found
                refs.append({'type': 'hash', 'value_hash': normalize_hash(digest, algorithm).value_hash, 'value': None,
                             'role': 'executed_file', 'hash_algo': algorithm})
        elif record.get('EventID') == 4104 and 'PowerShell' in str(record.get('Channel')):
            refs.extend(_script_indicators(record, local_nets))
    out = []
    for ref in refs:
        if ref not in out:
            out.append(ref)
    return out[:MAX_INDICATORS]


# ---------------------------------------------------------------- coverage

# Windows records the first program starts of every boot (Security 4688) even with process auditing off.
STARTUP_EVENT = 4608
STARTUP_SECONDS = 60


def _sigma_state(path: str, queries, counts: Mapping) -> str:
    """not_visible: the rule's log is absent; partial: present, but none of the event ids it reads was seen."""
    channels = _sigma_channels(path)
    ids = {int(n) for q in queries for single, many in _QUERY_EVENT_IDS.findall(q)
           for n in (single or many).split(',') if n.strip()}
    sources = {(c, e) for c in channels for e in ids}
    if SYSMON in channels:   # process creation: Sysmon 1 or Security 4688
        sources = set(PROCESS_CREATION)
        if not any(counts.get(s) for s in sources):
            return 'not_visible'
    if not any(n for (channel, _), n in counts.items() if channel in channels):
        return 'not_visible'
    return 'visible' if not sources or any(counts.get(s) for s in sources) else 'partial'


def _startup_only(records) -> bool:
    """True when every program start in the log is within a minute of its computer starting: normal use was not logged."""
    boots, starts = {}, []
    for record in records:
        source = (record.get('Channel'), record.get('EventID'))
        if source == (SYSMON, 1):
            return False
        if source in PROCESS_CREATION or source == (SECURITY, STARTUP_EVENT):
            moment = _parse(record.get('TimeCreated'))
            if source in PROCESS_CREATION:
                starts.append((record.get('Computer'), moment))
            elif moment:
                boots.setdefault(record.get('Computer'), []).append(moment)
    boots = {computer: sorted(moments) for computer, moments in boots.items()}

    def at_boot(computer, moment):
        known = boots.get(computer, [])
        at = bisect_left(known, moment) if moment else 0
        return bool(moment) and any(abs((moment - b).total_seconds()) <= STARTUP_SECONDS for b in known[max(at - 1, 0):at + 1])

    return bool(starts) and all(at_boot(*start) for start in starts)


# ---------------------------------------------------------------- engine

@dataclass
class ImportOutcome:
    findings: list[Finding] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    alerts: int = 0


class HostWindowsEngine:
    name = ENGINE_NAME
    domain = DOMAIN

    def __init__(self, shipped: Shipped | None, manifest_error: str | None = None, *,
                 sigma: SigmaRules | None = None, sigma_error: str | None = None):
        if shipped is None and manifest_error is None:
            manifest_error = 'shipped_manifest_missing'
        self.shipped, self.manifest_error = shipped, manifest_error
        self.sigma = sigma if shipped else None
        self.sigma_error = None if self.sigma else (sigma_error or 'sigma_rules_missing')

    def __repr__(self) -> str:
        return f'HostWindowsEngine(version={self.version!r})'

    @property
    def version(self) -> str:
        release = self.sigma.release if self.sigma else 'none'
        rules = self.shipped.sha256[:12] if self.shipped else 'none'
        return f'host-v1+sigma:{release}+rules:{rules}'

    @property
    def registrable(self) -> bool:
        return self.shipped is not None

    @property
    def _sigma_off(self) -> bool:
        return bool(self.shipped and self.shipped.sigma and self.sigma is None)

    def health(self, context: Mapping[str, Any] | None = None) -> dict:
        reasons = ['rules_missing'] if not self.registrable else ['sigma_backend_unavailable'] if self._sigma_off else []
        native = sorted(self.shipped.native, key=lambda r: int(r[1:])) if self.shipped else []
        sigma = sorted(self.shipped.sigma) if self.shipped else []
        return {'available': self.registrable, 'status': reasons[0] if reasons else 'available',
                'reason': reasons[0] if reasons else None, 'reasons': reasons,
                'rules_detail': None if self.registrable else self.manifest_error,
                'sigma_detail': self.sigma_error if self._sigma_off else None,
                'shipped_rules': native + sigma,
                'running_rules': len(native) + (0 if self._sigma_off else len(sigma))}

    def coverage(self, result: ReadResult) -> dict:
        """Shipped and unshipped rules, with a state for each; a rule that could not run is never 'nothing found'."""
        report = coverage_report(result.records)
        states, reasons = {}, {}
        for rule, entry in report['detections'].items():
            if rule not in self.shipped.native:
                states[rule] = 'inactive'
                continue
            states[rule] = {'unconfirmed': 'partial'}.get(entry['status'], entry['status'])
            if entry.get('reason'):
                reasons[rule] = entry['reason']
        queries = {'sigma:' + c.rule_id: c.queries for c in self.sigma.candidates} if self.sigma else {}
        for rule, entry in self.shipped.sigma.items():
            if self.sigma is None:
                states[rule], reasons[rule] = 'not_visible', 'sigma_backend_unavailable'
            else:
                states[rule] = _sigma_state(entry['path'], queries[rule], result.counts)
                if states[rule] != 'visible':
                    reasons[rule] = 'channel_missing' if states[rule] == 'not_visible' else 'no_events_seen'
        if _startup_only(result.records):
            process_rules = ['H11'] + [r for r, e in self.shipped.sigma.items() if SYSMON in _sigma_channels(e['path'])]
            for rule in process_rules:
                if states.get(rule) == 'visible':
                    states[rule], reasons[rule] = 'partial', 'startup_events_only'
        return {'detections': states, 'reasons': reasons, 'channels': report['channels'],
                'other_channels': report['other_channels'], 'span': report['span']}

    def analyze(self, observation) -> list[Finding]:
        return self.process(observation).findings

    def process(self, observation) -> ImportOutcome:
        if not self.registrable:
            raise HostEngineError('engine_unavailable')
        if observation.kind != OBSERVATION_KIND or not str(observation.source_ref).startswith(SOURCE_PREFIX):
            raise HostEngineError('unsupported_observation')
        result: ReadResult = observation.data['read']
        pseudo: Pseudonymizer = observation.data['pseudonymizer']
        local_nets = tuple(observation.data.get('local_nets') or ())
        # A record without a time or an id cannot be placed in a window or cited, so no rule may use it.
        records = [r for r in result.records if r.get('TimeCreated') and r.get('EventRecordID') is not None]
        alerts = [a for a in detections.run_native(records, pseudo, local_nets) if a.detection in self.shipped.native]
        if self.sigma:
            alerts += sigma_harness.evaluate(list(self.sigma.candidates), records, pseudo)
        groups = group_alerts(alerts)
        alerts = [a for g in groups for a in g.alerts]
        events, coverage = _Events(records, alerts, pseudo), self.coverage(result)
        present = {key: channel in coverage['channels'] for channel, key in CHANNEL_KEYS.items()}
        created = datetime.now(timezone.utc)
        findings = [self._finding(group, groups, alerts, events.of(group), present, result, local_nets,
                                  observation.source_ref, created) for group in groups]
        return ImportOutcome(findings=findings, coverage=coverage, alerts=len(alerts))

    def _finding(self, group, groups, alerts, events, present, result, local_nets, source_ref, created) -> Finding:
        validation = self.shipped.validation(group.detection)
        reasons, attack = reasons_and_attack(group)
        facts = group.alerts[0].facts
        details = {
            'detection': SIGMA if group.detection.startswith('sigma:') else group.detection,
            'level': group.alerts[0].level,
            'event_counts': dict(sorted(Counter(f"{e['Channel']}:{e['EventID']}" for e in events).items())),
            'window': {'start': group.start, 'end': group.end},
            'coverage': present,
            'input_files_sha256': sorted({f.sha256 for f in result.files})[:100],
            'record_ids': sorted({i for a in group.alerts for i in a.record_ids})[:MAX_RECORD_IDS],
            'rule_validation': validation,
            'attack_basis': sorted({ref['basis'] for ref in attack}),
        }
        if group.host_ref:
            details['host_ref'] = group.host_ref
        if group.account_ref:
            details['account_ref'] = group.account_ref
        if 'sigma' in facts:
            rule = facts['sigma']
            details['sigma'] = {'id': rule['id'], 'title': rule['title'], 'author': rule['author'] or None,
                                'level': rule['level'], 'path': rule['path'], 'release': rule['release'],
                                'licence': rule['license'], 'link': rule['source']}
        # A fact that differs between the group's alerts is left out rather than guessed.
        for name in ('source_locality', 'parent', 'child', 'logon_type'):
            values = {a.facts.get(name) for a in group.alerts}
            if len(values) == 1 and None not in values:
                details[name] = values.pop()
        logon = details.pop('logon_type', None)
        if logon is not None and str(logon).isdigit():
            details['logon_type'] = int(logon)
        kind = SIGMA_KIND if details['detection'] == SIGMA else KINDS[group.detection]
        return Finding.model_validate(dict(
            engine={'name': self.name, 'version': self.version}, domain=self.domain, kind=kind,
            severity=severity(group, alerts), confidence=confidence(group, groups, validation),
            indicators=indicators(group, events, local_nets), attack=attack,
            evidence={'reasons': reasons, 'details': details},
            observed_at=datetime.fromisoformat(group.start.replace('Z', '+00:00')), created_at=created,
            source={'kind': 'import', 'ref': source_ref}))


# ---------------------------------------------------------------- loading and registration

def load_engine(manifest: Path = SHIPPED, root: Path = ROOT) -> HostWindowsEngine:
    """Build the engine from local files. A missing or failing part is a health reason."""
    try:
        shipped = verify_manifest(manifest, root)
    except HostEngineError as exc:
        return HostWindowsEngine(None, str(exc))
    if not shipped.sigma:
        return HostWindowsEngine(shipped)
    try:
        return HostWindowsEngine(shipped, sigma=load_sigma(shipped))
    except HostEngineError as exc:
        return HostWindowsEngine(shipped, sigma_error=str(exc))


def register(target=None, engine: HostWindowsEngine | None = None) -> HostWindowsEngine | None:
    """Register `host.windows` only when its shipped-rule manifest verifies. Not called at import."""
    if target is None:
        from app.engines.registry import registry as target
    engine = engine if engine is not None else load_engine()
    if not engine.registrable:
        log.info('host.windows not registered: %s', engine.health().get('rules_detail'))
        return None
    return target.register(engine)
