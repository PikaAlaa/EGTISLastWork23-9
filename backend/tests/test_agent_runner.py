"""Windows agent local runner (design windows-agent-lan-v1 §10 step 5).

Everything here is invented: device names, keys, hashes and findings come from agent_fixtures.py or are made up
in this file, and no real log, file or network address is used.
"""
import json
import logging

import pytest

from app.agent.runner import (AgentRunner, CollectorResult, HEALTH_ABSENT, HEALTH_DROPPED, HEALTH_ENGINE_ERROR,
                              HEALTH_NOT_CONFIGURED, HEALTH_NOT_VISIBLE, malware_collector, source_status)
from app.core.device_names import endpoint_device_ref
from app.core.findings import Finding
from app.engines.host.pseudonyms import Pseudonymizer
from app.services.agent_schemas import AgentBatchRequest, parse_request
from agent_fixtures import batch, body, host_finding, malware_finding, network_finding

HOST_KEY = bytes.fromhex('7e' * 32)
DEVICE_NAME = 'invented-pc'
DEVICE = endpoint_device_ref(Pseudonymizer(HOST_KEY), DEVICE_NAME)
OTHER_DEVICE = endpoint_device_ref(Pseudonymizer(HOST_KEY), 'another-invented-pc')
MARKER = 'INVENTED-MARKER-USER-7731'


def parse(data) -> Finding:
    """Parsed from JSON like the server does (the model is strict about datetimes)."""
    return Finding.model_validate_json(json.dumps(data))


def finding(make, device=DEVICE, **extra) -> Finding:
    return parse(make(device=device, **extra))


def without_device(make) -> Finding:
    data = make()
    for name in ('device_ref', 'host_ref'):
        data['evidence']['details'].pop(name, None)
    return parse(data)


def runner(**collectors) -> AgentRunner:
    return AgentRunner(HOST_KEY, collectors, device_name=DEVICE_NAME)


def returning(*findings, version='invented-v1', **extra):
    return lambda: CollectorResult(findings=list(findings), version=version, **extra)


def raising(error):
    def collect():
        raise error
    return collect


# ---------------------------------------------------------------- parity

def test_findings_pass_through_unchanged_when_they_already_name_this_pc():
    originals = [finding(host_finding), finding(malware_finding), finding(network_finding)]
    result = runner(**{'host.windows': returning(originals[0]), 'malware.files': returning(originals[1]),
                       'network.windows': returning(originals[2])}).run()
    assert result.findings == originals
    assert result.dropped == {}
    assert result.engine_versions == {e: 'invented-v1' for e in ('host.windows', 'malware.files', 'network.windows')}


def test_a_finding_without_a_device_gets_this_pcs_ref_and_nothing_else_changes():
    original = without_device(malware_finding)
    result = runner(**{'malware.files': returning(original)}).run()
    (out,) = result.findings
    assert out.evidence.details['device_ref'] == DEVICE
    changed = {**out.evidence.details}
    changed.pop('device_ref')
    assert changed == original.evidence.details
    assert out.model_copy(update={'evidence': original.evidence}) == original


def test_the_output_is_accepted_by_the_server_batch_schema():
    result = runner(**{'malware.files': returning(without_device(malware_finding)),
                       'network.windows': returning(finding(network_finding))}).run()
    payload = batch([json.loads(f.model_dump_json()) for f in result.findings])
    payload['coverage'] = json.loads(result.coverage.model_dump_json())
    payload['engine_versions'] = result.engine_versions
    request = parse_request(AgentBatchRequest, body(payload))
    assert len(request.findings) == 2


# ---------------------------------------------------------------- not visible, never a crash

@pytest.mark.parametrize('error, code', [(PermissionError(MARKER), HEALTH_NOT_VISIBLE),
                                         (FileNotFoundError(MARKER), HEALTH_ABSENT),
                                         (RuntimeError(MARKER), HEALTH_ENGINE_ERROR)])
def test_an_engine_that_cannot_read_reports_coverage_and_the_others_still_run(error, code, caplog):
    network = finding(network_finding)
    with caplog.at_level(logging.DEBUG):
        result = runner(**{'host.windows': raising(error), 'network.windows': returning(network)}).run()
    engines = result.coverage.engines
    assert code in engines['host.windows'].health
    assert result.findings == [network]
    assert 'host.windows' not in result.engine_versions
    assert MARKER not in caplog.text and MARKER not in result.coverage.model_dump_json()


def test_an_engine_without_a_collector_is_reported_as_not_configured():
    result = runner(**{'network.windows': returning()}).run()
    assert result.coverage.engines['host.windows'].health == [HEALTH_NOT_CONFIGURED]
    assert result.coverage.engines['malware.files'].health == [HEALTH_NOT_CONFIGURED]
    assert result.findings == []


def test_source_and_detection_coverage_is_passed_through():
    sources = {'dns_client_1': {'status': 'unreadable_or_absent', 'records': 0},
               'firewall_1': {'status': 'read', 'records': 12, 'hours': 3.5}}
    result = runner(**{'network.windows': returning(sources=sources, detections={'N1': 'visible', 'N8': 'not_visible'})}).run()
    coverage = result.coverage.engines['network.windows']
    assert coverage.sources['dns_client_1'].status == 'unreadable_or_absent'
    assert coverage.sources['firewall_1'].records == 12
    assert coverage.detections == {'N1': 'visible', 'N8': 'not_visible'}


def test_unknown_engine_names_are_refused():
    with pytest.raises(ValueError):
        AgentRunner(HOST_KEY, {'phishing.analyze': returning()})


# ---------------------------------------------------------------- privacy

def test_a_finding_for_another_pc_is_dropped_and_counted():
    mine, theirs = finding(malware_finding), finding(malware_finding, device=OTHER_DEVICE)
    result = runner(**{'malware.files': returning(mine, theirs)}).run()
    assert result.findings == [mine]
    assert result.dropped == {'malware.files': {'device_ref_mismatch': 1}}
    assert HEALTH_DROPPED in result.coverage.engines['malware.files'].health


def test_a_plaintext_indicator_is_dropped():
    leaky = finding(network_finding, indicators=[{'type': 'ip', 'value_hash': 'f' * 64, 'value': '192.0.2.1',
                                                  'role': 'remote_endpoint'}])
    result = runner(**{'network.windows': returning(leaky)}).run()
    assert result.findings == []
    assert result.dropped == {'network.windows': {'plaintext_indicator_forbidden': 1}}


def test_an_evidence_field_outside_the_allowlist_is_dropped():
    leaky = finding(host_finding, details={'username': MARKER})
    result = runner(**{'host.windows': returning(leaky)}).run()
    assert result.findings == []
    assert result.dropped == {'host.windows': {'disallowed_evidence_field': 1}}


def test_a_finding_from_the_wrong_engine_is_dropped():
    result = runner(**{'host.windows': returning(finding(network_finding))}).run()
    assert result.findings == [] and result.dropped == {'host.windows': {'invalid_input': 1}}


def test_a_srv_ref_never_leaves_the_pc():
    result = runner(**{'malware.files': returning(finding(malware_finding, device='srv:' + 'a' * 32))}).run()
    assert result.findings == [] and result.dropped['malware.files'] == {'ref_prefix_invalid': 1}


def test_without_a_host_key_nothing_is_sent():
    nokey = AgentRunner(None, {'malware.files': returning(without_device(malware_finding))}, device_name=DEVICE_NAME)
    result = nokey.run()
    assert result.findings == []


def test_marker_strings_do_not_appear_in_the_coverage_or_the_dropped_report():
    findings = [finding(host_finding, details={'username': MARKER}), finding(malware_finding, details={'path': MARKER})]
    result = runner(**{'host.windows': returning(findings[0]), 'malware.files': returning(findings[1])}).run()
    text = result.coverage.model_dump_json() + json.dumps(result.dropped) + repr(runner())
    assert MARKER not in text


# ---------------------------------------------------------------- helpers and ready-made collectors

def test_source_status_reports_unreadable_and_absent_files_without_raising(tmp_path):
    present = tmp_path / 'invented.evtx'
    present.write_bytes(b'invented')
    assert source_status(present, records=5) == {'status': 'read', 'records': 5}
    assert source_status(tmp_path / 'missing.evtx') == {'status': 'unreadable_or_absent', 'records': 0}


class FakeMalwareEngine:
    version = 'malware-invented-v1'

    def __init__(self, findings):
        self.findings, self.seen = findings, None

    def scan(self, observation):
        self.seen = observation
        return type('Outcome', (), {'findings': self.findings, 'counts': {}})()


def test_malware_collector_scans_readable_folders_and_marks_missing_ones_unreadable(tmp_path):
    folder = tmp_path / 'downloads'
    folder.mkdir()
    (folder / 'invented.txt').write_text('not a program')
    engine = FakeMalwareEngine([without_device(malware_finding)])
    collect = malware_collector([folder, tmp_path / 'no-such-folder'], engine=engine, pseudonymizer=object(),
                                path_context=object())
    result = runner(**{'malware.files': collect}).run()
    sources = result.coverage.engines['malware.files'].sources
    assert sources['folder_1'].status == 'read' and sources['folder_2'].status == 'unreadable_or_absent'
    assert len(result.findings) == 1 and result.findings[0].evidence.details['device_ref'] == DEVICE
    assert result.engine_versions == {'malware.files': 'malware-invented-v1'}
    assert engine.seen.data['files'] == []   # an invented text file is not a PE file


# ---------------------------------------------------------------- parity with the real engines
#
# Design §10 step 5: "agent-wrapped engine outputs match direct engine outputs on invented fixtures".
# Each test builds the REAL engine from invented data (the same way test_malware_engine.py and
# test_network_windows_engine.py do), runs it once directly and once through AgentRunner, and compares the
# findings. Four fields are expected to differ because the collector builds its own Observation and Finding ids
# are random: id, created_at, observed_at and source. The runner may add `device_ref` and nothing else.

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from malware_fixtures import block_network, pe_bytes

ROOT = Path(__file__).resolve().parents[2]
VOLATILE = ('id', 'created_at', 'observed_at', 'source')


def comparable(finding: Finding, *, without_device: bool = False) -> str:
    data = json.loads(finding.model_dump_json())
    for key in VOLATILE:
        data.pop(key)
    if without_device:
        data['evidence']['details'].pop('device_ref', None)
    return json.dumps(data, sort_keys=True)


def as_set(findings, **kwargs) -> list[str]:
    return sorted(comparable(f, **kwargs) for f in findings)


# ---- malware.files

MARK_YARA, MARK_MODEL = b'ETIS-ENGINE-YARA-MARK', b'ETIS-ENGINE-MODEL-MARK'
YARA_RULES = {'yara/invented_engine.yar': '''
rule Invented_Engine_Rule : T1059_001 {
   meta:
      author = "Invented Engine Author"
      license = "Detection Rule License 1.1 https://github.com/SigmaHQ/Detection-Rule-License"
      mitre_att = "T1562.001, T1036.001, T1204.002, T1105"
   strings:
      $s = "ETIS-ENGINE-YARA-MARK"
   condition:
      $s
}
'''}


def malware_engine_and_tree(tmp_path):
    pytest.importorskip('yara')
    from app.engines.host.sigma_harness import TechniqueRemap
    from app.engines.malware.engine import MalwareFilesEngine, ModelLayer
    from app.engines.malware.hashlists import HashLayer, HashListSpec
    from app.engines.malware.paths import PathContext, PathPseudonymizer
    from app.engines.malware.yara_layer import build_pool

    remap_file = json.loads((ROOT / 'backend/tests/fixtures/attack-20.0-host-subset.json').read_text(encoding='utf-8'))
    remap = TechniqueRemap.from_objects(remap_file['objects'])
    profile = tmp_path / 'Users' / 'Invented-Agent-User'
    folder = profile / 'Downloads' / 'Invented-Agent-Folder'
    folder.mkdir(parents=True)
    context = PathContext({'profile': str(profile), 'downloads': str(profile / 'Downloads')}, lambda _: 'fixed')
    pseudonymizer = PathPseudonymizer(bytes(range(32)), context)

    data = pe_bytes('pe32') + MARK_YARA + b'\0' + MARK_MODEL + b'\0https://invented-agent.example/x\0'
    (folder / 'Invented-Agent-Name.exe').write_bytes(data)
    (folder / 'harmless.exe').write_bytes(pe_bytes('pe32') + b'harmless invented program')

    body = ('# invented list\n' + hashlib.sha256(data).hexdigest() + '\n').encode('ascii')
    path = tmp_path / 'invented-malicious.txt'
    path.write_bytes(body)
    spec = HashListSpec(name='invented-malicious', role='malicious', version='invented-1', path=str(path),
                        expected_size=len(body), expected_sha256=hashlib.sha256(body).hexdigest())
    extract = lambda d, info: SimpleNamespace(status='ok', vector=[0.9 if MARK_MODEL in d else 0.1],  # noqa: E731
                                              error_type=None)
    model = ModelLayer(model_id='invented-model', threshold=0.5, parity='verified', score=lambda v: v[0],
                       extract=extract)
    engine = MalwareFilesEngine(HashLayer.load([spec]), build_pool(YARA_RULES, (), 'c' * 40), model,
                                yara_lock_sha256='a' * 64, hashes_lock_sha256='b' * 64, remap=remap)
    return engine, SimpleNamespace(root=folder.parent.parent, context=context, pseudonymizer=pseudonymizer)


def test_parity_real_malware_engine_through_the_runner_matches_a_direct_scan(tmp_path, monkeypatch):
    block_network(monkeypatch)
    from app.engines.malware.engine import OBSERVATION_KIND
    from app.engines.malware.walker import walk
    from app.engines.registry import Observation

    engine, tree = malware_engine_and_tree(tmp_path)
    walked = walk(tree.root, recursive=True)
    direct = engine.scan(Observation(
        kind=OBSERVATION_KIND, source_ref='malware_scans:1', observed_at=datetime(2026, 11, 26, tzinfo=timezone.utc),
        data={'files': walked.files, 'pseudonymizer': tree.pseudonymizer, 'path_context': tree.context})).findings
    assert direct, 'the invented file must produce a finding, or this test proves nothing'

    collect = malware_collector([tree.root], engine=engine, pseudonymizer=tree.pseudonymizer,
                                path_context=tree.context, recursive=True)
    result = runner(**{'malware.files': collect}).run()

    assert result.dropped == {}, 'the real engine findings must pass the server privacy gate'
    assert as_set(result.findings, without_device=True) == as_set(direct, without_device=True)
    assert all(f.evidence.details['device_ref'] == DEVICE for f in result.findings)
    assert result.engine_versions == {'malware.files': engine.version}
    assert result.coverage.engines['malware.files'].sources['folder_1'].status == 'read'


# ---- network.windows

C2 = '203.0.113.66'
LOCK_SHA = 'f' * 64


def network_engine(tmp_path):
    from app.engines.network_windows.blocklists import Blocklists, ListSpec
    from app.engines.network_windows.engine import NetworkWindowsEngine, verify_manifest
    from network_windows_fixtures import write_shipped

    spec = ListSpec(name='feodo_tracker', url='https://feodotracker.abuse.ch/invented.txt',
                    fetched_at='2026-01-04T00:00:00Z', path=Path('invented.txt'), size=1, sha256='c' * 64, rows=1,
                    format='ip_lines')
    lists = Blocklists(lists={'feodo_tracker': spec}, ips={C2: ('feodo_tracker',)}, lock_sha256=LOCK_SHA)
    manifest = write_shipped(tmp_path, lists=[('feodo_tracker', LOCK_SHA)])
    return NetworkWindowsEngine(verify_manifest(manifest, tmp_path), lists=lists, popular_rank=lambda d: None)


def test_parity_real_network_engine_through_the_runner_matches_a_direct_import(tmp_path, monkeypatch):
    block_network(monkeypatch)
    from app.engines.network_windows import engine as nw
    from app.engines.network_windows.devices import pseudonymise
    from app.engines.network_windows.readers import read_import
    from app.engines.registry import Observation
    from network_windows_fixtures import firewall_line, write_firewall

    engine = network_engine(tmp_path)
    log = write_firewall(tmp_path / 'pfirewall.log', [
        firewall_line(src='192.168.44.10', dst=C2, dport='443'),
        firewall_line(time='10:05:00', src='192.168.44.10', dst='198.51.100.5', dport='443')])
    nets = ()
    tz = timezone(timedelta(hours=2))
    pseudo = Pseudonymizer(HOST_KEY)

    read = pseudonymise(read_import(firewall_logs=[log], local_nets=nets, local_tz=tz), pseudo, DEVICE_NAME)
    direct = engine.process(Observation(
        kind=nw.OBSERVATION_KIND, source_ref='network_windows_imports:1',
        observed_at=datetime(2026, 1, 5, tzinfo=timezone.utc),
        data={'read': read, 'local_nets': nets, 'indicator_domain_hashes': frozenset()})).findings
    assert direct, 'the invented firewall line to the invented blocklisted IP must produce a finding'

    from app.agent.runner import network_collector
    collect = network_collector(engine=engine, pseudonymizer=pseudo, firewall_logs=[log], device_name=DEVICE_NAME,
                                local_nets=nets, local_tz=tz)
    result = runner(**{'network.windows': collect}).run()

    assert result.dropped == {}, 'the real engine findings must pass the server privacy gate'
    assert as_set(result.findings) == as_set(direct)
    assert result.engine_versions == {'network.windows': engine.version}
    assert result.coverage.engines['network.windows'].sources['firewall_1'].status == 'read'


def test_the_network_collector_reports_an_unreadable_log_and_still_runs_the_readable_one(tmp_path, monkeypatch):
    block_network(monkeypatch)
    from app.agent.runner import network_collector
    from network_windows_fixtures import firewall_line, write_firewall

    engine = network_engine(tmp_path)
    good = write_firewall(tmp_path / 'pfirewall.log', [firewall_line(src='192.168.44.10', dst=C2, dport='443')])
    collect = network_collector(engine=engine, pseudonymizer=Pseudonymizer(HOST_KEY),
                                firewall_logs=[tmp_path / 'absent-pfirewall.log', good], device_name=DEVICE_NAME,
                                local_tz=timezone.utc)
    result = runner(**{'network.windows': collect}).run()
    sources = result.coverage.engines['network.windows'].sources
    assert sources['firewall_1'].status == 'unreadable_or_absent' and sources['firewall_2'].status == 'read'
    assert len(result.findings) >= 1 and result.dropped == {}