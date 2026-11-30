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