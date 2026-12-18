"""Producers of the host v1 step-9 gate inputs (design host-engine-v1 §4.3, §4.5, §4.7).

Every EVTX file, Sigma rule, manifest entry and test outcome here is invented at test time.
No attack sample, owner log or SigmaHQ rule is read.
"""
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from app.engines.host.sigma_harness import RuleFile, TechniqueRemap, build_candidates
from host_fixtures import event, write_evtx

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('host_gate_inputs', ROOT / 'evaluation/host_gate_inputs.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
FIXTURE = json.loads((ROOT / 'backend/tests/fixtures/attack-20.0-host-subset.json').read_text(encoding='utf-8'))
REMAP = TechniqueRemap.from_objects(FIXTURE['objects'])

RULE = """title: Invented failed logon rule
id: 00000000-0000-4000-8000-000000000901
status: test
level: medium
author: ETIS tests (invented rule)
tags:
  - attack.t1110.001
logsource:
  product: windows
  service: security
detection:
  sel:
    EventID: 4625
    TargetUserName: invented-target
  condition: sel
"""


def candidates():
    item = RuleFile(path='rules/windows/invented/failed.yml', text=RULE,
                    sha256=hashlib.sha256(RULE.encode()).hexdigest())
    selection = build_candidates([item], REMAP, 'invented-release')
    assert len(selection.candidates) == 1
    return selection.candidates


def failed(n, user='invented-target'):
    return event(4625, at=n, TargetUserSid='S-1-0-0', TargetUserName=user, TargetDomainName='INVENTED-PC',
                 LogonType=3, IpAddress='203.0.113.9', WorkstationName='INVENTED-WS')


@pytest.fixture
def files(tmp_path):
    brute = write_evtx(tmp_path / 'brute.evtx', [failed(i) for i in range(20)])      # H1 and Sigma rule
    quiet = write_evtx(tmp_path / 'quiet.evtx', [failed(0, 'invented-other')])       # nothing
    broken = tmp_path / 'broken.evtx'
    broken.write_bytes(b'not an evtx file')
    entry = lambda p, split='development': {'sha256': hashlib.sha256(p.read_bytes()).hexdigest(), 'split': split,
                                            'paths': [p.name], 'status': 'labelled', 'techniques': []}
    return tmp_path, entry(brute), entry(quiet), entry(broken)


def test_development_records_per_rule_alerted_samples(files):
    base, brute, quiet, broken = files
    result = tool.development([brute, quiet, broken], lambda e: base / e['paths'][0], candidates())
    assert result['samples'] == 3 and result['samples_parsed'] == 2
    assert result['parse_failures'] == {'evtx_corrupt': 1}
    assert result['rules']['H1']['alerted_samples'] == [brute['sha256']]
    sigma = result['rules']['sigma:00000000-0000-4000-8000-000000000901']
    assert sigma['alerted_samples'] == [brute['sha256']] and sigma['gate_techniques'] == ['T1110.001']
    assert sigma['level'] == 'medium' and sigma['author'] == 'ETIS tests (invented rule)'
    assert set(result['rules']) >= {'H1', 'H2', 'H3', 'H4', 'H6', 'H7', 'H8', 'H9', 'H10', 'H11', 'H12', 'H13'}
    assert result['rules']['H3']['alerted_samples'] == []


def test_development_refuses_report_half_and_hash_mismatch(files):
    base, brute, quiet, _ = files
    with pytest.raises(SystemExit, match='report_half_sample_requested'):
        tool.development([brute | {'split': 'report'}], lambda e: base / e['paths'][0], candidates())
    with pytest.raises(SystemExit, match='sample_hash_mismatch'):
        tool.development([brute | {'sha256': quiet['sha256']}], lambda e: base / e['paths'][0], candidates())


def test_development_output_is_accepted_by_the_gates(files):
    base, brute, quiet, _ = files
    result = tool.development([brute, quiet], lambda e: base / e['paths'][0], candidates())
    gates = tool._gates()
    manifest = {'samples': [brute, quiet]}
    native = gates.native_constants()
    pool = gates.candidates(result, native, frozenset(), gates.all_samples(manifest))
    assert pool['H1']['alerted'] == [brute['sha256']]


def test_pool_must_match_the_benign_measurement():
    pool = candidates()
    good = {'sigma_pool': {'candidates': 1}, 'sigma_visibility': {'sigma:' + pool[0].rule_id: {'status': 'visible'}}}
    tool.check_pool_matches_benign(pool, good)
    with pytest.raises(SystemExit, match='sigma_pool_differs'):
        tool.check_pool_matches_benign(pool, good | {'sigma_pool': {'candidates': 2}})


def test_test_names_map_to_native_rules():
    assert tool.rules_of_test('test_h1_needs_20_failures_for_one_account') == ('H1',)
    assert tool.rules_of_test('test_h3_and_h4') == ('H3', 'H4')
    assert tool.rules_of_test('test_h10_positives') == ('H10',) and tool.rules_of_test('test_h1x') == ()
    assert tool.rules_of_test('test_h6_and_h7_sources') == ('H6', 'H7')
    assert tool.rules_of_test('test_h12_negatives') == ('H12',)
    assert tool.rules_of_test('test_rule_table_matches_the_design') == ()


def test_unit_results_need_tests_and_all_passing():
    outcomes = {'test_h1_a': True, 'test_h1_b[x]': True, 'test_h2_a': True, 'test_h2_b[y]': False,
                'test_h6_and_h7_sources': True}
    assert tool.unit_results(outcomes, ('H1', 'H2', 'H6', 'H7', 'H9')) == {
        'H1': 'pass', 'H2': 'fail', 'H6': 'pass', 'H7': 'pass', 'H9': 'fail'}


def test_junit_outcomes():
    xml = ('<testsuites><testsuite><testcase name="test_h1_a"/><testcase name="test_h2_a"><failure/></testcase>'
           '<testcase name="test_h3_a"><skipped/></testcase></testsuite></testsuites>')
    assert tool.junit_outcomes(xml) == {'test_h1_a': True, 'test_h2_a': False, 'test_h3_a': False}


def test_cpu_parses_until_the_event_count_and_times_each_run(files):
    base, brute, quiet, broken = files
    paths = [base / e['paths'][0] for e in (brute, broken, quiet)]
    ticks = iter(range(100))
    result = tool.cpu(paths, candidates(), events=45, runs=5)
    assert result['events'] == 45 and len(result['runs_seconds']) == 5
    assert all(n >= 45 for n in result['events_parsed_per_run'])
    run = tool.cpu_run(paths, candidates(), 45, clock=lambda: next(ticks))
    assert run['seconds'] == 1 and run['events_parsed'] == 62 and run['files_parsed'] == 5
    with pytest.raises(SystemExit, match='cpu_no_readable_files'):
        tool.cpu_run([base / broken['paths'][0]], candidates(), 1)


# Amendment 5: quiet-machine check before the single gate 4 re-measurement (invented numbers only)

def test_amendment_5_refuses_a_busy_machine():
    with pytest.raises(SystemExit, match='cpu_machine_busy'):
        tool.require_quiet(measure=lambda: 42.0)


def test_amendment_5_accepts_a_quiet_machine_and_records_the_load():
    assert tool.require_quiet(measure=lambda: 3.5) == 3.5


def test_amendment_5_system_cpu_percent_uses_idle_and_total_times():
    samples = iter([(100, 200), (175, 300)])          # 75 idle out of 100 -> 25 % busy
    assert tool.system_cpu_percent(window=0, times=lambda: next(samples), sleep=lambda _s: None) == 25.0


def test_amendment_5_cpu_records_background_load_per_run(monkeypatch):
    monkeypatch.setattr(tool, 'cpu_run', lambda *a, **k: {'seconds': 1.0, 'events_parsed': 10, 'files_parsed': 1})
    loads = iter([2.0, 3.0])
    result = tool.cpu([], [], 10, 2, quiet=lambda: next(loads))
    assert result['amendment'] == 5 and result['background_cpu_percent_before_each_run'] == [2.0, 3.0]
    assert result['runs_seconds'] == [1.0, 1.0]


def test_without_amendment_5_flag_the_output_is_unchanged(monkeypatch):
    monkeypatch.setattr(tool, 'cpu_run', lambda *a, **k: {'seconds': 1.0, 'events_parsed': 10, 'files_parsed': 1})
    assert 'amendment' not in tool.cpu([], [], 10, 1)
