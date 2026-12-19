"""network.windows v1 gates and shipped-item manifest (design network-windows-v1 §4.3-§4.7, §4.11, §8.6; step 9).

Every aggregate and sample hash here is invented at test time. No owner log, attack sample,
blocklist content or measurement result is read; only the committed frozen files are hashed.
"""
import copy
import hashlib
import importlib.util
import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('network_gates', ROOT / 'evaluation/network_gates.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
CONSTANTS = tool.rule_constants()
REAL = tool.verify_frozen(ROOT)


def sha(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


DEV_DGA, DEV_OTHER, REP_DGA = sha('dev-dga'), sha('dev-other'), sha('rep-dga')
FROZEN = REAL | {'samples': frozenset({DEV_DGA, DEV_OTHER, REP_DGA}), 'report_samples': frozenset({REP_DGA})}


def frozen_with_expected(rule='N5', files=(DEV_DGA,)):
    expected = copy.deepcopy(REAL['expected'])
    expected['rules'][rule]['expected_development'] = list(files)
    return FROZEN | {'expected': expected}


def item(n=0, label='unexplained', medium=None, outside=0, **extra):
    """n findings on device-days with one label; `medium` of them medium-or-higher (default all)."""
    medium = n if medium is None else medium
    total = n + outside
    return {'findings': total, 'labels': {label: total} if total else {},
            'on_device_days': {'labels': {label: n} if n else {}, 'medium_or_higher_labels': {label: medium} if medium else {}},
            **extra}


def benign(device_days=14, lists=None, detections=None, not_run=None, **rules):
    """Invented owner-PC aggregates; every rule visible unless overridden (amendment 2, §4.12)."""
    return {'corpus': tool.CORPUS, 'device_days': device_days, 'rules': rules, 'lists': lists or {},
            'coverage': {'detections': {r: 'visible' for r in tool.RULES} | {'N2': 'inactive'} | (detections or {}),
                         'not_run': {'N2': 'inactive_in_v1'} | (not_run or {})}}


def development(**alerted):
    return {'rules': {rule: {'alerted_samples': list(alerted.get(rule, []))} for rule in tool.RULES}}


def unit_tests(**extra):
    return {rule: 'pass' for rule in tool.RULES} | extra


CPU_OK = {'dns_events': 1_000_000, 'firewall_lines': 1_000_000, 'warmup_seconds': 95.0,
          'runs_seconds': [80.0, 81.5, 79.0, 83.2, 82.0]}


def run(benign_agg=None, dev=None, tests=None, cpu=CPU_OK, frozen=FROZEN, constants=CONSTANTS):
    return tool.select(benign_agg or benign(), dev or development(), tests or unit_tests(), cpu, frozen, constants)


def shipped(result):
    return {r['id'] for r in result['rules']}


def excluded(result):
    return {e['id']: e['reason'] for e in result['excluded']}


# Frozen inputs -------------------------------------------------------------------------------

def test_committed_frozen_files_verify():
    assert REAL['selection_rule_sha256'] == '16cd3669f84b151754f2118db3e5dc82db4253ca74040868684242f3c70e8c78'
    assert REAL['expected_detections_sha256'] == '521dffa13c9df0919eeb6795fe5814cccb1e85fd324fab30b04364d008fe0836'
    assert REAL['lock_sha256'] == '692d3197a7aadbeae5a7803dbc7578395d1d041244ee1b77fb6765a535260b6c'
    assert REAL['lists'] == ['feodo_tracker']


@pytest.fixture
def frozen_copy(tmp_path):
    for rel in (f'{tool.REPORT}/FREEZE.json', f'{tool.REPORT}/{tool.RULE_FILE}', f'{tool.REPORT}/{tool.EXPECTED_FILE}',
                tool.LOCK_FILE, tool.HOST_MANIFEST):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, tmp_path / rel)
    return tmp_path


@pytest.mark.parametrize('rel, code', [
    (f'{tool.REPORT}/{tool.RULE_FILE}', 'selection_rule_mismatch'),
    (f'{tool.REPORT}/{tool.EXPECTED_FILE}', 'expected_detections_mismatch'),
    (tool.LOCK_FILE, 'blocklist_lock_mismatch'),
    (tool.HOST_MANIFEST, 'host_technique_manifest_mismatch'),
])
def test_refuses_any_edited_frozen_file(frozen_copy, rel, code):
    path = frozen_copy / rel
    path.write_bytes(path.read_bytes() + b' ')
    with pytest.raises(tool.GateError, match=code):
        tool.verify_frozen(frozen_copy)


def test_refuses_missing_freeze_and_inconsistent_amendment(frozen_copy):
    path = frozen_copy / tool.REPORT / 'FREEZE.json'
    freeze = json.loads(path.read_text(encoding='utf-8'))
    freeze['amendments'] = [{'selection_rule_sha256': 'f' * 64}]
    path.write_text(json.dumps(freeze), encoding='utf-8')
    with pytest.raises(tool.GateError, match='freeze_amendment_mismatch'):
        tool.verify_frozen(frozen_copy)
    path.unlink()
    with pytest.raises(tool.GateError, match='freeze_missing'):
        tool.verify_frozen(frozen_copy)


def test_main_refuses_before_reading_any_input(frozen_copy, monkeypatch, tmp_path):
    (frozen_copy / tool.REPORT / tool.RULE_FILE).write_text('edited', encoding='utf-8')
    monkeypatch.setattr(tool, 'ROOT', frozen_copy)
    missing = str(tmp_path / 'does-not-exist.json')
    with pytest.raises(tool.GateError, match='selection_rule_mismatch'):
        tool.main(['--benign', missing, '--development', missing, '--unit-tests', missing, '--cpu', missing,
                   '--out', str(tmp_path / 'out.json')])
    assert not (tmp_path / 'out.json').exists()


def test_n4_threshold_must_equal_the_frozen_one():
    changed = copy.deepcopy(CONSTANTS)
    changed['N4']['threshold'] = 0.98
    with pytest.raises(tool.GateError, match='n4_threshold_changed'):
        run(constants=changed)


# Gate 1 (and gate 5 for N4) ------------------------------------------------------------------

@pytest.mark.parametrize('days, limit', [(1, 0), (6, 0), (7, 1), (13, 1), (14, 2), (21, 3)])
def test_gate1_limit(days, limit):
    assert tool.gate1_limit(days) == limit


@pytest.mark.parametrize('days, n, ships', [(6, 0, True), (6, 1, False), (7, 1, True), (7, 2, False),
                                            (14, 2, True), (14, 3, False)])
def test_gate1_edges_per_rule(days, n, ships):
    result = run(benign(days, N6=item(n)))
    assert ('N6' in shipped(result)) is ships
    if not ships:
        assert excluded(result)['N6'] == 'gate1_false_alarms'


@pytest.mark.parametrize('n, ships', [(2, True), (3, False)])
def test_gate5_n4_ships_only_if_gate1_holds(n, ships):
    result = run(benign(14, N4=item(n, medium=0)))
    assert ('N4' in shipped(result)) is ships
    if not ships:
        assert excluded(result)['N4'] == 'gate5_n4_false_alarms'


def test_outside_device_day_findings_do_not_count():
    assert 'N6' in shipped(run(benign(7, N6=item(1, outside=4))))


def test_benign_explained_counts_suspected_malicious_does_not_for_behavioural_rules():
    result = run(benign(7, N6=item(1, label='benign_explained'), N7=item(3, label='suspected_malicious', medium=0)))
    assert {'N6', 'N7'} <= shipped(result)
    assert result['suspected_malicious_alerts'] == 3 and 'contaminated' in result['contamination_note']


@pytest.mark.parametrize('confirmed, ships', [(3, True), (2, True), (1, False), (0, False)])  # 3 suspected; limit 1
def test_blocklist_suspected_counts_as_unexplained_without_security_product(confirmed, ships):
    lists = {'feodo_tracker': item(3, label='suspected_malicious', security_product_confirmed=confirmed)}
    rules = {'N1': item(3, label='suspected_malicious', security_product_confirmed=confirmed)}
    result = run(benign(7, lists=lists, **rules))
    assert ('N1' in shipped(result)) is ships
    assert bool(result['lists']) is ships
    if not ships:
        assert excluded(result)['feodo_tracker'] == 'gate1_false_alarms'
        assert result['suspected_malicious_alerts'] == 2 * confirmed


def test_security_product_field_only_on_blocklist_items():
    with pytest.raises(tool.GateError, match='benign_item_invalid:N6'):
        run(benign(7, N6=item(1, security_product_confirmed=0)))
    with pytest.raises(tool.GateError, match='benign_item_invalid:N1'):
        run(benign(7, N1=item(1, label='suspected_malicious', security_product_confirmed=2)))


@pytest.mark.parametrize('entry, code', [
    ({'findings': 1, 'labels': {'pending': 1}, 'on_device_days': {'labels': {}, 'medium_or_higher_labels': {}}},
     'labels_pending:N6'),
    ({'findings': 1, 'labels': {'harmless': 1}, 'on_device_days': {'labels': {}, 'medium_or_higher_labels': {}}},
     'labels_invalid:N6'),
    ({'findings': 2, 'labels': {'unexplained': 1}, 'on_device_days': {'labels': {}, 'medium_or_higher_labels': {}}},
     'benign_item_invalid:N6'),
    ({'findings': 1, 'labels': {'unexplained': 1},
      'on_device_days': {'labels': {'unexplained': 2}, 'medium_or_higher_labels': {}}}, 'benign_item_invalid:N6'),
    ({'findings': 1, 'labels': {'unexplained': 1},
      'on_device_days': {'labels': {'unexplained': 1}, 'medium_or_higher_labels': {'unexplained': 2}}},
     'benign_item_invalid:N6'),
    ({'findings': 1, 'labels': {'unexplained': 1}}, 'benign_item_invalid:N6'),
])
def test_invalid_or_unlabelled_benign_items_are_refused(entry, code):
    with pytest.raises(tool.GateError, match=code):
        run(benign(14, N6=entry))


@pytest.mark.parametrize('agg, code', [
    ({'device_days': 0, 'rules': {}}, 'benign_invalid'),
    ({'rules': {}}, 'benign_invalid'),
    ({'device_days': 14, 'corpus': 'team VMs'}, 'benign_corpus_unexpected'),
    ({'device_days': 14, 'rules': {'N2': item(0)}}, 'benign_item_not_in_pool:N2'),
    ({'device_days': 14, 'lists': {'ssl_blacklist': item(0)}}, 'benign_item_not_in_pool:ssl_blacklist'),
])
def test_benign_shape_is_checked(agg, code):
    with pytest.raises(tool.GateError, match=code):
        run(agg)


def test_list_alerts_cannot_exceed_n1_alerts():
    with pytest.raises(tool.GateError, match='list_alerts_exceed_n1:feodo_tracker'):
        run(benign(14, lists={'feodo_tracker': item(1)}))


# Gate 2 ------------------------------------------------------------------------------------------

def test_frozen_manifest_has_no_expected_sample_so_every_rule_ships_unvalidated():
    result = run()
    assert shipped(result) == set(tool.RULES)
    assert all(r['validation'] == 'unvalidated_on_samples' and r['confidence_cap'] == 'single_signal'
               for r in result['rules'])


@pytest.mark.parametrize('status', ['fail', None])
def test_rule_without_expected_file_needs_passing_unit_tests(status):
    tests = unit_tests()
    if status is None:
        tests.pop('N8')
    else:
        tests['N8'] = status
    assert excluded(run(tests=tests))['N8'] == 'gate2_evidence'


def test_rule_with_expected_file_must_alert_on_it():
    frozen = frozen_with_expected()
    result = run(dev=development(N5=[DEV_DGA]), frozen=frozen)
    n5 = next(r for r in result['rules'] if r['id'] == 'N5')
    assert n5['validation'] == 'samples' and 'confidence_cap' not in n5
    result = run(dev=development(N5=[DEV_OTHER]), tests=unit_tests(N5='pass'), frozen=frozen)
    assert excluded(result)['N5'] == 'gate2_evidence'


def test_report_half_and_unknown_samples_are_refused():
    with pytest.raises(tool.GateError, match='report_half_sample_in_selection:N7'):
        run(dev=development(N7=[REP_DGA]))
    with pytest.raises(tool.GateError, match='unknown_sample:N7'):
        run(dev=development(N7=[sha('never-seen')]))


def test_n2_is_not_a_candidate():
    with pytest.raises(tool.GateError, match='rule_not_candidate:N2'):
        tool.gate2('N2', REAL['expected'], [], 'pass')
    dev = development()
    dev['rules']['N2'] = {'alerted_samples': []}
    with pytest.raises(tool.GateError, match='development_invalid'):
        run(dev=dev)


# Lists ride on N1 --------------------------------------------------------------------------------

def test_list_ships_with_n1_and_carries_lock_and_licence():
    result = run()
    assert result['lists'] == [{'name': 'feodo_tracker', 'lock_sha256': REAL['lock_sha256'],
                                'licence': 'CC0 (abuse.ch terms of use §3.4)'}]


def test_list_does_not_ship_without_n1_and_n1_not_without_a_list():
    result = run(tests=unit_tests(N1='fail'))
    assert not result['lists'] and excluded(result)['feodo_tracker'] == 'n1_not_shipped'
    result = run(benign(7, lists={'feodo_tracker': item(2)}, N1=item(2)))
    assert 'N1' in excluded(result) and not result['lists']


# Gate 3 ------------------------------------------------------------------------------------------

def test_shipped_set_at_the_limit_ships_everything():
    # N = 7: seven items at 1 medium-or-higher each = 7 <= 7 (N4 at 0).
    rules = {r: item(1) for r in ('N1', 'N3', 'N5', 'N6', 'N7', 'N8', 'N9')}
    result = run(benign(7, lists={'feodo_tracker': item(1)}, **rules))
    assert shipped(result) == set(tool.RULES) and result['gates']['gate3_total_shipped'] == 7


def test_shipped_set_over_the_limit_removes_n4_first_of_ties():
    rules = {r: item(1) for r in tool.RULES}
    result = run(benign(7, lists={'feodo_tracker': item(1)}, **rules))
    assert result['gate3_removed_in_order'] == ['N4'] and excluded(result)['N4'] == 'gate3_shipped_set'


def test_low_severity_findings_are_not_counted_by_gate3():
    rules = {r: item(1, medium=0) for r in tool.RULES}
    result = run(benign(7, lists={'feodo_tracker': item(1, medium=0)}, **rules))
    assert result['gates']['gate3_total_shipped'] == 0 and not result['gate3_removed_in_order']


def _items(**counts):
    return [{'id': k, 'gate3_count': v} for k, v in counts.items()]


def test_gate3_descending_count_then_behavioural_before_list_rules():
    kept, removed = tool.reduce_shipped_set(_items(N1=2, N5=2, N3=1), 3)
    assert [r['id'] for r in removed] == ['N5'] and {r['id'] for r in kept} == {'N1', 'N3'}
    kept, removed = tool.reduce_shipped_set(_items(N1=3, N5=2, N4=2), 3)
    assert [r['id'] for r in removed] == ['N1', 'N4']


def test_gate3_tie_that_decides_the_set_stops_and_one_that_does_not_is_fine():
    with pytest.raises(tool.GateError, match='gate3_tie_unresolved'):
        tool.reduce_shipped_set(_items(N5=2, N6=2, N1=1), 3)
    kept, removed = tool.reduce_shipped_set(_items(N5=2, N6=2, N1=1), 1)
    assert [r['id'] for r in removed] == ['N5', 'N6'] and [r['id'] for r in kept] == ['N1']


def test_removing_n1_at_gate3_removes_its_list():
    kept, removed = tool.reduce_shipped_set(_items(N1=3, N5=1), 1)
    assert [r['id'] for r in removed] == ['N1']


# Gate 4 ------------------------------------------------------------------------------------------

@pytest.mark.parametrize('slowest, ships', [(120.0, True), (120.01, False)])
def test_gate4_edge(slowest, ships):
    cpu = CPU_OK | {'runs_seconds': [10.0, slowest, 11.0, 12.0, 13.0]}
    result = run(cpu=cpu)
    assert result['gates']['gate4']['p95_seconds'] == slowest
    assert (result['status'] == 'shipped') is ships
    if not ships:
        assert not result['rules'] and not result['lists']
        assert set(excluded(result).values()) == {'gate4_cpu_limit'}


@pytest.mark.parametrize('change', [
    {'runs_seconds': [1.0] * 4}, {'runs_seconds': [1.0] * 6}, {'dns_events': 999_999},
    {'firewall_lines': 10}, {'warmup_seconds': None}, {'runs_seconds': [1.0, 1.0, 1.0, 1.0, float('inf')]},
])
def test_gate4_input_is_checked(change):
    cpu = {k: v for k, v in (CPU_OK | change).items() if v is not None}
    with pytest.raises(tool.GateError, match='cpu_invalid'):
        run(cpu=cpu)


# Output (§4.7) and the engine's manifest reader -------------------------------------------------

def test_output_is_accepted_by_the_engine_manifest_reader(tmp_path):
    """The gate output verifies in the engine against an invented FREEZE.json of the real shape."""
    from app.engines.network_windows import engine
    result = run()
    report = tmp_path / tool.REPORT
    report.mkdir(parents=True)
    shutil.copyfile(ROOT / tool.REPORT / tool.RULE_FILE, report / tool.RULE_FILE)
    (report / 'FREEZE.json').write_text(
        json.dumps({'files': {tool.RULE_FILE: {'sha256': REAL['selection_rule_sha256']}}}), encoding='utf-8')
    path = tmp_path / 'shipped.json'
    path.write_text(json.dumps(result, ensure_ascii=False), encoding='utf-8')
    verified = engine.verify_manifest(path, root=tmp_path)
    assert verified.rules == {r: 'unvalidated_on_samples' for r in tool.RULES}
    assert verified.lists == {'feodo_tracker': REAL['lock_sha256']}


def test_output_verifies_against_the_committed_freeze(tmp_path):
    """Amendment 1 (2026-11-30): the engine reads the rule hash where FREEZE.json stores it."""
    from app.engines.network_windows import engine
    path = tmp_path / 'shipped.json'
    path.write_text(json.dumps(run(), ensure_ascii=False), encoding='utf-8')
    verified = engine.verify_manifest(path, root=ROOT)
    assert verified.rules == {r: 'unvalidated_on_samples' for r in tool.RULES}
    assert verified.lists == {'feodo_tracker': REAL['lock_sha256']}


def test_main_writes_manifest_from_invented_inputs(tmp_path):
    paths = {}
    for name, value in (('benign', benign()), ('development', development()), ('unit-tests', unit_tests()),
                        ('cpu', CPU_OK)):
        paths[name] = tmp_path / f'{name}.json'
        paths[name].write_text(json.dumps(value), encoding='utf-8')
    out = tmp_path / 'shipped.json'
    assert tool.main([f'--{k}={v}' for k, v in paths.items()] + ['--out', str(out)]) == 0
    manifest = json.loads(out.read_text(encoding='utf-8'))
    assert manifest['schema'] == 'network-windows-shipped-v1' and manifest['status'] == 'shipped'
    assert manifest['rules'][0]['constants'] == CONSTANTS[manifest['rules'][0]['id']]


# Amendment 2 (§4.12): rules that could not run on the benign corpus -------------------------

def test_a_rule_whose_source_is_not_visible_is_reported_and_never_shipped():
    result = run(benign(detections={'N6': 'not_visible', 'N7': 'not_visible'},
                        not_run={'N6': 'not_visible', 'N7': 'not_visible'}))
    assert not {'N6', 'N7'} & shipped(result)
    assert excluded(result)['N6'] == excluded(result)['N7'] == 'not_visible_on_benign_corpus'
    assert [e['id'] for e in result['not_visible']] == ['N6', 'N7']


def test_a_rule_that_did_not_run_for_a_missing_input_is_never_shipped():
    result = run(benign(not_run={'N3': 'indicator_store_unavailable'}))
    assert 'N3' not in shipped(result)
    assert result['not_visible'] == [{'id': 'N3', 'reason': 'indicator_store_unavailable'}]


def test_lists_follow_n1_visibility():
    result = run(benign(detections={'N1': 'not_visible'}, not_run={'N1': 'not_visible'}))
    assert 'N1' not in shipped(result) and result['lists'] == []
    assert excluded(result)['feodo_tracker'] == 'not_visible_on_benign_corpus'


@pytest.mark.parametrize('status', ['partial', 'no_baseline'])
def test_partial_coverage_and_an_n7_that_ran_without_baseline_are_visible(status):
    result = run(benign(detections={'N7': status}))
    assert 'N7' in shipped(result) and result['not_visible'] == []


@pytest.mark.parametrize('change, code', [
    (lambda a: a.pop('coverage'), 'coverage_missing'),
    (lambda a: a['coverage'].pop('not_run'), 'coverage_missing'),
    (lambda a: a['coverage']['detections'].pop('N8'), 'coverage_missing:N8'),
])
def test_missing_coverage_stops_the_gates(change, code):
    agg = benign()
    change(agg)
    with pytest.raises(tool.GateError, match=code):
        run(agg)


def test_the_amendment_text_and_record_are_checked(frozen_copy):
    report = frozen_copy / tool.REPORT
    for path in sorted((ROOT / tool.REPORT).glob('amendment-*.md')):
        shutil.copyfile(path, report / path.name)
    assert tool.verify_frozen(frozen_copy)
    (report / 'amendment-2.md').write_text('edited', encoding='utf-8')
    with pytest.raises(tool.GateError, match='amendment_file_mismatch'):
        tool.verify_frozen(frozen_copy)
    freeze = json.loads((report / 'FREEZE.json').read_text(encoding='utf-8'))
    freeze['amendments'] = freeze['amendments'][:1]
    (report / 'FREEZE.json').write_text(json.dumps(freeze), encoding='utf-8')
    with pytest.raises(tool.GateError, match='amendment_2_missing'):
        tool.verify_frozen(frozen_copy)


def test_amendment_2_is_recorded_before_any_measurement():
    freeze = json.loads((ROOT / tool.REPORT / 'FREEZE.json').read_text(encoding='utf-8'))
    entry = next(a for a in freeze['amendments'] if a['amendment'] == 2)
    assert entry['measurements_before_amendment'] == 'none' and entry['date'] == '2026-11-30'
    assert entry['selection_rule_sha256'] == freeze['files']['selection_rule.md']['sha256']
    assert 'Before any measurement' in (ROOT / tool.REPORT / entry['file']).read_text(encoding='utf-8')

def test_amendment_3_is_recorded_before_any_measurement_and_keeps_the_rule():
    freeze = json.loads((ROOT / tool.REPORT / 'FREEZE.json').read_text(encoding='utf-8'))
    entry = next(a for a in freeze['amendments'] if a['amendment'] == 3)
    assert entry['measurements_before_amendment'] == 'none' and entry['date'] == '2026-12-19'
    assert entry['selection_rule_sha256'] == freeze['files']['selection_rule.md']['sha256']
    assert 'inputs' not in entry                     # no code or frozen input changes
    assert 'Before any measurement' in (ROOT / tool.REPORT / entry['file']).read_text(encoding='utf-8')
