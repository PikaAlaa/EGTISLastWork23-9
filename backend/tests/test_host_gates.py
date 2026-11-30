"""Host engine v1 gates and shipped-rule manifest (design host-engine-v1 §4.5-§4.8, §8.5; step 9).

Every aggregate, sample hash and Sigma rule here is invented at test time. No owner log,
attack sample or measurement result is read; only the committed frozen rule files are hashed.
"""
import hashlib
import importlib.util
import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('host_gates', ROOT / 'evaluation/host_gates.py')
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)
NATIVE = tool.native_constants()


def sha(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


# Invented manifest: development files for T1110.001 and T1485 (sub-technique test), one
# report file, one unlabelled development file.
DEV_BRUTE, DEV_PARENT, DEV_LOGCLR, DEV_UNLABELLED, REP_BRUTE = (
    sha('dev-brute'), sha('dev-parent'), sha('dev-logclear'), sha('dev-unlabelled'), sha('rep-brute'))
MANIFEST = {'samples': [
    {'sha256': DEV_BRUTE, 'split': 'development', 'status': 'labelled', 'techniques': ['T1110.001']},
    {'sha256': DEV_PARENT, 'split': 'development', 'status': 'labelled', 'techniques': ['T1110']},
    {'sha256': DEV_LOGCLR, 'split': 'development', 'status': 'labelled', 'techniques': ['T1685.001']},
    {'sha256': DEV_UNLABELLED, 'split': 'development', 'status': 'excluded', 'techniques': []},
    {'sha256': REP_BRUTE, 'split': 'report', 'status': 'labelled', 'techniques': ['T1110.001']},
]}
FROZEN = {'selection_rule_sha256': '0' * 64, 'technique_manifest_sha256': '1' * 64, 'manifest': MANIFEST}
SIGMA = 'sigma:00000000-0000-0000-0000-00000000000a'
SIGMA_B = 'sigma:00000000-0000-0000-0000-00000000000b'


def sigma_entry(level='high', techniques=('T1059.001',), alerted=()):
    return {'level': level, 'path': 'rules/windows/invented_rule.yml', 'author': 'Invented Author',
            'file_sha256': sha('invented-rule-file'), 'gate_techniques': list(techniques),
            'alerted_samples': list(alerted)}


def development(**extra):
    rules = {rule: {'alerted_samples': []} for rule in tool.NATIVE_IDS}
    rules['H1'] = {'alerted_samples': [DEV_BRUTE]}
    rules['H8'] = {'alerted_samples': [DEV_LOGCLR]}
    rules.update(extra)
    return {'rules': rules}


def unit_tests(**extra):
    return {rule: 'pass' for rule in [*tool.NATIVE_IDS, SIGMA, SIGMA_B]} | extra


def benign(host_days=14, coverage=None, sigma_visibility=None, **rules):
    """Invented owner-PC aggregates; every rule visible unless overridden (amendment 4, §4.9)."""
    return {'corpus': tool.CORPUS, 'host_days': host_days, 'rules': rules,
            'coverage': {r: {'status': 'visible'} for r in tool.NATIVE_IDS} | (coverage or {}),
            'sigma_visibility': {s: {'status': 'visible'} for s in (SIGMA, SIGMA_B)} | (sigma_visibility or {})}


def alerts(level, n, label='unexplained', outside=0):
    return {'level': level, 'findings': n + outside, 'on_host_days': n, 'outside_host_days': outside,
            'labels': {label: n + outside} if n + outside else {}}


CPU_OK = {'events': 100_000, 'runs_seconds': [41.0, 42.5, 40.2, 43.9, 44.0]}


def run(benign_agg=None, dev=None, tests=None, cpu=CPU_OK):
    return tool.select(benign_agg or benign(), dev or development(), tests or unit_tests(), cpu, FROZEN, NATIVE)


def shipped_ids(result):
    return {r['id'] for r in result['native_rules'] + result['sigma_rules']}


def excluded(result):
    return {e['id']: e['reason'] for e in result['excluded']}


# Frozen rule check -------------------------------------------------------------------------

def test_committed_rule_and_manifest_verify_against_freeze():
    frozen = tool.verify_frozen(ROOT)
    assert frozen['selection_rule_sha256'] == '56fefddfaf53d653d644e517f0f815ee67099441b57c11a868dfd1adabc9d6a4'
    assert frozen['technique_manifest_sha256'] == 'c712a26d7944c201fbcef0028d234acfad712b89bcebc6c45783d535311f4c74'


@pytest.fixture
def frozen_copy(tmp_path):
    report = tmp_path / tool.REPORT
    report.mkdir(parents=True)
    for name in ('FREEZE.json', tool.RULE_FILE, tool.MANIFEST_FILE):
        shutil.copyfile(ROOT / tool.REPORT / name, report / name)
    return tmp_path, report


def test_refuses_edited_rule(frozen_copy):
    root, report = frozen_copy
    (report / tool.RULE_FILE).write_bytes((report / tool.RULE_FILE).read_bytes() + b' ')
    with pytest.raises(tool.GateError, match='selection_rule_mismatch'):
        tool.verify_frozen(root)


def test_refuses_edited_technique_manifest(frozen_copy):
    root, report = frozen_copy
    (report / tool.MANIFEST_FILE).write_bytes((report / tool.MANIFEST_FILE).read_bytes() + b'\n')
    with pytest.raises(tool.GateError, match='technique_manifest_mismatch'):
        tool.verify_frozen(root)


def test_refuses_missing_freeze_and_inconsistent_amendment(frozen_copy):
    root, report = frozen_copy
    freeze = json.loads((report / 'FREEZE.json').read_text(encoding='utf-8'))
    freeze['amendments'][-1]['selection_rule_sha256'] = 'f' * 64
    (report / 'FREEZE.json').write_text(json.dumps(freeze), encoding='utf-8')
    with pytest.raises(tool.GateError, match='freeze_amendment_mismatch'):
        tool.verify_frozen(root)
    (report / 'FREEZE.json').unlink()
    with pytest.raises(tool.GateError, match='freeze_missing'):
        tool.verify_frozen(root)


def test_main_refuses_before_reading_any_input(frozen_copy, monkeypatch, tmp_path):
    root, report = frozen_copy
    (report / tool.RULE_FILE).write_text('edited', encoding='utf-8')
    monkeypatch.setattr(tool, 'ROOT', root)
    missing = str(tmp_path / 'does-not-exist.json')
    with pytest.raises(tool.GateError, match='selection_rule_mismatch'):
        tool.main(['--benign', missing, '--development', missing, '--unit-tests', missing, '--cpu', missing,
                   '--out', str(tmp_path / 'out.json')])
    assert not (tmp_path / 'out.json').exists()


def test_main_writes_manifest_from_invented_inputs(tmp_path):
    paths = {}
    # The committed technique manifest is used here, so no invented sample hash appears.
    no_alerts = {'rules': {rule: {'alerted_samples': []} for rule in tool.NATIVE_IDS}}
    for name, value in (('benign', benign()), ('development', no_alerts), ('unit-tests', unit_tests()),
                        ('cpu', CPU_OK)):
        paths[name] = tmp_path / f'{name}.json'
        paths[name].write_text(json.dumps(value), encoding='utf-8')
    out = tmp_path / 'shipped.json'
    assert tool.main([f'--{k}={v}' for k, v in paths.items()] + ['--out', str(out)]) == 0
    manifest = json.loads(out.read_text(encoding='utf-8'))
    assert manifest['schema'] == 'host-shipped-v1' and manifest['status'] == 'shipped'
    assert manifest['selection_rule']['sha256'] == tool.verify_frozen(ROOT)['selection_rule_sha256']


# Gate 1: floor(N / 7) per rule ----------------------------------------------------------------

@pytest.mark.parametrize('host_days, limit', [(1, 0), (6, 0), (7, 1), (13, 1), (14, 2), (20, 2), (21, 3)])
def test_gate1_limit(host_days, limit):
    assert tool.gate1_limit(host_days) == limit


@pytest.mark.parametrize('host_days, n, ships', [
    (6, 0, True), (6, 1, False), (7, 1, True), (7, 2, False), (14, 2, True), (14, 3, False)])
def test_gate1_edges(host_days, n, ships):
    result = run(benign(host_days, H3=alerts('medium', n)))
    assert ('H3' in shipped_ids(result)) is ships
    if not ships:
        assert excluded(result)['H3'] == 'gate1_false_alarms'


def test_benign_explained_and_unexplained_count_suspected_does_not():
    agg = benign(7, H3={'level': 'medium', 'findings': 2, 'on_host_days': 2, 'outside_host_days': 0,
                        'labels': {'benign_explained': 1, 'unexplained': 1}},
                 H4={'level': 'high', 'findings': 5, 'on_host_days': 5, 'outside_host_days': 0,
                     'labels': {'suspected_malicious': 4, 'benign_explained': 1}})
    result = run(agg)
    assert excluded(result)['H3'] == 'gate1_false_alarms'
    assert 'H4' in shipped_ids(result)
    assert result['suspected_malicious_alerts'] == 4 and 'contaminated' in result['contamination_note']


def test_no_suspected_alerts_means_no_contamination_note():
    assert run()['contamination_note'] is None


def test_findings_outside_host_days_do_not_count():
    result = run(benign(7, H3=alerts('medium', 1, outside=5)))
    assert 'H3' in shipped_ids(result)


def test_split_labels_with_outside_findings_need_on_host_day_counts():
    entry = {'level': 'medium', 'findings': 3, 'on_host_days': 2, 'outside_host_days': 1,
             'labels': {'unexplained': 2, 'suspected_malicious': 1}}
    with pytest.raises(tool.GateError, match='labels_on_host_days_ambiguous:H3'):
        run(benign(7, H3=entry))
    entry['labels_on_host_days'] = {'unexplained': 1, 'suspected_malicious': 1}
    assert 'H3' in shipped_ids(run(benign(7, H3=entry)))
    entry['labels_on_host_days'] = {'unexplained': 2}
    assert excluded(run(benign(7, H3=entry)))['H3'] == 'gate1_false_alarms'


@pytest.mark.parametrize('entry, code', [
    ({'level': 'medium', 'findings': 1, 'on_host_days': 1, 'outside_host_days': 0, 'labels': {'pending': 1}},
     'labels_pending:H3'),
    ({'level': 'medium', 'findings': 1, 'on_host_days': 1, 'outside_host_days': 0, 'labels': {'harmless': 1}},
     'labels_invalid:H3'),
    ({'level': 'medium', 'findings': 2, 'on_host_days': 1, 'outside_host_days': 0, 'labels': {'unexplained': 2}},
     'benign_rule_invalid:H3'),
    ({'level': 'medium', 'findings': 2, 'on_host_days': 2, 'outside_host_days': 0, 'labels': {'unexplained': 1}},
     'benign_rule_invalid:H3'),
    ({'level': 'high', 'findings': 0, 'on_host_days': 0, 'outside_host_days': 0, 'labels': {}},
     'benign_level_mismatch:H3'),
])
def test_invalid_or_unlabelled_benign_aggregates_are_refused(entry, code):
    with pytest.raises(tool.GateError, match=code):
        run(benign(14, H3=entry))


@pytest.mark.parametrize('agg, code', [
    ({'host_days': 0, 'rules': {}}, 'benign_invalid'),
    ({'rules': {}}, 'benign_invalid'),
    ({'host_days': 14, 'rules': {}, 'corpus': 'team VMs'}, 'benign_corpus_unexpected'),
    ({'host_days': 14, 'rules': {'H5': alerts('high', 0)}}, 'benign_rule_not_in_pool:H5'),
])
def test_benign_shape_is_checked(agg, code):
    with pytest.raises(tool.GateError, match=code):
        run(agg)


# Gate 2: evidence ------------------------------------------------------------------------------

def test_rule_with_matching_development_file_must_alert_on_it():
    result = run()
    h1 = next(r for r in result['native_rules'] if r['id'] == 'H1')
    assert h1['validation'] == 'samples' and 'confidence_cap' not in h1
    result = run(dev=development(H1={'alerted_samples': []}))
    assert excluded(result)['H1'] == 'gate2_evidence'


def test_unit_tests_do_not_rescue_a_rule_that_misses_its_expected_file():
    result = run(dev=development(H1={'alerted_samples': [DEV_PARENT]}), tests=unit_tests(H1='pass'))
    assert excluded(result)['H1'] == 'gate2_evidence'


def test_parent_technique_never_matches_sub_technique():
    # DEV_PARENT carries T1110 only; a Sigma rule tagged T1110.001 is obliged by DEV_BRUTE, not by it.
    assert tool.expected_files(['T1110.001'], tool.development_samples(MANIFEST)) == {DEV_BRUTE}
    assert tool.expected_files(['T1110'], tool.development_samples(MANIFEST)) == {DEV_PARENT}
    assert tool.expected_files(['T1110.003'], tool.development_samples(MANIFEST)) == set()


def test_any_gate_technique_of_h8_creates_the_obligation():
    assert 'H8' in shipped_ids(run())   # DEV_LOGCLR carries T1685.001, H8's second gate technique
    assert excluded(run(dev=development(H8={'alerted_samples': []})))['H8'] == 'gate2_evidence'


def test_report_half_never_counts_as_evidence():
    with pytest.raises(tool.GateError, match='report_half_sample_in_selection:H1'):
        run(dev=development(H1={'alerted_samples': [DEV_BRUTE, REP_BRUTE]}))


def test_unknown_sample_is_refused_unlabelled_development_sample_is_kept():
    with pytest.raises(tool.GateError, match='unknown_sample:H2'):
        run(dev=development(H2={'alerted_samples': [sha('never-seen')]}))
    assert 'H2' in shipped_ids(run(dev=development(H2={'alerted_samples': [DEV_UNLABELLED]})))


@pytest.mark.parametrize('status, ships', [('pass', True), ('fail', False), (None, False)])
def test_rule_without_expected_file_ships_unvalidated_only_with_passing_unit_tests(status, ships):
    tests = unit_tests()
    if status is None:
        tests.pop('H12')
    else:
        tests['H12'] = status
    result = run(tests=tests)
    assert ('H12' in shipped_ids(result)) is ships
    if ships:
        h12 = next(r for r in result['native_rules'] if r['id'] == 'H12')
        assert h12['validation'] == 'unvalidated_on_samples' and h12['confidence_cap'] == 'single_signal'
    else:
        assert excluded(result)['H12'] == 'gate2_evidence'


def test_native_rules_must_all_be_in_the_pool():
    dev = development()
    del dev['rules']['H13']
    with pytest.raises(tool.GateError, match='native_rule_missing:H13'):
        run(dev=dev)


@pytest.mark.parametrize('change', [{'level': 'low'}, {'file_sha256': 'xyz'}, {'gate_techniques': []},
                                    {'gate_techniques': ['attack.t1059']}])
def test_sigma_entries_are_checked(change):
    with pytest.raises(tool.GateError, match=f'development_rule_invalid:{SIGMA}'):
        run(dev=development(**{SIGMA: sigma_entry() | change}))


def test_unknown_rule_ids_are_refused():
    with pytest.raises(tool.GateError, match='unknown_rule:H5'):
        run(dev=development(H5={'alerted_samples': []}))


# Gate 3: shipped set ---------------------------------------------------------------------------

def test_shipped_set_total_at_the_limit_ships_everything():
    # N = 7: gate 1 allows 1 per rule; four medium-or-higher rules give 4 <= 7.
    agg = benign(7, H2=alerts('high', 1), H3=alerts('medium', 1), H4=alerts('high', 1), H9=alerts('medium', 1))
    assert {'H2', 'H3', 'H4', 'H9'} <= shipped_ids(run(agg))
    agg = benign(3, H2=alerts('high', 0), H3=alerts('medium', 0))
    assert run(agg)['gates']['gate3_total_shipped'] == 0


HIGH_NATIVES = ('H2', 'H4', 'H8', 'H10', 'H11', 'H12')


def test_gate3_ties_remove_sigma_before_native():
    # N = 7, one false alarm each: six high natives + H3 (medium) + a high Sigma rule = 8 > 7.
    rules = {r: alerts('high', 1) for r in HIGH_NATIVES} | {'H3': alerts('medium', 1), SIGMA: alerts('high', 1)}
    result = run(benign(7, **rules), dev=development(**{SIGMA: sigma_entry()}))
    assert result['gate3_removed_in_order'] == [SIGMA]
    assert excluded(result)[SIGMA] == 'gate3_shipped_set' and 'H3' in shipped_ids(result)


def test_gate3_ties_remove_lower_level_first():
    # N = 14: six high natives x 2 + H3 (medium) x 2 + H9 (medium) x 1 = 15 > 14. H3 ties the highs
    # on count and kind, and goes first as the lower level.
    rules = {r: alerts('high', 2) for r in HIGH_NATIVES} | {'H3': alerts('medium', 2), 'H9': alerts('medium', 1)}
    result = run(benign(14, **rules))
    assert result['gate3_removed_in_order'] == ['H3'] and result['gates']['gate3_total_shipped'] == 13


def test_gate3_lower_level_sigma_removed_before_higher_level_sigma():
    rules = {r: alerts('high', 1) for r in HIGH_NATIVES} | {SIGMA: alerts('critical', 1), SIGMA_B: alerts('medium', 1)}
    dev = development(**{SIGMA: sigma_entry('critical'), SIGMA_B: sigma_entry('medium')})
    result = run(benign(7, **rules), dev=dev)
    assert result['gate3_removed_in_order'] == [SIGMA_B] and SIGMA in shipped_ids(result)


def test_gate3_full_tie_that_decides_the_shipped_set_stops():
    # N = 7: H1 and H3 (medium natives, 1 each) + six high natives = 8 > 7. Removing either medium
    # rule satisfies the limit, and §4.5.3 does not say which.
    rules = {r: alerts('high', 1) for r in HIGH_NATIVES} | {'H1': alerts('medium', 1), 'H3': alerts('medium', 1)}
    with pytest.raises(tool.GateError, match='gate3_tie_unresolved'):
        run(benign(7, **rules))


def test_gate3_tie_whose_members_all_go_is_not_ambiguous():
    # N = 14: H1, H3 (medium, 2 each) + six high natives x 2 + a high Sigma rule x 1 = 17 > 14.
    # Both medium rules must go (15 after one, 13 after both), so the tie decides nothing.
    rules = ({r: alerts('high', 2) for r in HIGH_NATIVES}
             | {'H1': alerts('medium', 2), 'H3': alerts('medium', 2), SIGMA: alerts('high', 1)})
    result = run(benign(14, **rules), dev=development(**{SIGMA: sigma_entry()}))
    assert result['gate3_removed_in_order'] == ['H1', 'H3']
    assert result['gates']['gate3_total_shipped'] == 13 and SIGMA in shipped_ids(result)


def test_low_level_rules_are_not_counted_or_removed_by_gate3():
    rules = {r: alerts('high', 1) for r in HIGH_NATIVES} | {'H3': alerts('medium', 1)}
    rules['H6'] = alerts('low', 1)
    rules['H7'] = alerts('low', 1)
    result = run(benign(7, **rules))
    assert result['gates']['gate3_total_shipped'] == 7
    assert {'H6', 'H7'} <= shipped_ids(result) and not result['gate3_removed_in_order']


def test_gate3_removal_key_order():
    native_high = {'gate3_count': 2, 'kind': 'native', 'level': 'high'}
    sigma_high = {'gate3_count': 2, 'kind': 'sigma', 'level': 'high'}
    sigma_medium = {'gate3_count': 2, 'kind': 'sigma', 'level': 'medium'}
    bigger = {'gate3_count': 3, 'kind': 'native', 'level': 'critical'}
    order = sorted([native_high, sigma_high, sigma_medium, bigger], key=tool._removal_key)
    assert order == [bigger, sigma_medium, sigma_high, native_high]


# Gate 4: CPU -----------------------------------------------------------------------------------

@pytest.mark.parametrize('slowest, ships', [(60.0, True), (60.01, False)])
def test_gate4_edge(slowest, ships):
    result = run(cpu={'events': 100_000, 'runs_seconds': [10.0, 11.0, slowest, 12.0, 13.0]})
    assert result['gates']['gate4']['p95_seconds'] == slowest
    assert (result['status'] == 'shipped') is ships
    if not ships:
        assert not shipped_ids(result) and set(excluded(result).values()) == {'gate4_cpu_limit'}
        assert result['gate3_removed_in_order'] == []


def test_gate4_failure_skips_gate3_tie_resolution():
    rules = {r: alerts('high', 1) for r in HIGH_NATIVES} | {'H1': alerts('medium', 1), 'H3': alerts('medium', 1)}
    result = run(benign(7, **rules), cpu={'events': 100_000, 'runs_seconds': [61.0] * 5})
    assert result['status'] == 'nothing_ships'


@pytest.mark.parametrize('cpu', [
    {'events': 100_000, 'runs_seconds': [1.0] * 4},
    {'events': 100_000, 'runs_seconds': [1.0] * 6},
    {'events': 99_999, 'runs_seconds': [1.0] * 5},
    {'events': 100_000, 'runs_seconds': [1.0, 1.0, 1.0, 1.0, float('nan')]},
    {'runs_seconds': [1.0] * 5},
])
def test_gate4_input_is_checked(cpu):
    with pytest.raises(tool.GateError, match='cpu_invalid'):
        run(cpu=cpu)


def test_p95_of_five_runs_is_the_slowest():
    assert tool.p95_nearest_rank([5.0, 1.0, 4.0, 2.0, 3.0]) == 5.0


# Output (§4.6) ---------------------------------------------------------------------------------

def test_manifest_lists_native_constants_and_sigma_attribution():
    result = run(dev=development(**{SIGMA: sigma_entry()}))
    h1 = next(r for r in result['native_rules'] if r['id'] == 'H1')
    assert h1['constants'] == {'failures': 20, 'window_seconds': 600}
    sigma = next(r for r in result['sigma_rules'] if r['id'] == SIGMA)
    assert sigma == {'id': SIGMA, 'level': 'high', 'validation': 'unvalidated_on_samples',
                     'confidence_cap': 'single_signal', 'path': 'rules/windows/invented_rule.yml',
                     'author': 'Invented Author', 'file_sha256': sha('invented-rule-file')}
    assert result['corpus'] == "one owner PC, one user's habits"
    assert result['freeze']['path'].endswith('2026-11-host-v1/FREEZE.json')


def test_unit_test_status_values_are_checked():
    with pytest.raises(tool.GateError, match='unit_tests_invalid'):
        run(tests=unit_tests(H1='skipped'))


# Amendment 4 (§4.9): rules that could not run on the benign corpus ---------------------------

def test_a_not_visible_native_rule_is_reported_and_never_shipped():
    hidden = {'H11': {'status': 'not_visible', 'reason': 'process_creation_not_logged'}}
    result = run(benign(coverage=hidden))     # 0 benign alerts and passing unit tests
    assert 'H11' not in shipped_ids(result)
    assert excluded(result)['H11'] == 'not_visible_on_benign_corpus'
    assert result['not_visible'] == [{'id': 'H11', 'reason': 'process_creation_not_logged'}]


def test_an_unconfirmed_rule_ran_and_can_ship():
    result = run(benign(coverage={'H9': {'status': 'unconfirmed', 'reason': 'no_events_seen'}}))
    assert 'H9' in shipped_ids(result) and result['not_visible'] == []


def test_a_not_visible_sigma_rule_is_never_shipped():
    dev = development(**{SIGMA: sigma_entry()})
    result = run(benign(sigma_visibility={SIGMA: {'status': 'not_visible', 'reason': 'channel_missing'}}), dev=dev)
    assert SIGMA not in shipped_ids(result) and excluded(result)[SIGMA] == 'not_visible_on_benign_corpus'


def test_a_not_visible_rule_with_a_sample_match_is_still_not_shipped():
    result = run(benign(coverage={'H1': {'status': 'not_visible', 'reason': 'channel_missing'}}))
    assert excluded(result)['H1'] == 'not_visible_on_benign_corpus'


@pytest.mark.parametrize('agg_change, code', [
    (lambda a: a['coverage'].pop('H4'), 'coverage_missing:H4'),
    (lambda a: a['coverage'].__setitem__('H4', {'status': 'maybe'}), 'coverage_missing:H4'),
    (lambda a: a.pop('coverage'), 'coverage_missing:H1'),
    (lambda a: a['sigma_visibility'].pop(SIGMA), f'coverage_missing:{SIGMA}'),
])
def test_missing_visibility_stops_the_gates(agg_change, code):
    agg = benign()
    agg_change(agg)
    with pytest.raises(tool.GateError, match=code):
        run(agg, dev=development(**{SIGMA: sigma_entry()}))


def test_the_amendment_text_and_record_are_checked(frozen_copy):
    root, report = frozen_copy
    shutil.copyfile(ROOT / tool.REPORT / 'amendment-4.md', report / 'amendment-4.md')
    assert tool.verify_frozen(root)
    (report / 'amendment-4.md').write_text('edited', encoding='utf-8')
    with pytest.raises(tool.GateError, match='amendment_file_mismatch'):
        tool.verify_frozen(root)
    freeze = json.loads((report / 'FREEZE.json').read_text(encoding='utf-8'))
    freeze['amendments'] = freeze['amendments'][:-1]
    (report / 'FREEZE.json').write_text(json.dumps(freeze), encoding='utf-8')
    with pytest.raises(tool.GateError, match='amendment_4_missing'):
        tool.verify_frozen(root)


def test_amendment_4_is_recorded_before_any_measurement():
    freeze = json.loads((ROOT / tool.REPORT / 'FREEZE.json').read_text(encoding='utf-8'))
    entry = next(a for a in freeze['amendments'] if a['amendment'] == 4)
    assert entry['measurements_before_amendment'] == 'none' and entry['date'] == '2026-11-30'
    rule_sha = freeze['files']['selection_rule.md']['sha256']
    assert entry['previous_selection_rule_sha256'] == entry['selection_rule_sha256'] == rule_sha
    text = (ROOT / tool.REPORT / entry['file']).read_text(encoding='utf-8')
    assert 'Before any measurement' in text and rule_sha in text
