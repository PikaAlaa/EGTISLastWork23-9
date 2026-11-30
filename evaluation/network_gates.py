"""network.windows v1 gates and shipped-item manifest (design network-windows-v1 §4.3-§4.7, §4.11; step 9).

Implements the frozen rule `evaluation/reports/2026-11-network-windows-v1/selection_rule.md`
and nothing else. Before reading any input it checks the rule's SHA-256, the expected-detection
manifest's and the blocklist lock's raw SHA-256 against `FREEZE.json`, and refuses on mismatch.

Inputs are aggregates only (no domain, IP, port, process, name, timestamp or log hash):

- `--benign`: owner-PC aggregates after owner review (§4.4, §4.5): `device_days` and, per
  rule (`rules`) and per list (`lists`) that alerted, `findings`, `labels` (all findings, per
  review label), `on_device_days.labels` and `on_device_days.medium_or_higher_labels` (the
  same counts restricted to findings whose first event lies on a device-day, and to those of
  base severity medium or higher, §6.2 without combination escalation). Blocklist entries
  (N1 and lists) also give `security_product_confirmed`: how many `suspected_malicious`
  findings the owner's installed security product also flagged in a local check (§4.5).
  Required by amendment 2 (§4.12): `coverage.detections` and `coverage.not_run`; a rule that
  could not run on the benign corpus is reported `not_visible` and never shipped.
- `--development`: development-half measurement: per rule, the development samples (content
  SHA-256) it alerted on when each was imported on its own (§4.11.2).
- `--unit-tests`: per rule `pass` or `fail` of its invented positive and negative tests.
- `--cpu`: `dns_events` and `firewall_lines` (1,000,000 each), `warmup_seconds` and
  `runs_seconds` (5 runs after the warm-up) (§4.6 gate 4).

Output: the shipped-item manifest (§4.7) in the `network-windows-shipped-v1` shape that
`app.engines.network_windows.engine.verify_manifest` reads, by default under ignored
`evaluation/local-results/network-windows-v1/`; the owner decides what to commit.

Interpretations made explicit (not choices tuned to any result; none has been seen):

- A list's alerts are N1 Findings (N2 is inactive, §4.2). Gate 3 counts each Finding once,
  through N1; a list ships only with N1, and N1 ships only with at least one shipped list.
- "N4 first of all" (§4.6 gate 3) is read as part of the tie order: among equal counts N4
  goes first, then behavioural rules N5-N9, then list rules N1 and N3. A tie the rule leaves
  unresolved and that decides which item ships stops the run (`gate3_tie_unresolved`).
- A blocklist `suspected_malicious` finding without a recorded security-product detection
  counts as `unexplained` (§4.5); which findings were confirmed is not known per device-day,
  so the reclassified count is applied to on-device-day counts as an upper bound.
- p95 over 5 runs is the nearest-rank p95, i.e. the slowest of the 5 runs.

Usage: python evaluation/network_gates.py --benign B.json --development D.json --unit-tests U.json --cpu C.json [--out M.json]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = 'evaluation/reports/2026-11-network-windows-v1'
RULE_FILE = 'selection_rule.md'
EXPECTED_FILE = 'expected_detections.json'
LOCK_FILE = 'data/network-blocklists-lock.json'
HOST_MANIFEST = 'evaluation/reports/2026-11-host-v1/technique_manifest.json'
OUT = ROOT / 'evaluation/local-results/network-windows-v1/shipped.pending.json'
SCHEMA = 'network-windows-shipped-v1'
CORPUS = "one owner PC, one user's habits"

LABELS = ('benign_explained', 'unexplained', 'suspected_malicious')
FALSE_ALARM_LABELS = ('benign_explained', 'unexplained')            # §4.5
RULES = ('N1', 'N3', 'N4', 'N5', 'N6', 'N7', 'N8', 'N9')              # §4.2: N2 inactive in v1
BLOCKLIST_ITEMS = ('N1',)                                            # plus every list (§4.5)
TIE_GROUP = {'N4': 0, 'N5': 1, 'N6': 1, 'N7': 1, 'N8': 1, 'N9': 1, 'N1': 2, 'N3': 2}
CPU_EVENTS, CPU_RUNS, CPU_LIMIT_S = 1_000_000, 5, 120.0              # §4.6 gate 4
SHA256 = re.compile(r'^[0-9a-f]{64}$')


class GateError(ValueError):
    """Raised with a fixed reason code; never carries input content."""


# Frozen inputs ---------------------------------------------------------------------------

def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _sha256_lf(path: Path) -> str:
    return hashlib.sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()


def verify_frozen(root: Path = ROOT) -> dict:
    """Check the rule, the expected-detection manifest and the list lock against FREEZE.json."""
    report = root / REPORT
    try:
        freeze = json.loads((report / 'FREEZE.json').read_text(encoding='utf-8'))
        expected_rule = freeze['files'][RULE_FILE]['sha256'].lower()
        expected_manifest = freeze['files'][EXPECTED_FILE]['sha256'].lower()
        lock = freeze['blocklist_lock']
        lock_sha, lists = lock['sha256'].lower(), list(lock['lists'])
        url_model = freeze['url_model']
        host_manifest_sha = freeze['inputs'][HOST_MANIFEST]['sha256_lf'].lower()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise GateError('freeze_missing') from None
    amendments = freeze.get('amendments') or []
    if amendments and str(amendments[-1].get('selection_rule_sha256', '')).lower() != expected_rule:
        raise GateError('freeze_amendment_mismatch')
    for path, expected, code in ((report / RULE_FILE, expected_rule, 'selection_rule_mismatch'),
                                 (report / EXPECTED_FILE, expected_manifest, 'expected_detections_mismatch'),
                                 (root / LOCK_FILE, lock_sha, 'blocklist_lock_mismatch')):
        if not path.is_file() or _sha256(path) != expected:
            raise GateError(code)
    host_manifest = root / HOST_MANIFEST
    if not host_manifest.is_file() or _sha256_lf(host_manifest) != host_manifest_sha:
        raise GateError('host_technique_manifest_mismatch')
    for amendment in amendments:
        if 'file' in amendment and 'file_sha256' in amendment:
            path = report / str(amendment['file'])
            if not path.is_file() or _sha256(path) != str(amendment['file_sha256']).lower():
                raise GateError('amendment_file_mismatch')
    if not any(a.get('amendment') == 2 for a in amendments):
        raise GateError('amendment_2_missing')        # this module implements §4.12 and needs its record
    samples = json.loads(host_manifest.read_text(encoding='utf-8'))['samples']
    manifest = json.loads((report / EXPECTED_FILE).read_text(encoding='utf-8'))
    return {'samples': frozenset(s['sha256'] for s in samples),
            'report_samples': frozenset(s['sha256'] for s in samples if s.get('split') == 'report'),
            'selection_rule_sha256': expected_rule, 'expected_detections_sha256': expected_manifest,
            'expected': manifest, 'lock_sha256': lock_sha, 'lists': lists, 'url_model': url_model}


# Counts (§4.3-§4.5) ------------------------------------------------------------------------

def _counts(mapping, code: str) -> dict[str, int]:
    if not isinstance(mapping, dict):
        raise GateError(code)
    out = {}
    for label, n in mapping.items():
        if label not in LABELS or not isinstance(n, int) or isinstance(n, bool) or n < 0:
            raise GateError(code)
        out[label] = n
    return out


def _within(inner: dict, outer: dict) -> bool:
    return all(n <= outer.get(label, 0) for label, n in inner.items())


def item_counts(item: str, entry: dict | None, blocklist: bool) -> dict:
    """False alarms on device-days (all, and medium-or-higher) and suspected counts for one item."""
    if entry is None:
        return {'false_alarms': 0, 'false_alarms_medium_or_higher': 0, 'suspected_malicious': 0,
                'reclassified_unexplained': 0}
    code = f'benign_item_invalid:{item}'
    if 'pending' in (entry.get('labels') or {}):
        raise GateError(f'labels_pending:{item}')
    try:
        findings = entry['findings']
        labels = _counts(entry['labels'], f'labels_invalid:{item}')
        on = _counts(entry['on_device_days']['labels'], f'labels_invalid:{item}')
        on_mh = _counts(entry['on_device_days']['medium_or_higher_labels'], f'labels_invalid:{item}')
    except (KeyError, TypeError):
        raise GateError(code) from None
    if not isinstance(findings, int) or isinstance(findings, bool) or sum(labels.values()) != findings \
            or not _within(on, labels) or not _within(on_mh, on):
        raise GateError(code)
    confirmed = entry.get('security_product_confirmed', 0) if blocklist else 0
    if not blocklist and 'security_product_confirmed' in entry:
        raise GateError(code)
    if not isinstance(confirmed, int) or isinstance(confirmed, bool) or not 0 <= confirmed <= labels.get(
            'suspected_malicious', 0):
        raise GateError(code)
    # §4.5: an unconfirmed blocklist "suspected_malicious" counts as unexplained (upper bound on device-days).
    moved = labels.get('suspected_malicious', 0) - confirmed if blocklist else 0

    def fa(counts):
        return sum(counts.get(label, 0) for label in FALSE_ALARM_LABELS) + min(
            moved, counts.get('suspected_malicious', 0))

    return {'false_alarms': fa(on), 'false_alarms_medium_or_higher': fa(on_mh),
            'suspected_malicious': labels.get('suspected_malicious', 0) - moved, 'reclassified_unexplained': moved}


def gate1_limit(device_days: int) -> int:
    """At most floor(N / 7) alerts over N device-days; 0 if N < 7."""
    return device_days // 7


# Gate 2 (§4.6.2, §4.11.2-3) ---------------------------------------------------------------

def gate2(rule: str, expected: dict, alerted, unit_test: str | None) -> dict:
    entry = expected['rules'].get(rule)
    if entry is None or entry.get('gate_2') == 'inactive':
        raise GateError(f'rule_not_candidate:{rule}')
    files = set(entry.get('expected_development') or [])
    if files:
        hit = files & set(alerted)
        return {'passed': bool(hit), 'validation': 'samples', 'expected_files': len(files),
                'expected_files_alerted': len(hit)}
    return {'passed': unit_test == 'pass', 'validation': 'unvalidated_on_samples', 'expected_files': 0,
            'unit_tests': unit_test or 'missing'}


# Gate 4 (§4.6.4) -----------------------------------------------------------------------------

def p95_nearest_rank(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[math.ceil(0.95 * len(ordered)) - 1]


def gate4(cpu: dict) -> dict:
    try:
        dns, fw = int(cpu['dns_events']), int(cpu['firewall_lines'])
        warmup, runs = float(cpu['warmup_seconds']), [float(x) for x in cpu['runs_seconds']]
    except (KeyError, TypeError, ValueError):
        raise GateError('cpu_invalid') from None
    if dns != CPU_EVENTS or fw != CPU_EVENTS or len(runs) != CPU_RUNS \
            or any(not math.isfinite(x) or x < 0 for x in [*runs, warmup]):
        raise GateError('cpu_invalid')
    p95 = p95_nearest_rank(runs)
    return {'dns_events': dns, 'firewall_lines': fw, 'runs': len(runs), 'warmup': True, 'p95_seconds': p95,
            'limit_seconds': CPU_LIMIT_S, 'passed': p95 <= CPU_LIMIT_S}


# Gate 3 (§4.6.3) -----------------------------------------------------------------------------

def _removal_key(item: dict) -> tuple:
    return (-item['gate3_count'], TIE_GROUP[item['id']])


def reduce_shipped_set(items: list[dict], device_days: int) -> tuple[list[dict], list[dict]]:
    kept = sorted(items, key=lambda i: (_removal_key(i), i['id']))
    removed = []
    while sum(i['gate3_count'] for i in kept) > device_days:
        head = kept[0]
        tied = [i for i in kept[1:] if _removal_key(i) == _removal_key(head)]
        kept = kept[1:]
        removed.append(head)
        if tied and sum(i['gate3_count'] for i in kept) <= device_days:
            raise GateError('gate3_tie_unresolved')
    return kept, removed


# Selection ---------------------------------------------------------------------------------

def rule_constants() -> dict:
    sys.path.insert(0, str(ROOT / 'backend'))
    from app.engines.network_windows import detections
    return {rule: json.loads(json.dumps(detections.RULE_CONSTANTS[rule])) for rule in detections.SHIPPABLE}


def visibility(benign: dict) -> dict[str, dict]:
    """§4.12 (amendment 2): each rule's visibility on the benign corpus, from the committed coverage.

    `coverage.detections[rule]` (`visible`, `partial`, `not_visible`, `no_baseline`) and
    `coverage.not_run[rule]` (the reason a rule did not run, for example `indicator_store_unavailable`).
    A rule is `not_visible` when its status is `not_visible` or it is in `not_run`. A rule without a
    status stops the gates.
    """
    coverage = benign.get('coverage')
    detections = coverage.get('detections') if isinstance(coverage, dict) else None
    not_run = coverage.get('not_run') if isinstance(coverage, dict) else None
    if not isinstance(detections, dict) or not isinstance(not_run, dict):
        raise GateError('coverage_missing')
    out = {}
    for rule in RULES:
        status = detections.get(rule)
        if status not in ('visible', 'partial', 'not_visible', 'no_baseline'):
            raise GateError(f'coverage_missing:{rule}')
        if status == 'not_visible' or rule in not_run:
            out[rule] = {'status': 'not_visible', 'reason': str(not_run.get(rule, 'not_visible'))}
        else:
            out[rule] = {'status': status}
    return out


def select(benign: dict, development: dict, unit_tests: dict, cpu: dict, frozen: dict, constants: dict) -> dict:
    from_url = frozen['url_model']
    if set(constants) != set(RULES):
        raise GateError('rule_pool_mismatch')
    n4 = constants['N4']
    if n4['url_candidate'] != from_url['candidate'] or n4['threshold'] != from_url['threshold']:
        raise GateError('n4_threshold_changed')                       # §4.6.5
    try:
        device_days = int(benign['device_days'])
        rules_in, lists_in = benign.get('rules') or {}, benign.get('lists') or {}
    except (KeyError, TypeError, ValueError):
        raise GateError('benign_invalid') from None
    if device_days < 1 or not isinstance(rules_in, dict) or not isinstance(lists_in, dict):
        raise GateError('benign_invalid')
    if benign.get('corpus') not in (None, CORPUS):
        raise GateError('benign_corpus_unexpected')
    unknown = sorted(set(rules_in) - set(RULES)) + sorted(set(lists_in) - set(frozen['lists']))
    if unknown:
        raise GateError('benign_item_not_in_pool:' + ','.join(unknown))
    if not isinstance(unit_tests, dict) or any(v not in ('pass', 'fail') for v in unit_tests.values()):
        raise GateError('unit_tests_invalid')
    dev_rules = development.get('rules') if isinstance(development, dict) else None
    if not isinstance(dev_rules, dict) or set(dev_rules) != set(RULES):
        raise GateError('development_invalid')
    report = frozen['report_samples'] | {
        s for entry in frozen['expected']['rules'].values() for s in entry.get('expected_report') or []}
    cpu_result = gate4(cpu)
    limit1 = gate1_limit(device_days)
    visible = visibility(benign)

    results = []
    for rule in RULES:
        alerted = dev_rules[rule].get('alerted_samples', [])
        if not isinstance(alerted, list) or not all(isinstance(s, str) and SHA256.match(s) for s in alerted):
            raise GateError(f'development_rule_invalid:{rule}')
        if set(alerted) & report:
            raise GateError(f'report_half_sample_in_selection:{rule}')
        if not set(alerted) <= frozen['samples']:
            raise GateError(f'unknown_sample:{rule}')
        counts = item_counts(rule, rules_in.get(rule), rule in BLOCKLIST_ITEMS)
        results.append({'id': rule, 'type': 'rule', **counts, 'benign_visibility': visible[rule],
                        'gate3_count': counts['false_alarms_medium_or_higher'],
                        'gate1': {'passed': counts['false_alarms'] <= limit1, 'limit': limit1},
                        'gate2': gate2(rule, frozen['expected'], alerted, unit_tests.get(rule))})
    list_results = []
    for name in frozen['lists']:
        counts = item_counts(name, lists_in.get(name), True)
        list_results.append({'id': name, 'type': 'list', **counts, 'benign_visibility': visible['N1'],
                             'gate1': {'passed': counts['false_alarms'] <= limit1, 'limit': limit1}})
    n1 = rules_in.get('N1')
    for item in list_results:
        entry = lists_in.get(item['id'])
        if entry and (n1 is None or entry['findings'] > n1['findings']):
            raise GateError(f'list_alerts_exceed_n1:{item["id"]}')

    # §4.12 (amendment 2): an item that could not run on the benign corpus is reported and never shipped.
    def hidden(item):
        return item['benign_visibility']['status'] == 'not_visible'

    reasons = {}
    lists_ok = [i for i in list_results if i['gate1']['passed'] and not hidden(i)]
    for i in list_results:
        if hidden(i):
            reasons[i['id']] = 'not_visible_on_benign_corpus'
        elif not i['gate1']['passed']:
            reasons[i['id']] = 'gate1_false_alarms'
    passing = []
    for r in results:
        if hidden(r):
            reasons[r['id']] = 'not_visible_on_benign_corpus'
        elif not r['gate1']['passed']:
            reasons[r['id']] = 'gate5_n4_false_alarms' if r['id'] == 'N4' else 'gate1_false_alarms'
        elif not r['gate2']['passed']:
            reasons[r['id']] = 'gate2_evidence'
        elif r['id'] == 'N1' and not lists_ok:
            reasons[r['id']] = 'no_list_shipped'
        else:
            passing.append(r)
    if cpu_result['passed']:
        kept, removed = reduce_shipped_set(passing, device_days)
        for r in removed:
            reasons[r['id']] = 'gate3_shipped_set'
    else:
        kept, removed = [], []
        reasons = {i['id']: 'gate4_cpu_limit' for i in results + list_results}
    kept_ids = {r['id'] for r in kept}
    shipped_lists = [i for i in lists_ok if 'N1' in kept_ids]
    for i in lists_ok:
        if 'N1' not in kept_ids and i['id'] not in reasons:
            reasons[i['id']] = 'n1_not_shipped'

    rules_out = []
    for r in sorted(kept, key=lambda r: r['id']):
        entry = {'id': r['id'], 'constants': constants[r['id']], 'validation': r['gate2']['validation']}
        if entry['validation'] == 'unvalidated_on_samples':
            entry['confidence_cap'] = 'single_signal'
        rules_out.append(entry)
    from_lists = [{'name': i['id'], 'lock_sha256': frozen['lock_sha256'], 'licence': list_licence()}
                  for i in shipped_lists]
    suspected = sum(i['suspected_malicious'] for i in results + list_results)
    return {
        'schema': SCHEMA,
        'selection_rule': {'path': f'{REPORT}/{RULE_FILE}', 'sha256': frozen['selection_rule_sha256']},
        'freeze': {'path': f'{REPORT}/FREEZE.json'},
        'expected_detections_sha256': frozen['expected_detections_sha256'],
        'corpus': CORPUS,
        'protocol': 'exposed development evidence; selection used the development half only',
        'status': 'shipped' if rules_out else 'nothing_ships',
        'rules': rules_out,
        'lists': from_lists,
        'gates': {'device_days': device_days, 'gate1_limit_per_item': limit1, 'gate3_limit_total': device_days,
                  'gate3_total_shipped': sum(r['gate3_count'] for r in kept), 'gate4': cpu_result},
        'excluded': [{'id': k, 'reason': v} for k, v in sorted(reasons.items())],
        'gate3_removed_in_order': [r['id'] for r in removed],
        'not_visible': [{'id': i['id'], 'reason': i['benign_visibility'].get('reason', 'not_visible')}
                        for i in sorted(results + list_results, key=lambda i: i['id']) if hidden(i)],
        'per_item': sorted(results + list_results, key=lambda r: r['id']),
        'suspected_malicious_alerts': suspected,
        'contamination_note': ('the benign corpus may be contaminated; the owner was told to check the PC with '
                               'their installed antivirus' if suspected else None),
    }


def list_licence() -> str:
    sys.path.insert(0, str(ROOT / 'backend'))
    from app.engines.network_windows.blocklists import LICENCE
    return LICENCE


def _load(path: Path) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        raise GateError('input_unreadable') from None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    for name in ('--benign', '--development', '--unit-tests', '--cpu'):
        parser.add_argument(name, type=Path, required=True)
    parser.add_argument('--out', type=Path, default=OUT)
    args = parser.parse_args(argv)
    frozen = verify_frozen(ROOT)                                      # refuse before reading inputs
    result = select(_load(args.benign), _load(args.development), _load(args.unit_tests), _load(args.cpu),
                    frozen, rule_constants())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=1, ensure_ascii=False) + '\n', encoding='utf-8')
    print(json.dumps({'status': result['status'], 'rules': len(result['rules']), 'lists': len(result['lists']),
                      'excluded': len(result['excluded'])}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
