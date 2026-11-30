"""Host engine v1 gates and shipped-rule manifest (design host-engine-v1 §4.5-§4.8; step 9).

Implements the frozen rule `evaluation/reports/2026-11-host-v1/selection_rule.md` and nothing
else. Before reading any input it checks the rule's SHA-256 (and the technique manifest's)
against `FREEZE.json` and refuses on mismatch.

Inputs are aggregates only (no event, name, path, timestamp or log hash):

- `--benign`: owner-PC aggregates after owner review (`aggregates.labelled.json` written by
  `host_benign_measure.py --apply-labels`, §4.4, §4.8): `host_days` and, per rule that
  alerted, `level`, `findings`, `on_host_days`, `outside_host_days` and `labels` (counts per
  review label). Optional per rule: `labels_on_host_days` (counts per label among findings
  whose first event lies on a host-day). Required by amendment 4 (§4.9): `coverage` (native
  rule -> status) and `sigma_visibility` (Sigma rule -> status); a rule `not_visible` on the
  benign corpus is reported and never shipped.
- `--development`: development-half measurement (§4.3, §4.7.3-4.7.4): every candidate of the
  fixed pool (§4.2) with, per rule, the development samples (content SHA-256) it alerted on
  when each was imported on its own; Sigma rules also give `level`, `path`, `author`,
  `file_sha256` and `gate_techniques` (target-set techniques after remapping).
- `--unit-tests`: per rule `pass` or `fail` of its invented positive and negative tests
  (§4.5 gate 2, needed only when no development file matches).
- `--cpu`: `events` (100,000) and `runs_seconds` (5 runs) for parsing plus evaluation (§4.5 gate 4).

Output: the shipped-rule manifest (§4.6), by default under ignored
`evaluation/local-results/host-v1/`; the owner decides what to commit. Stdout carries counts only.

Interpretations made explicit (not choices tuned to any result; none has been seen):

- Gates 1 and 3 count alerts "over N host-days" as findings whose first event lies on a
  host-day (as `per_host_day` in the aggregates). When a rule's labels cannot be attributed
  to its on-host-day findings (split labels with findings outside host-days and no
  `labels_on_host_days`), the gates refuse instead of guessing.
- Gate 3's "benign alert count" is the rule's gate-3 count (medium-or-higher false alarms on
  host-days); low-level rules therefore count 0 and are never removed to satisfy gate 3.
  A tie that the rule's tie order leaves unresolved and that decides which rule ships stops
  the run (`gate3_tie_unresolved`).
- p95 over 5 runs is the nearest-rank p95, i.e. the slowest of the 5 runs.

Usage: python evaluation/host_gates.py --benign B.json --development D.json --unit-tests U.json --cpu C.json [--out M.json]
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
REPORT = 'evaluation/reports/2026-11-host-v1'
RULE_FILE = 'selection_rule.md'
MANIFEST_FILE = 'technique_manifest.json'
OUT = ROOT / 'evaluation/local-results/host-v1/shipped.pending.json'
SCHEMA = 'host-shipped-v1'
CORPUS = "one owner PC, one user's habits"

LABELS = ('benign_explained', 'unexplained', 'suspected_malicious')
FALSE_ALARM_LABELS = ('benign_explained', 'unexplained')            # §4.4
LEVEL_RANK = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
GATE3_LEVELS = ('medium', 'high', 'critical')                       # §4.5 gate 3, §4.7.2
# §4.7.3: native gate techniques are the primary technique only.
NATIVE_GATE_TECHNIQUES = {
    'H1': ('T1110.001',), 'H2': ('T1110.003',), 'H3': ('T1136.001',), 'H4': ('T1098.007',),
    'H6': ('T1543.003',), 'H7': ('T1053.005',), 'H8': ('T1685.005', 'T1685.001'), 'H9': ('T1133',),
    'H10': ('T1685',), 'H11': ('T1204.002',), 'H12': ('T1490',), 'H13': ('T1134.002',),
}
NATIVE_IDS = tuple(NATIVE_GATE_TECHNIQUES)                          # §4.2: H1-H4, H6-H13
CPU_EVENTS, CPU_RUNS, CPU_LIMIT_S = 100_000, 5, 60.0                # §4.5 gate 4, §4.7.5
SHA256 = re.compile(r'^[0-9a-f]{64}$')


class GateError(ValueError):
    """Raised with a fixed reason code; never carries input content."""


# Frozen inputs ---------------------------------------------------------------------------

def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_frozen(root: Path = ROOT) -> dict:
    """Check selection_rule.md and technique_manifest.json against FREEZE.json; refuse on mismatch."""
    report = root / REPORT
    try:
        freeze = json.loads((report / 'FREEZE.json').read_text(encoding='utf-8'))
        expected_rule = freeze['files'][RULE_FILE]['sha256'].lower()
        expected_manifest = freeze['files'][MANIFEST_FILE]['sha256'].lower()
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise GateError('freeze_missing') from None
    amendments = freeze.get('amendments') or []
    if amendments and str(amendments[-1].get('selection_rule_sha256', '')).lower() != expected_rule:
        raise GateError('freeze_amendment_mismatch')
    for name, expected, code in ((RULE_FILE, expected_rule, 'selection_rule_mismatch'),
                                 (MANIFEST_FILE, expected_manifest, 'technique_manifest_mismatch')):
        path = report / name
        if not path.is_file() or _sha256(path) != expected:
            raise GateError(code)
    for amendment in amendments:                       # amendment texts kept beside the rule (amendment 4 on)
        if 'file' in amendment:
            path = report / str(amendment['file'])
            if not path.is_file() or _sha256(path) != str(amendment.get('file_sha256', '')).lower():
                raise GateError('amendment_file_mismatch')
    if not any(a.get('amendment') == 4 for a in amendments):
        raise GateError('amendment_4_missing')        # this module implements §4.9 and needs its record
    manifest = json.loads((report / MANIFEST_FILE).read_text(encoding='utf-8'))
    return {'selection_rule_sha256': expected_rule, 'technique_manifest_sha256': expected_manifest,
            'manifest': manifest}


def development_samples(manifest: dict) -> dict[str, frozenset]:
    """Labelled development-half samples (§4.3, §4.7.7) -> manifest techniques."""
    return {s['sha256']: frozenset(s['techniques']) for s in manifest['samples']
            if s.get('split') == 'development' and s.get('status') == 'labelled'}


def report_samples(manifest: dict) -> frozenset:
    return frozenset(s['sha256'] for s in manifest['samples'] if s.get('split') == 'report')


def all_samples(manifest: dict) -> frozenset:
    return frozenset(s['sha256'] for s in manifest['samples'])


# Gate 1 and gate 3 counts (§4.4, §4.5, §4.7.1-4.7.2, §4.8.5) --------------------------------

def _counts(mapping, code: str) -> dict[str, int]:
    if not isinstance(mapping, dict):
        raise GateError(code)
    out = {}
    for label, n in mapping.items():
        if label not in LABELS or not isinstance(n, int) or isinstance(n, bool) or n < 0:
            raise GateError(code)
        out[label] = n
    return out


def on_host_day_labels(rule: str, entry: dict) -> dict[str, int]:
    """Counts per review label among the rule's findings on host-days."""
    if 'pending' in (entry.get('labels') or {}):
        raise GateError(f'labels_pending:{rule}')
    labels = _counts(entry.get('labels'), f'labels_invalid:{rule}')
    try:
        total, on, outside = int(entry['findings']), int(entry['on_host_days']), int(entry['outside_host_days'])
    except (KeyError, TypeError, ValueError):
        raise GateError(f'benign_rule_invalid:{rule}') from None
    if min(total, on, outside) < 0 or on + outside != total or sum(labels.values()) != total:
        raise GateError(f'benign_rule_invalid:{rule}')
    if 'labels_on_host_days' in entry:
        given = _counts(entry['labels_on_host_days'], f'labels_invalid:{rule}')
        if sum(given.values()) != on or any(given.get(k, 0) > labels.get(k, 0) for k in given):
            raise GateError(f'benign_rule_invalid:{rule}')
        return given
    if outside == 0:
        return labels
    used = [label for label, n in labels.items() if n]
    if len(used) == 1:
        return {used[0]: on} if on else {}
    raise GateError(f'labels_on_host_days_ambiguous:{rule}')


def false_alarms(labels: dict[str, int]) -> int:
    return sum(labels.get(label, 0) for label in FALSE_ALARM_LABELS)


def gate1_limit(host_days: int) -> int:
    """At most floor(N / 7) alerts over N host-days; 0 if N < 7."""
    return host_days // 7


def gate3_count(level: str, false_alarm_count: int) -> int:
    return false_alarm_count if level in GATE3_LEVELS else 0


# Gate 2 (§4.5.2, §4.7.3-4.7.4) ---------------------------------------------------------------

def expected_files(gate_techniques, dev: dict[str, frozenset]) -> set[str]:
    """Development files whose manifest techniques contain a gate technique exactly."""
    wanted = set(gate_techniques)
    return {sha for sha, techniques in dev.items() if wanted & techniques}


def gate2(gate_techniques, alerted, dev: dict[str, frozenset], unit_test: str | None) -> dict:
    expected = expected_files(gate_techniques, dev)
    if expected:
        hit = expected & set(alerted)
        return {'passed': bool(hit), 'validation': 'samples', 'expected_files': len(expected),
                'expected_files_alerted': len(hit)}
    return {'passed': unit_test == 'pass', 'validation': 'unvalidated_on_samples', 'expected_files': 0,
            'unit_tests': unit_test or 'missing'}


# Gate 4 (§4.5.4, §4.7.5) ---------------------------------------------------------------------

def p95_nearest_rank(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[math.ceil(0.95 * len(ordered)) - 1]


def gate4(cpu: dict) -> dict:
    try:
        events, runs = int(cpu['events']), [float(x) for x in cpu['runs_seconds']]
    except (KeyError, TypeError, ValueError):
        raise GateError('cpu_invalid') from None
    if events != CPU_EVENTS or len(runs) != CPU_RUNS or any(not math.isfinite(x) or x < 0 for x in runs):
        raise GateError('cpu_invalid')
    p95 = p95_nearest_rank(runs)
    return {'events': events, 'runs': len(runs), 'p95_seconds': p95, 'limit_seconds': CPU_LIMIT_S,
            'passed': p95 <= CPU_LIMIT_S}


# Candidate pool (§4.2) -------------------------------------------------------------------------

def candidates(development: dict, native_constants: dict, report: frozenset,
               known: frozenset) -> dict[str, dict]:
    rules = development.get('rules')
    if not isinstance(rules, dict):
        raise GateError('development_invalid')
    missing = [r for r in NATIVE_IDS if r not in rules]
    if missing:
        raise GateError('native_rule_missing:' + ','.join(missing))
    out = {}
    for rule, entry in sorted(rules.items()):
        alerted = entry.get('alerted_samples', [])
        if not isinstance(alerted, list) or not all(isinstance(s, str) and SHA256.match(s) for s in alerted):
            raise GateError(f'development_rule_invalid:{rule}')
        if set(alerted) & report:
            raise GateError(f'report_half_sample_in_selection:{rule}')
        if not set(alerted) <= known:
            raise GateError(f'unknown_sample:{rule}')
        # Development files the manifest could not label are kept: they match no gate technique.
        if rule in NATIVE_GATE_TECHNIQUES:
            out[rule] = {'kind': 'native', 'level': native_constants[rule]['level'],
                         'gate_techniques': list(NATIVE_GATE_TECHNIQUES[rule]),
                         'constants': native_constants[rule]['constants'], 'alerted': alerted}
        elif rule.startswith('sigma:') and len(rule) > len('sigma:'):
            try:
                level, path, author = str(entry['level']), str(entry['path']), str(entry['author'])
                file_sha, techniques = str(entry['file_sha256']).lower(), list(entry['gate_techniques'])
            except (KeyError, TypeError):
                raise GateError(f'development_rule_invalid:{rule}') from None
            if level not in GATE3_LEVELS or not SHA256.match(file_sha) or not techniques \
                    or not all(isinstance(t, str) and re.match(r'^T\d{4}(\.\d{3})?$', t) for t in techniques):
                raise GateError(f'development_rule_invalid:{rule}')
            out[rule] = {'kind': 'sigma', 'level': level, 'gate_techniques': sorted(set(techniques)),
                         'path': path, 'author': author, 'file_sha256': file_sha, 'alerted': alerted}
        else:
            raise GateError(f'unknown_rule:{rule}')
    return out


def native_constants() -> dict:
    sys.path.insert(0, str(ROOT / 'backend'))
    from app.engines.host.detections import NATIVE_RULES
    return {r.id: {'level': r.level, 'constants': dict(r.constants)} for r in NATIVE_RULES}


# Selection ---------------------------------------------------------------------------------

def _removal_key(item: dict) -> tuple:
    """Descending gate-3 count; ties remove Sigma before native, then lower level first (§4.5.3)."""
    return (-item['gate3_count'], 0 if item['kind'] == 'sigma' else 1, LEVEL_RANK[item['level']])


def reduce_shipped_set(items: list[dict], host_days: int) -> tuple[list[dict], list[dict]]:
    """Gate 3: remove items until the medium-or-higher total is at most N. Returns (kept, removed)."""
    kept = sorted(items, key=lambda i: (_removal_key(i), i['id']))
    removed = []
    while sum(i['gate3_count'] for i in kept) > host_days:
        head = kept[0]
        tied = [i for i in kept[1:] if _removal_key(i) == _removal_key(head)]
        kept = kept[1:]
        removed.append(head)
        if tied and sum(i['gate3_count'] for i in kept) <= host_days:
            raise GateError('gate3_tie_unresolved')
    return kept, removed


def visibility(benign: dict, pool: dict) -> dict[str, dict]:
    """§4.9 (amendment 4): each candidate's visibility on the benign corpus, from the committed coverage.

    Native rules: `coverage[rule].status` from the host coverage report (`not_visible`, `unconfirmed`,
    `visible`); Sigma rules: `sigma_visibility[rule].status`. Only `not_visible` means the rule could not
    run; `unconfirmed` (channel present, no event of that id) ran. A candidate without a record stops.
    """
    native, sigma = benign.get('coverage'), benign.get('sigma_visibility')
    out = {}
    for rule, item in pool.items():
        source = native if item['kind'] == 'native' else sigma
        entry = source.get(rule) if isinstance(source, dict) else None
        if not isinstance(entry, dict) or entry.get('status') not in ('not_visible', 'unconfirmed', 'visible'):
            raise GateError(f'coverage_missing:{rule}')
        out[rule] = {k: entry[k] for k in ('status', 'reason') if k in entry}
    return out


def select(benign: dict, development: dict, unit_tests: dict, cpu: dict, frozen: dict,
           native: dict) -> dict:
    manifest = frozen['manifest']
    dev, report = development_samples(manifest), report_samples(manifest)
    try:
        host_days = int(benign['host_days'])
        benign_rules = benign.get('rules') or {}
    except (KeyError, TypeError, ValueError):
        raise GateError('benign_invalid') from None
    if host_days < 1 or not isinstance(benign_rules, dict):
        raise GateError('benign_invalid')
    if benign.get('corpus') not in (None, CORPUS):
        raise GateError('benign_corpus_unexpected')
    if not isinstance(unit_tests, dict) or any(v not in ('pass', 'fail') for v in unit_tests.values()):
        raise GateError('unit_tests_invalid')
    pool = candidates(development, native, report, all_samples(manifest))
    unknown = sorted(set(benign_rules) - set(pool))
    if unknown:
        raise GateError('benign_rule_not_in_pool:' + ','.join(unknown))
    cpu_result = gate4(cpu)
    limit1 = gate1_limit(host_days)
    visible = visibility(benign, pool)

    results, suspected = [], 0
    for rule, item in pool.items():
        entry = benign_rules.get(rule)
        if entry is not None and entry.get('level') not in (None, item['level']):
            raise GateError(f'benign_level_mismatch:{rule}')
        labels = on_host_day_labels(rule, entry) if entry else {}
        all_labels = _counts(entry.get('labels'), f'labels_invalid:{rule}') if entry else {}
        suspected += all_labels.get('suspected_malicious', 0)
        fa = false_alarms(labels)
        g2 = gate2(item['gate_techniques'], item['alerted'], dev, unit_tests.get(rule))
        results.append({'id': rule, 'kind': item['kind'], 'level': item['level'], 'false_alarms': fa,
                        'gate3_count': gate3_count(item['level'], fa), 'benign_visibility': visible[rule],
                        'gate1': {'passed': fa <= limit1, 'limit': limit1}, 'gate2': g2})

    # §4.9 (amendment 4): a rule that could not run on the benign corpus is never shipped.
    passing = [r for r in results if r['benign_visibility']['status'] != 'not_visible'
               and r['gate1']['passed'] and r['gate2']['passed']]
    if cpu_result['passed']:
        kept, removed = reduce_shipped_set(passing, host_days)
    else:
        kept, removed = [], []                                       # §4.7.5: nothing ships
    kept_ids = {r['id'] for r in kept}

    native_out, sigma_out = [], []
    for r in sorted(kept, key=lambda r: r['id']):
        item = pool[r['id']]
        base = {'id': r['id'], 'level': r['level'], 'validation': r['gate2']['validation']}
        if r['gate2']['validation'] == 'unvalidated_on_samples':
            base['confidence_cap'] = 'single_signal'
        if item['kind'] == 'native':
            native_out.append(base | {'constants': item['constants']})
        else:
            sigma_out.append(base | {'path': item['path'], 'author': item['author'],
                                     'file_sha256': item['file_sha256']})

    def reason(r):
        if not cpu_result['passed']:
            return 'gate4_cpu_limit'
        if r['benign_visibility']['status'] == 'not_visible':
            return 'not_visible_on_benign_corpus'
        if not r['gate1']['passed']:
            return 'gate1_false_alarms'
        if not r['gate2']['passed']:
            return 'gate2_evidence'
        return 'gate3_shipped_set'

    return {
        'schema': SCHEMA,
        'selection_rule': {'path': f'{REPORT}/{RULE_FILE}', 'sha256': frozen['selection_rule_sha256']},
        'freeze': {'path': f'{REPORT}/FREEZE.json'},
        'technique_manifest_sha256': frozen['technique_manifest_sha256'],
        'corpus': CORPUS,
        'protocol': 'exposed development evidence; selection used the development half only',
        'status': 'shipped' if kept else 'nothing_ships',
        'native_rules': native_out,
        'sigma_rules': sigma_out,
        'gates': {
            'host_days': host_days,
            'gate1_limit_per_rule': limit1,
            'gate3_limit_total': host_days,
            'gate3_total_shipped': sum(r['gate3_count'] for r in kept),
            'gate4': cpu_result,
        },
        'excluded': sorted(({'id': r['id'], 'reason': reason(r)} for r in results if r['id'] not in kept_ids),
                           key=lambda e: e['id']),
        'gate3_removed_in_order': [r['id'] for r in removed],
        'not_visible': [{'id': r['id'], 'reason': r['benign_visibility'].get('reason', 'not_visible')}
                        for r in sorted(results, key=lambda r: r['id'])
                        if r['benign_visibility']['status'] == 'not_visible'],
        'per_rule': sorted(results, key=lambda r: r['id']),
        'suspected_malicious_alerts': suspected,
        'contamination_note': ('the benign corpus may itself be contaminated; the owner was told to check the PC'
                               if suspected else None),
    }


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
                    frozen, native_constants())
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=1) + '\n', encoding='utf-8')
    print(json.dumps({'status': result['status'], 'native': len(result['native_rules']),
                      'sigma': len(result['sigma_rules']), 'excluded': len(result['excluded'])}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
