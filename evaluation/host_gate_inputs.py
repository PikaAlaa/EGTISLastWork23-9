"""Producers of the step-9 gate inputs for host engine v1 (design host-engine-v1 §4.3, §4.5, §4.7).

Writes the three inputs `evaluation/host_gates.py` reads besides the owner-PC aggregates:

- `development`: every native rule and every Sigma candidate of the fixed pool (§4.2), run on
  each DEVELOPMENT-half sample of the frozen technique manifest, each file imported on its own
  (§4.7.4). Per rule: the development samples (content SHA-256) it alerted on; Sigma rules also
  carry level, path, author, file SHA-256 and gate techniques (target-set techniques after
  remapping, §4.7.3). Report-half files are never opened: only manifest entries with
  `split == "development"` are read, and each file's content hash is checked before its
  alerts are used.
- `unit-tests`: per rule `pass` or `fail` of its invented unit tests. Native rules map to the
  tests in `backend/tests/test_host_detections.py` by test name (`test_h<N>_...`,
  `test_h<N>_and_h<M>_...`); a rule passes when at least one of its tests was collected and
  all of them passed. No Sigma candidate has invented per-rule tests, so none is listed and
  `host_gates.py` reports it as `missing`.
- `cpu`: parsing plus evaluation of exactly 100,000 events, 5 runs (§4.5 gate 4). Events come
  from development-half sample files read in manifest order and cycled; each run parses
  files until at least 100,000 events are read (parsing time therefore covers slightly more
  than 100,000 events, which can only make the run slower), evaluates the first 100,000 with
  every native rule and every Sigma candidate of the pool, and is timed end to end. Rule
  conversion happens once before timing; it is reported but not gated.

Outputs carry rule ids, public sample hashes and counts only. Nothing is fetched or sent.

Usage:
  python evaluation/host_gate_inputs.py development --samples-root <dir> --out D.json [--benign B.json]
  python evaluation/host_gate_inputs.py unit-tests --out U.json
  python evaluation/host_gate_inputs.py cpu --samples-root <dir> --out C.json
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'backend'))
SAMPLES_LOCK = ROOT / 'data/evtx-attack-samples-lock.json'
NATIVE_TESTS = 'backend/tests/test_host_detections.py'
TEST_NAME = re.compile(r'^test_h(\d+)(?:_and_h(\d+))?(?:_|$)')
SCHEMA_DEV, SCHEMA_UNIT, SCHEMA_CPU = 'host-development-v1', 'host-unit-tests-v1', 'host-cpu-v1'


def _gates():
    spec = importlib.util.spec_from_file_location('host_gates', ROOT / 'evaluation/host_gates.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def development_entries(manifest: dict) -> list[dict]:
    """Development-half manifest samples (labelled or not), sorted by content hash."""
    return sorted((s for s in manifest['samples'] if s.get('split') == 'development'), key=lambda s: s['sha256'])


def sample_path(samples_root: Path, directory: str, entry: dict) -> Path:
    return Path(samples_root) / directory / sorted(entry['paths'])[0]


def load_pool():
    """The fixed Sigma candidate pool (§4.2), exactly as the benign measurement builds it."""
    from app.engines.host.sigma_harness import build_candidates, load_release, load_remap
    release, rule_files = load_release()
    return build_candidates(rule_files, load_remap(), release)


def _detect(records: list[dict], candidates, pseudo) -> list:
    from app.engines.host.detections import run_native
    from app.engines.host.sigma_harness import evaluate
    return run_native(records, pseudo) + evaluate(candidates, records, pseudo)


def _pseudo():
    from app.engines.host.pseudonyms import Pseudonymizer
    return Pseudonymizer(os.urandom(32))      # references never leave memory; any key groups alike


# Development half (§4.3, §4.7.3-4.7.4) -------------------------------------------------------

def development(entries: list[dict], path_of, candidates, read=None) -> dict:
    """Run every native rule and Sigma candidate on each development file imported on its own."""
    from app.engines.host.detections import NATIVE_RULES
    from app.engines.host.reader import HostInputError, read_files
    read = read or read_files
    if any(e.get('split') != 'development' for e in entries):
        raise SystemExit('report_half_sample_requested')
    alerted: dict[str, set] = defaultdict(set)
    failures, parsed, events, baseline = Counter(), 0, 0, Counter()
    for entry in entries:
        try:
            result = read([path_of(entry)])
        except HostInputError as exc:
            failures[str(exc)] += 1
            continue
        if [f.sha256 for f in result.files] != [entry['sha256']]:
            raise SystemExit('sample_hash_mismatch')
        parsed += 1
        events += len(result.records)
        for alert in _detect(result.records, candidates, _pseudo()):
            alerted[alert.detection].add(entry['sha256'])
            if alert.detection == 'H13':
                baseline[alert.facts.get('baseline', 'none')] += 1
    rules = {rule.id: {'alerted_samples': sorted(alerted.get(rule.id, ()))} for rule in NATIVE_RULES}
    for c in candidates:
        key = 'sigma:' + c.rule_id
        if key in rules:
            raise SystemExit('duplicate_sigma_rule_id')
        rules[key] = {'level': c.level, 'path': c.path, 'author': c.author, 'file_sha256': c.sha256,
                      'gate_techniques': sorted(c.techniques), 'alerted_samples': sorted(alerted.get(key, ()))}
    return {'schema': SCHEMA_DEV, 'split': 'development',
            'unit': 'each development file imported on its own (design 4.7.4); identical content is one sample',
            'samples': len(entries), 'samples_parsed': parsed, 'parse_failures': dict(sorted(failures.items())),
            'events': events, 'h13_alerts_by_baseline': dict(sorted(baseline.items())),
            'native_rules': len(NATIVE_RULES), 'sigma_candidates': len(candidates), 'rules': rules}


def check_pool_matches_benign(candidates, benign: dict) -> None:
    """The development pool must be the pool the benign measurement used."""
    ids = {'sigma:' + c.rule_id for c in candidates}
    if benign.get('sigma_pool', {}).get('candidates') != len(candidates) or set(benign.get('sigma_visibility', {})) != ids:
        raise SystemExit('sigma_pool_differs_from_benign_measurement')


# Unit tests (§4.5 gate 2) ----------------------------------------------------------------------

def rules_of_test(name: str) -> tuple[str, ...]:
    match = TEST_NAME.match(name)
    if not match:
        return ()
    return tuple(f'H{n}' for n in match.groups() if n)


def unit_results(outcomes: dict[str, bool], native_ids) -> dict[str, str]:
    """Test name (parametrised suffix allowed) -> passed; per rule `pass` only if it has tests and all passed."""
    per_rule: dict[str, list[bool]] = defaultdict(list)
    for name, passed in outcomes.items():
        for rule in rules_of_test(name.split('[')[0]):
            per_rule[rule].append(passed)
    return {rule: 'pass' if per_rule.get(rule) and all(per_rule[rule]) else 'fail' for rule in native_ids}


def junit_outcomes(xml_text: str) -> dict[str, bool]:
    out = {}
    for case in ET.fromstring(xml_text).iter('testcase'):
        failed = any(child.tag in ('failure', 'error', 'skipped') for child in case)
        out[case.get('name')] = not failed
    return out


def run_native_tests() -> dict[str, bool]:
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / 'junit.xml'
        subprocess.run([sys.executable, '-m', 'pytest', '-q', '-p', 'no:cacheprovider', NATIVE_TESTS,
                        f'--junitxml={report}'], cwd=ROOT, check=False, capture_output=True)
        if not report.is_file():
            raise SystemExit('unit_tests_not_run')
        return junit_outcomes(report.read_text(encoding='utf-8'))


# CPU (§4.5 gate 4, §4.7.5) ---------------------------------------------------------------------

def cpu_run(paths: list[Path], candidates, events: int, read=None, clock=time.perf_counter) -> dict:
    """One timed run: parse files in order (cycling) until `events` are read, evaluate exactly `events`."""
    from app.engines.host.reader import HostInputError, read_files
    read = read or read_files
    start = clock()
    records, parsed_files, index = [], 0, 0
    while len(records) < events:
        if index >= len(paths) * 2 and parsed_files == 0:
            raise SystemExit('cpu_no_readable_files')
        try:
            records.extend(read([paths[index % len(paths)]]).records)
            parsed_files += 1
        except HostInputError:
            pass
        index += 1
    parsed = len(records)
    _detect(records[:events], candidates, _pseudo())
    return {'seconds': clock() - start, 'events_parsed': parsed, 'files_parsed': parsed_files}


# Amendment 5 (18 December 2026): the single gate 4 re-measurement only starts on a quiet machine.
QUIET_LIMIT_PERCENT = 15.0     # whole-computer CPU use over the sampling window, before each run
QUIET_WINDOW_SECONDS = 5.0


def _system_cpu_times():
    """(idle, total) CPU time of the whole computer, from the operating system, no extra package."""
    if os.name == 'nt':
        import ctypes
        from ctypes import wintypes
        idle, kernel, user = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            raise SystemExit('cpu_quiet_check_unavailable')
        as_int = lambda ft: (ft.dwHighDateTime << 32) | ft.dwLowDateTime
        return as_int(idle), as_int(kernel) + as_int(user)       # kernel time already includes idle
    with open('/proc/stat', encoding='ascii') as handle:
        fields = [int(v) for v in handle.readline().split()[1:]]
    return fields[3] + fields[4], sum(fields)


def system_cpu_percent(window: float = QUIET_WINDOW_SECONDS, times=_system_cpu_times, sleep=time.sleep) -> float:
    """Whole-computer CPU use in percent over `window` seconds."""
    idle0, total0 = times()
    sleep(window)
    idle1, total1 = times()
    total = total1 - total0
    return 0.0 if total <= 0 else round(100.0 * (1 - (idle1 - idle0) / total), 1)


def require_quiet(measure=system_cpu_percent, limit: float = QUIET_LIMIT_PERCENT) -> float:
    """Refuse to time a run while other work keeps the computer busy (amendment 5)."""
    busy = measure()
    if busy > limit:
        raise SystemExit(f'cpu_machine_busy: {busy}% > {limit}% - close other programs (tests, builds, scans, '
                         'browsers) and run again')
    return busy


def cpu(paths: list[Path], candidates, events: int, runs: int, read=None, quiet=None) -> dict:
    from app.engines.host.detections import NATIVE_RULES
    results, background = [], []
    for _ in range(runs):
        if quiet is not None:
            background.append(quiet())
        results.append(cpu_run(paths, candidates, events, read))
    extra = {'amendment': 5, 'background_cpu_percent_before_each_run': background,
             'quiet_limit_percent': QUIET_LIMIT_PERCENT} if quiet is not None else {}
    return {**extra, 'schema': SCHEMA_CPU, 'events': events, 'runs_seconds': [round(r['seconds'], 3) for r in results],
            'events_parsed_per_run': [r['events_parsed'] for r in results],
            'files_parsed_per_run': [r['files_parsed'] for r in results],
            'source': 'development-half sample files in manifest order, cycled',
            'rules_evaluated': {'native': len(NATIVE_RULES), 'sigma': len(candidates)},
            'timed': 'parsing plus evaluation (native and every Sigma candidate); conversion excluded',
            'machine': {'processor': platform.processor(), 'cpus': os.cpu_count(), 'python': platform.python_version(),
                        'system': platform.system() + ' ' + platform.release()}}


# Command line ----------------------------------------------------------------------------------

def _write(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=1) + '\n', encoding='utf-8')


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='command', required=True)
    dev = sub.add_parser('development')
    dev.add_argument('--samples-root', type=Path, required=True)
    dev.add_argument('--benign', type=Path)
    unit = sub.add_parser('unit-tests')
    cpu_p = sub.add_parser('cpu')
    cpu_p.add_argument('--samples-root', type=Path, required=True)
    cpu_p.add_argument('--events', type=int, default=100_000)
    cpu_p.add_argument('--runs', type=int, default=5)
    cpu_p.add_argument('--amendment-5', action='store_true',
                       help='the single owner-approved re-measurement: check the machine is quiet before each run')
    for p in (dev, unit, cpu_p):
        p.add_argument('--out', type=Path, required=True)
    args = parser.parse_args(argv)

    if args.command == 'unit-tests':
        gates = _gates()
        result = unit_results(run_native_tests(), gates.NATIVE_IDS)
        _write(args.out, result)
        print(json.dumps(Counter(result.values())))
        return 0

    gates = _gates()
    manifest = gates.verify_frozen(ROOT)['manifest']
    directory = json.loads(SAMPLES_LOCK.read_text(encoding='utf-8'))['directory']
    entries = development_entries(manifest)
    selection = load_pool()
    if args.command == 'development':
        if args.benign:
            check_pool_matches_benign(selection.candidates, json.loads(args.benign.read_text(encoding='utf-8')))
        result = development(entries, lambda e: sample_path(args.samples_root, directory, e), selection.candidates)
        _write(args.out, result)
        print(json.dumps({k: result[k] for k in ('samples', 'samples_parsed', 'parse_failures', 'sigma_candidates')}))
        return 0
    paths = [sample_path(args.samples_root, directory, e) for e in entries]
    result = cpu(paths, selection.candidates, args.events, args.runs,
                 quiet=require_quiet if args.amendment_5 else None)
    _write(args.out, result)
    print(json.dumps({'runs_seconds': result['runs_seconds']}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
