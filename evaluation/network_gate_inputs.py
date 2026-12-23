"""Producers of the step-9 gate inputs for network.windows v1 (selection rule §4.3, §4.6, §4.11).

Writes the three inputs `evaluation/network_gates.py` reads besides the owner-PC aggregates, by the method the
host engine used (`evaluation/host_gate_inputs.py`). Written on 23 December 2026 before any network result was seen.

- `development`: every rule on each DEVELOPMENT-half sample, each file imported on its own (§4.11.2), with the same
  model, lists and popular list as the owner-PC measurement. Report-half files are never opened and each file's
  content hash is checked. Per rule: the samples (content SHA-256) it alerted on.
- `unit-tests`: per rule `pass` when it has tests named `test_n<N>_...` in
  `backend/tests/test_network_windows_detections.py` and all of them pass, otherwise `fail`.
- `cpu`: parsing plus evaluation of exactly 1,000,000 DNS events and 1,000,000 firewall lines, one warm-up and 5 runs
  (§4.6 gate 4). The DNS events are the first 1,000,000 records of the owner's DNS Client export. The firewall lines
  are the owner's export repeated in order up to 1,000,000 lines, in a temporary file that is deleted afterwards.
  Models and lists are loaded once before timing. Each run starts only on a quiet machine (host amendment 5's check).

Outputs hold rule ids, public sample hashes, counts and seconds only. Nothing is fetched or sent.

Usage:
  python evaluation/network_gate_inputs.py development --samples-root data/external/evtx-attack-samples --out D.json
  python evaluation/network_gate_inputs.py unit-tests --out U.json
  python evaluation/network_gate_inputs.py cpu --logs <export folder> --out C.json
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from itertools import islice
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'backend'), str(ROOT / 'evaluation')]
import host_gate_inputs as host  # noqa: E402
import network_benign_measure as benign  # noqa: E402
import network_gates as gates  # noqa: E402

SAMPLES_LOCK = ROOT / 'data/evtx-attack-samples-lock.json'
MANIFEST = ROOT / gates.HOST_MANIFEST
TESTS = 'backend/tests/test_network_windows_detections.py'
TEST_NAME = re.compile(r'^test_n(\d+)_')
EVENTS, RUNS = gates.CPU_EVENTS, gates.CPU_RUNS


def load_inputs() -> dict:
    """The frozen model, lists and popular list, verified exactly as the owner-PC measurement does."""
    from app.engines.network_windows import blocklists, engine
    frozen = benign.verify_frozen_inputs()
    scorer = engine.load_url_scorer()
    if scorer is None:
        raise SystemExit('url_model_unavailable')
    pin = frozen['url_model']
    if scorer.candidate_id != pin['candidate'] or scorer.threshold != pin['threshold']:
        raise SystemExit('url_model_pin_mismatch')
    lists = blocklists.load(blocklists.LOCK, ROOT)
    if lists.errors:
        raise SystemExit('blocklist_verify_failed')
    return {'ip_lists': lists.lookup if lists.lists else None, 'url_score': scorer.score,
            'url_threshold': scorer.threshold, 'popular_rank': engine.load_popular(benign.verify_popular_list()),
            'indicator_domain_hashes': benign.load_indicator_hashes()}


def detect(read, inputs: dict):
    from app.engines.host.pseudonyms import Pseudonymizer
    from app.engines.network_windows import detections, devices
    devices.pseudonymise(read, Pseudonymizer(os.urandom(32)), device_name='measured-pc')   # never leaves memory
    return detections.run(read, **inputs)


# Development half -------------------------------------------------------------------------

def development(entries: list[dict], path_of, inputs: dict) -> dict:
    from app.engines.network_windows import readers
    if any(e.get('split') != 'development' for e in entries):
        raise SystemExit('report_half_sample_requested')
    alerted, failures, records, parsed = defaultdict(set), Counter(), Counter(), 0
    for entry in entries:
        try:
            read = readers.read_import(dns_evtx=[path_of(entry)], sysmon_evtx=[path_of(entry)])
        except readers.NetworkWindowsInputError as exc:
            failures[str(exc)] += 1
            continue
        if {f.sha256 for f in read.files} != {entry['sha256']}:
            raise SystemExit('sample_hash_mismatch')
        parsed += 1
        records.update({'dns': len(read.dns), 'connections': len(read.connections)})
        for alert in detect(read, inputs).alerts:
            alerted[alert.detection].add(entry['sha256'])
    return {'schema': 'network-development-v1', 'split': 'development',
            'unit': 'each development file imported on its own (selection rule 4.11.2)',
            'samples': len(entries), 'samples_parsed': parsed, 'parse_failures': dict(sorted(failures.items())),
            'records': dict(records), 'rules': {r: {'alerted_samples': sorted(alerted.get(r, ()))} for r in gates.RULES}}


# Unit tests -------------------------------------------------------------------------------

def unit_results(outcomes: dict[str, bool]) -> dict[str, str]:
    per_rule = defaultdict(list)
    for name, passed in outcomes.items():
        match = TEST_NAME.match(name)
        if match:
            per_rule[f'N{match.group(1)}'].append(passed)
    return {r: 'pass' if per_rule.get(r) and all(per_rule[r]) else 'fail' for r in gates.RULES}


def run_tests() -> dict[str, bool]:
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / 'junit.xml'
        subprocess.run([sys.executable, '-m', 'pytest', '-q', '-p', 'no:cacheprovider', TESTS, f'--junitxml={report}'],
                       cwd=ROOT, check=False, capture_output=True)
        if not report.is_file():
            raise SystemExit('unit_tests_not_run')
        return host.junit_outcomes(report.read_text(encoding='utf-8'))


# CPU --------------------------------------------------------------------------------------

def repeat_firewall_lines(sources: list[Path], target: Path, lines: int) -> int:
    """Write the header of the first log and its data lines, repeated in order, exactly `lines` of them."""
    from app.engines.network_windows import readers
    header, data = [], []
    for index, path in enumerate(sources):
        fields = None
        for line in readers._decode(path):
            if line.startswith('#'):
                fields = line if line.lower().startswith('#fields') else fields
                if index == 0:
                    header.append(line)
            elif line.strip():
                data.append(line)
        if fields not in header:
            raise SystemExit('firewall_headers_differ')
    if not data:
        raise SystemExit('cpu_no_firewall_lines')
    with target.open('w', encoding='utf-8', newline='\n') as out:
        out.writelines(line + '\n' for line in header)
        out.writelines(data[i % len(data)] + '\n' for i in range(lines))
    return len(data)


def cpu_run(dns: list[Path], firewall: Path, inputs: dict, events: int, clock=time.perf_counter) -> float:
    from app.engines.host import reader as host_reader
    from app.engines.network_windows import readers
    original = host_reader._records
    host_reader._records = lambda path: islice(original(path), events)       # exactly the first `events` records
    try:
        start = clock()
        read = readers.read_import(dns_evtx=dns, firewall_logs=[firewall], max_bytes=2 ** 40)
        detect(read, inputs)
        seconds = clock() - start
    finally:
        host_reader._records = original
    dns_seen = sum(n for (s, _), n in [*read.counts.items(), *read.skipped.items()] if s == 'dns_client')
    lines_seen = sum(n for (s, _), n in [*read.counts.items(), *read.skipped.items()] if s == 'firewall')
    if dns_seen != events or lines_seen != events:
        raise SystemExit(f'cpu_event_count_wrong:{dns_seen}:{lines_seen}')
    return seconds


def cpu(logs: Path, inputs: dict, events: int = EVENTS, runs: int = RUNS, quiet=host.require_quiet) -> dict:
    found = benign.discover_log_files(logs)
    if len(found['dns_evtx']) != 1:
        raise SystemExit('cpu_expects_one_dns_export')
    with tempfile.TemporaryDirectory() as tmp:
        firewall = Path(tmp) / 'pfirewall.log'
        distinct = repeat_firewall_lines(found['firewall_logs'], firewall, events)
        background, seconds = [], []
        for _ in range(runs + 1):
            background.append(quiet())
            seconds.append(round(cpu_run(found['dns_evtx'], firewall, inputs, events), 3))
            print(f'run {len(seconds) - 1}: {seconds[-1]} s', flush=True)
    return {'schema': 'network-cpu-v1', 'dns_events': events, 'firewall_lines': events, 'warmup_seconds': seconds[0],
            'runs_seconds': seconds[1:], 'background_cpu_percent_before_each_run': background,
            'quiet_limit_percent': host.QUIET_LIMIT_PERCENT, 'distinct_firewall_lines': distinct,
            'source': 'first DNS events of the owner export; owner firewall lines repeated in order',
            'timed': 'parsing plus evaluation of every rule; model and list loading excluded',
            'machine': {'processor': platform.processor(), 'cpus': os.cpu_count(), 'python': platform.python_version(),
                        'system': platform.system() + ' ' + platform.release()}}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest='command', required=True)
    dev, unit, cpu_p = sub.add_parser('development'), sub.add_parser('unit-tests'), sub.add_parser('cpu')
    dev.add_argument('--samples-root', type=Path, required=True)
    cpu_p.add_argument('--logs', type=Path, required=True)
    cpu_p.add_argument('--amendment-5', action='store_true', help='the single owner-approved re-measurement of gate 4')
    for p in (dev, unit, cpu_p):
        p.add_argument('--out', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == 'unit-tests':
        data = unit_results(run_tests())
    elif args.command == 'cpu':
        if args.out.exists():
            raise SystemExit('cpu_result_already_exists')              # a result is never replaced by a later one
        data = cpu(args.logs, load_inputs())
        if args.amendment_5:
            data['amendment'] = 5
    else:
        directory = json.loads(SAMPLES_LOCK.read_text(encoding='utf-8'))['directory']
        entries = host.development_entries(json.loads(MANIFEST.read_text(encoding='utf-8')))
        data = development(entries, lambda e: host.sample_path(args.samples_root, directory, e), load_inputs())
    host._write(args.out, data)
    return 0


if __name__ == '__main__':
    sys.exit(main())
