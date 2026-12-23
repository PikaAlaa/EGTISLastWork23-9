"""Check that everything network.windows step 9 needs is in place, before its one measurement (amendment 3).

    python evaluation/network_step9_preflight.py [--logs FOLDER]

Read-only: it reads no log event, runs no rule and writes nothing, so it does not count as a measurement. It checks
the frozen inputs, the local lists, the URL model and the key exactly as `network_benign_measure.py` will, and that the
folder holds only this export: that script reads every .evtx file it is given, and the 19 December backup may be
measured only if the 23 December export fails. Exit code 0 when ready, 1 otherwise.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import network_benign_measure as measure  # noqa: E402


def folder_problems(logs: Path) -> list[str]:
    logs = Path(logs)
    if not logs.is_dir():
        return ['logs_folder_missing']
    problems = []
    if logs.resolve().is_relative_to(measure.ROOT.resolve()):
        problems.append('logs_folder_inside_repository')
    try:
        found = measure.discover_log_files(logs)
    except SystemExit as exc:
        return [*problems, str(exc)]
    if len(found['dns_evtx']) != 1:
        problems.append(f"expected_one_dns_export_found_{len(found['dns_evtx'])}")
    names = [p.name.lower() for p in found['dns_evtx']]
    if any('backup' in n for n in names):
        problems.append('backup_file_in_folder')
    if any('dns' not in n for n in names):
        problems.append('other_event_log_in_folder')
    if any(p.stat().st_size == 0 for files in found.values() for p in files):
        problems.append('empty_file_in_folder')
    return problems


def input_problems() -> list[str]:
    problems = []

    def attempt(check):
        try:
            return check()
        except SystemExit as exc:
            problems.append(str(exc))

    attempt(measure.verify_frozen_inputs)
    attempt(measure.verify_popular_list)
    from app.engines.network_windows import blocklists, engine
    if engine.load_url_scorer() is None:
        problems.append('url_model_unavailable')
    if blocklists.load(blocklists.LOCK, measure.ROOT).errors:
        problems.append('blocklist_verify_failed')
    from app.engines.host.pseudonyms import KEY_ENV
    measure._load_env_key()
    if not os.environ.get(KEY_ENV, '').strip():
        problems.append('host_pseudonym_key_missing')
    if measure.OUT.exists() and any(measure.OUT.iterdir()):
        problems.append('a_measurement_already_exists')
    return problems


def notes(logs: Path | None) -> list[str]:
    out = []
    if measure.load_indicator_hashes() is None:
        out.append('indicator_store_unavailable: N3 will be reported as not run')
    if logs and Path(logs).is_dir() and not any(p.name.lower().startswith('pfirewall') for p in Path(logs).iterdir()):
        out.append('no_firewall_log: the firewall rules will have no data')
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--logs', type=Path, help='the folder made by scripts/Export-NetworkLogs.ps1')
    args = parser.parse_args(argv)
    problems = input_problems() + (folder_problems(args.logs) if args.logs else [])
    for item in problems:
        print('PROBLEM ' + item)
    for item in notes(args.logs):
        print('note    ' + item)
    print('not ready' if problems else 'ready' if args.logs else 'inputs ready; run again with --logs after the export')
    return 1 if problems else 0


if __name__ == '__main__':
    sys.exit(main())
