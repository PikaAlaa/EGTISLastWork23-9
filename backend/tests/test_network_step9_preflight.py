"""Preflight of network step 9: invented empty-shell files only; no log is parsed and no rule runs."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'evaluation'))
import network_step9_preflight as preflight  # noqa: E402


def folder(tmp_path, *names):
    for name in names:
        (tmp_path / name).write_bytes(b'x')
    return tmp_path


def test_one_dns_export_with_firewall_and_sysmon_logs_is_accepted(tmp_path):
    logs = folder(tmp_path, 'DNS-Client.evtx', 'pfirewall.log', 'pfirewall.log.old', 'Sysmon.evtx')
    assert preflight.folder_problems(logs) == [] and preflight.notes(logs)[-1:] != ['no_firewall_log']


@pytest.mark.parametrize('names, problem', [
    ((), 'no_evtx_files'),
    (('DNS-Client.evtx', 'dns-backup-2026-12-19.evtx'), 'backup_file_in_folder'),
    (('dns-backup-2026-12-19.evtx',), 'backup_file_in_folder'),
    (('Security.evtx', 'DNS-Client.evtx'), 'other_event_log_in_folder'),
    (('DNS-Client.evtx', 'DNS-Client-2.evtx'), 'expected_one_dns_export_found_2')])
def test_a_folder_that_would_mix_other_logs_is_refused(tmp_path, names, problem):
    assert problem in preflight.folder_problems(folder(tmp_path, *names))


def test_missing_repository_and_empty_folders_are_refused(tmp_path, monkeypatch):
    assert preflight.folder_problems(tmp_path / 'none') == ['logs_folder_missing']
    (tmp_path / 'DNS-Client.evtx').write_bytes(b'')
    assert preflight.folder_problems(tmp_path) == ['empty_file_in_folder']
    monkeypatch.setattr(preflight.measure, 'ROOT', tmp_path.parent)
    assert 'logs_folder_inside_repository' in preflight.folder_problems(tmp_path)


def test_missing_local_inputs_are_named_and_nothing_is_written(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(preflight.measure, 'OUT', tmp_path / 'out')
    monkeypatch.setattr(preflight.measure, 'verify_popular_list', lambda: (_ for _ in ()).throw(SystemExit('popular_list_missing')))
    assert preflight.main([]) == 1
    assert 'PROBLEM popular_list_missing' in capsys.readouterr().out and not (tmp_path / 'out').exists()


def test_export_script_changes_no_setting_and_deletes_nothing():
    text = (ROOT / 'scripts/Export-NetworkLogs.ps1').read_text(encoding='utf-8')
    for forbidden in ('wevtutil sl', 'wevtutil cl', 'Set-', 'Remove-', 'Clear-', '-Force', 'http', 'Invoke-'):
        assert forbidden not in text, forbidden
