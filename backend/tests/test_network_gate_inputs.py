"""Producers of the network.windows gate inputs: invented logs only."""
import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'evaluation'))
import network_gate_inputs as gi  # noqa: E402
from host_fixtures import event, write_evtx  # noqa: E402

HEADER = ('#Version: 1.5\n#Software: Microsoft Windows Firewall\n#Time Format: Local\n#Fields: date time action protocol '
          'src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path\n\n')
LINE = '2026-12-01 10:00:0{} ALLOW TCP 192.0.2.10 198.51.100.7 50000 443 0 - 0 0 0 - - - SEND\n'
INPUTS = {'ip_lists': lambda ip: ('invented',) if ip == '198.51.100.7' else (), 'indicator_domain_hashes': None,
          'url_score': None, 'url_threshold': None, 'popular_rank': None}


def dns_events(n):
    return [event(3008, channel='Microsoft-Windows-DNS-Client/Operational', provider='Microsoft-Windows-DNS-Client', at=i,
                  QueryName=f'name{i}.example', QueryType='1', QueryStatus='0', QueryResults='198.51.100.7;')
            for i in range(n)]


def entry(path, split='development'):
    return {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(), 'split': split}


def test_development_records_only_sample_hashes_and_refuses_the_report_half(tmp_path):
    sample = write_evtx(tmp_path / 's.evtx', dns_events(2))
    out = gi.development([entry(sample)], lambda e: sample, INPUTS)
    assert out['rules']['N1']['alerted_samples'] == [entry(sample)['sha256']] and set(out['rules']) == set(gi.gates.RULES)
    assert out['samples_parsed'] == 1 and 'example' not in str(out)
    with pytest.raises(SystemExit, match='report_half_sample_requested'):
        gi.development([entry(sample, 'report')], lambda e: sample, INPUTS)
    with pytest.raises(SystemExit, match='sample_hash_mismatch'):
        gi.development([{'sha256': '0' * 64, 'split': 'development'}], lambda e: sample, INPUTS)


def test_unit_results_need_at_least_one_test_and_no_failure():
    got = gi.unit_results({'test_n1_a': True, 'test_n3_a': True, 'test_n3_b[x]': False, 'test_dga': True})
    assert got['N1'] == 'pass' and got['N3'] == 'fail' and got['N4'] == 'fail'


def test_cpu_times_exactly_the_asked_events_and_lines_after_one_warm_up(tmp_path):
    write_evtx(tmp_path / 'DNS-Client.evtx', dns_events(6))
    (tmp_path / 'pfirewall.log').write_text(HEADER + LINE.format(1), encoding='utf-8')
    (tmp_path / 'pfirewall.log.old').write_text(HEADER + LINE.format(0), encoding='utf-8')
    from app.engines.host import reader
    before = reader._records
    out = gi.cpu(tmp_path, INPUTS, events=5, runs=2, quiet=lambda: 1.0)
    assert out['dns_events'] == out['firewall_lines'] == 5 and out['distinct_firewall_lines'] == 2
    assert len(out['runs_seconds']) == 2 and len(out['background_cpu_percent_before_each_run']) == 3
    assert reader._records is before and '198.51' not in str(out)
    with pytest.raises(SystemExit, match='cpu_event_count_wrong'):
        gi.cpu(tmp_path, INPUTS, events=50, runs=1, quiet=lambda: 1.0)


def test_a_cpu_result_is_never_overwritten(tmp_path, monkeypatch):
    out = tmp_path / 'cpu.json'
    out.write_text('{}', encoding='utf-8')
    monkeypatch.setattr(gi, 'load_inputs', lambda: pytest.fail('must stop before measuring'))
    with pytest.raises(SystemExit, match='cpu_result_already_exists'):
        gi.main(['cpu', '--logs', str(tmp_path), '--amendment-5', '--out', str(out)])
