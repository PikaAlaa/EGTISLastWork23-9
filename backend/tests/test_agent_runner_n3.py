"""Step 6: the agent's network collector reports rule N3 as not visible (design windows-agent-lan-v1 §10 step 6).

N3 looks domains up in the server's indicator store, which an agent PC does not have. The real network engine is
built from invented data (the same way test_network_windows_engine.py does) and run through AgentRunner.
"""
import json
from datetime import timezone
from pathlib import Path

from app.agent.runner import AgentRunner, network_collector
from app.core.device_names import endpoint_device_ref
from app.engines.host.pseudonyms import Pseudonymizer
from malware_fixtures import block_network
from network_windows_fixtures import firewall_line, write_firewall, write_shipped

HOST_KEY = bytes.fromhex('7e' * 32)
DEVICE_NAME = 'invented-pc'
C2 = '203.0.113.66'
LOCK_SHA = 'f' * 64


def engine(tmp_path):
    from app.engines.network_windows.blocklists import Blocklists, ListSpec
    from app.engines.network_windows.engine import NetworkWindowsEngine, verify_manifest
    spec = ListSpec(name='feodo_tracker', url='https://feodotracker.abuse.ch/invented.txt',
                    fetched_at='2026-01-04T00:00:00Z', path=Path('invented.txt'), size=1, sha256='c' * 64, rows=1,
                    format='ip_lines')
    lists = Blocklists(lists={'feodo_tracker': spec}, ips={C2: ('feodo_tracker',)}, lock_sha256=LOCK_SHA)
    manifest = write_shipped(tmp_path, lists=[('feodo_tracker', LOCK_SHA)])
    return NetworkWindowsEngine(verify_manifest(manifest, tmp_path), lists=lists, popular_rank=lambda d: None)


def test_n3_is_reported_not_visible_with_the_indicator_store_reason(tmp_path, monkeypatch):
    block_network(monkeypatch)
    log = write_firewall(tmp_path / 'pfirewall.log', [firewall_line(src='192.168.44.10', dst=C2, dport='443')])
    collect = network_collector(engine=engine(tmp_path), pseudonymizer=Pseudonymizer(HOST_KEY), firewall_logs=[log],
                                device_name=DEVICE_NAME, local_tz=timezone.utc)
    result = AgentRunner(HOST_KEY, {'network.windows': collect}, device_name=DEVICE_NAME).run()
    coverage = result.coverage.engines['network.windows']
    assert coverage.detections['N3'] == 'not_visible'
    assert 'indicator_store_unavailable' in coverage.health
    assert result.findings, 'the other rules still run and still report findings'
    assert result.dropped == {}


def test_other_engines_do_not_get_the_n3_note(tmp_path):
    result = AgentRunner(HOST_KEY, {'malware.files': lambda: __import__('app.agent.runner', fromlist=['x']).CollectorResult()},
                         device_name=DEVICE_NAME).run()
    assert 'indicator_store_unavailable' not in result.coverage.engines['malware.files'].health
    assert 'N3' not in json.loads(result.coverage.model_dump_json())['engines']['malware.files']['detections']