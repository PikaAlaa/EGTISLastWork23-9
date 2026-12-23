"""The 8 shipped Sigma rules, unmodified, from the pinned local package (design host-engine-v1 §2.2, §6).

Skipped where the pinned files are not installed (data/scripts/fetch_sigma.py and fetch_attack.py).
Events are invented and pass through a real EVTX file and the reader.
"""
import pytest

from app.engines.host.engine import load_engine
from app.engines.host.reader import read_files
from host_fixtures import event, write_evtx
from malware_fixtures import block_network
from test_host_engine import PSEUDO, Observation, he
from datetime import datetime, timezone

SYSMON = dict(channel='Microsoft-Windows-Sysmon/Operational', provider='Microsoft-Windows-Sysmon')
PS = dict(channel='Microsoft-Windows-PowerShell/Operational', provider='Microsoft-Windows-PowerShell')
EVENTLOG = dict(provider='Microsoft-Windows-Eventlog')
PLINK = 'Command-line SSH, Telnet, and Rlogin client'
WFP = dict(SourcePort=3389, DestPort=50000, SourceAddress='192.0.2.1')
SVCHOST, MSHTA = 'C:\\Windows\\System32\\svchost.exe', 'C:\\Windows\\System32\\mshta.exe'
# rule id prefix -> (event that must match, near miss that must not)
CASES = {
    '48a61b29': (event(1, Description=PLINK, CommandLine='plink -R 1:127.0.0.1:2 x', **SYSMON),
                 event(1, Description=PLINK, CommandLine='plink x', **SYSMON)),
    '51e33403': (event(4624, LogonType=10, IpAddress='127.0.0.1'), event(4624, LogonType=3, IpAddress='127.0.0.1')),
    '5bed80b6': (event(5156, DestAddress='127.0.0.1', **WFP), event(5156, DestAddress='192.0.2.2', **WFP)),
    '614cf376': (event(4702, TaskContentNew='C:\\Users\\Public\\x powershell'),
                 event(4702, TaskContentNew='C:\\Program Files\\x powershell')),
    'ca8b77a9': (event(4104, ScriptBlockText='$Host.UI.PromptForCredential("a")', **PS),
                 event(4104, ScriptBlockText='Get-Date', **PS)),
    'cea72823': (event(4688, NewProcessName='C:\\Windows\\wscript.exe', CommandLine='wscript C:\\Users\\Public\\a.vbs'),
                 event(4688, NewProcessName='C:\\Windows\\wscript.exe', CommandLine='wscript C:\\Apps\\a.vbs')),
    'd99b79d2': (event(1102, **EVENTLOG), event(1100, **EVENTLOG)),
    'ed5d72a6': (event(1, Image=MSHTA, ParentImage=SVCHOST, **SYSMON),
                 event(1, Image=MSHTA, ParentImage='C:\\Windows\\explorer.exe', **SYSMON)),
}


@pytest.fixture(scope='module')
def engine():
    loaded = load_engine()
    if loaded.sigma_error in ('sigma_rules_missing', 'attack_catalogue_not_installed'):
        pytest.skip(loaded.sigma_error)
    return loaded


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    block_network(monkeypatch)


def outcome(engine, path, events):
    result = read_files([write_evtx(path, [dict(e) for e in events])])
    return engine.process(Observation(he.OBSERVATION_KIND, 'host_imports:1', datetime.now(timezone.utc),
                                      {'read': result, 'pseudonymizer': PSEUDO}))


def matched(out):
    return {f.evidence.details['sigma']['id'][:8] for f in out.findings if f.kind == 'sigma_rule_match'}


def test_all_14_shipped_rules_are_ready(engine):
    health = engine.health()
    assert (health['reasons'], health['running_rules']) == ([], 14)
    assert {rule[6:14] for rule in engine.shipped.sigma} == set(CASES)


@pytest.mark.parametrize('rule', CASES)
def test_each_shipped_rule_matches_its_event_and_not_a_near_miss(engine, tmp_path, rule):
    hit, miss = CASES[rule]
    out = outcome(engine, tmp_path / 'hit.evtx', [hit])
    assert matched(out) == {rule}
    he_id = next(r for r in engine.shipped.sigma if r[6:14] == rule)
    (finding,) = [f for f in out.findings if f.kind == 'sigma_rule_match']
    assert finding.severity == engine.shipped.sigma[he_id]['level'] and finding.attack
    assert finding.evidence.details['sigma']['author'] and out.coverage['detections'][he_id] == 'visible'
    from app.services.agent_privacy import check_finding
    check_finding(finding)
    assert matched(outcome(engine, tmp_path / 'miss.evtx', [miss])) == set()


def test_a_cleared_log_is_two_findings_that_do_not_confirm_each_other(engine, tmp_path):
    out = outcome(engine, tmp_path / 'cleared.evtx', [CASES['d99b79d2'][0]])
    assert {(f.kind, f.confidence) for f in out.findings} == {
        ('audit_log_tampering', 'single_signal'), ('sigma_rule_match', 'single_signal')}
