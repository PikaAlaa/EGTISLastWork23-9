"""host.windows end to end: migration 011, data/scripts/import_host.py, retention, API, agent (design §6-§8).

Every log is an invented EVTX file built in tmp_path; no real log is read. Sockets are blocked.
"""
import importlib.util
import io
import json
import logging
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.agent import cli
from app.agent.runner import AgentRunner, host_collector
from app.core.database import Base
from app.core.findings import Finding
from app.core.indicators import sha256_hex
from app.engines.host import engine as host_engine
from app.engines.host.pseudonyms import KEY_ENV, Pseudonymizer
from app.engines.registry import EngineRegistry
from app.models import (FindingAttack, FindingDevice, FindingRecord, HostImport, Incident, IncidentEvent, Indicator,
                        IndicatorSighting)
from app.routers import host_imports as host_router
from app.services.findings import record_findings
from host_fixtures import event, write_evtx
from test_host_engine import build
from test_host_sigma import SCRIPT_BLOCK
from test_malware_api import block_outbound

ROOT = Path(__file__).resolve().parents[2]
KEY = bytes.fromhex('24' * 32)
PC, OUTSIDE = 'MARKER-PC-7731', '203.0.113.66'
MARKERS = ('marker', OUTSIDE, 's-1-5-21', 'c:\\')
SYSMON = dict(channel='Microsoft-Windows-Sysmon/Operational', provider='Microsoft-Windows-Sysmon')
PS = dict(channel='Microsoft-Windows-PowerShell/Operational', provider='Microsoft-Windows-PowerShell')


def _load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


command = _load('etis_import_host', 'data/scripts/import_host.py')
retention = _load('etis_retention_host', 'data/scripts/retention.py')


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    block_outbound(monkeypatch)
    monkeypatch.delenv(KEY_ENV, raising=False)
    host_router._health_cache.clear()


def log_file(folder, computer=PC):
    folder.mkdir(parents=True, exist_ok=True)
    return write_evtx(folder / 'marker-export.evtx', [
        event(4732, computer=computer, TargetSid='S-1-5-32-544', MemberSid='S-1-5-21-7-7-7-1001',
              MemberName='CN=marker-user', SubjectUserName='marker-user'),
        event(4698, at=4000, computer=computer, TaskName='\\marker-task', SubjectUserName='marker-user'),
        event(4624, at=8000, computer=computer, LogonType=10, IpAddress=OUTSIDE, TargetUserName='marker-user',
              TargetDomainName=computer),
        event(1, at=12000, computer=computer, Image='C:\\marker\\powershell.exe', ParentImage='C:\\marker\\WINWORD.EXE',
              CommandLine='powershell marker-command', Hashes='SHA256=' + '3' * 64, **SYSMON),
        event(1000, at=12001, channel='Marker-Software/Operational', provider='Marker-Software', computer=computer),
        event(4624, at=12002, computer=computer, LogonType=2, TargetUserName='marker-user')])


def native_engine():
    return build(native={'H4': 'samples', 'H7': 'samples', 'H9': 'unvalidated_on_samples',
                         'H11': 'unvalidated_on_samples'})


def run(db, tmp_path, paths, engine=None, key=True, extra=()):
    env = tmp_path / 'invented.env'
    env.write_text(f'{KEY_ENV}={KEY.hex()}\n' if key else '', encoding='utf-8')
    out = io.StringIO()
    code = command.main(['--evtx', *map(str, paths), *extra], out=out, env_file=env, engine=engine or native_engine(),
                        session_factory=sessionmaker(bind=db.get_bind(), expire_on_commit=False),
                        target_registry=EngineRegistry())
    return code, out.getvalue()


# ---------------------------------------------------------------- migration

def migrate(db_path, *args):
    subprocess.run([sys.executable, '-m', 'alembic', *args], cwd=ROOT, check=True, capture_output=True, text=True,
                   env={**os.environ, 'DATABASE_URL': 'sqlite:///' + db_path.as_posix()})


def test_migration_matches_the_model_and_downgrades(tmp_path):
    path = tmp_path / 'scratch.db'

    def tables():
        with sqlite3.connect(path) as conn:
            return {name for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}

    def shape(engine):
        return sorted((c['name'], str(c['type']), bool(c['nullable'])) for c in inspect(engine).get_columns('host_imports'))
    migrate(path, 'upgrade', 'head')
    metadata, migrated = create_engine('sqlite://'), create_engine('sqlite:///' + path.as_posix())
    Base.metadata.create_all(metadata)
    assert shape(migrated) == shape(metadata)
    assert [i['name'] for i in inspect(migrated).get_indexes('host_imports')] == ['ix_host_imports_started_at']
    migrated.dispose()
    migrate(path, 'downgrade', '010_agent_devices')
    assert 'host_imports' not in tables() and 'devices' in tables()
    migrate(path, 'upgrade', 'head')
    assert 'host_imports' in tables()


# ---------------------------------------------------------------- the command

def test_import_stores_findings_an_incident_and_one_record(db, tmp_path):
    code, out = run(db, tmp_path, [log_file(tmp_path / 'marker-folder')])
    assert code == command.EXIT_OK
    row = db.query(HostImport).one()
    assert row.findings_by_kind == {'new_local_admin': 1, 'new_scheduled_task': 1, 'office_spawned_shell': 1,
                                    'outside_rdp_logon': 1}
    assert row.counts == {'events': {'Security:4624': 2, 'Security:4698': 1, 'Security:4732': 1,
                                     'Microsoft-Windows-Sysmon/Operational:1': 1, 'other': 1}, 'alerts': 4}
    assert row.files[0]['events'] == 6 and row.finished_at and row.span_first < row.span_last
    records = {r.kind: r for r in db.query(FindingRecord).filter_by(engine_name='host.windows')}
    assert {r.source_ref for r in records.values()} == {f'host_imports:{row.id}'}
    assert {k: r.incident_id is not None for k, r in records.items()} == {
        'outside_rdp_logon': True, 'office_spawned_shell': True,
        'new_local_admin': False, 'new_scheduled_task': False}      # no address, link or file: nothing to correlate by (core-v1 §3.2)
    refs = {r.device_ref for r in db.query(FindingDevice)}
    assert len(refs) == 1 and refs.pop().startswith('srv:')
    assert {t.technique_id for t in db.query(FindingAttack)} >= {'T1098.007', 'T1053.005', 'T1204.002', 'T1133'}
    report = json.loads(out[:out.rindex('}') + 1])
    assert report['findings_by_kind'] == row.findings_by_kind and 'personal data' in out


def test_no_private_value_reaches_the_database_the_output_or_the_log(db, tmp_path, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    _, out = run(db, tmp_path, [log_file(tmp_path / 'marker-folder')])
    dump = '\n'.join(db.connection().connection.driver_connection.iterdump()).lower()
    dump = dump.replace('00000000000000', '')
    everything = dump + out.lower() + caplog.text.lower() + str(capsys.readouterr()).lower()
    for marker in MARKERS:
        assert marker not in everything
    assert Pseudonymizer(KEY).host_ref(PC) not in dump                # only the server-side form is stored


def test_command_refuses_with_fixed_codes_and_stores_nothing(db, tmp_path, capsys):
    good = log_file(tmp_path / 'logs')
    bad = tmp_path / 'marker-bad.evtx'
    bad.write_bytes(b'not a log')
    assert run(db, tmp_path, [good], key=False)[0] == command.EXIT_REFUSED
    assert run(db, tmp_path, [good], extra=['--local-net', 'marker'])[0] == command.EXIT_REFUSED
    assert run(db, tmp_path, [good, bad])[0] == command.EXIT_REFUSED
    assert run(db, tmp_path, [tmp_path / 'marker-absent.evtx'])[0] == command.EXIT_REFUSED
    unavailable = host_engine.HostWindowsEngine(None)
    assert run(db, tmp_path, [good], engine=unavailable)[0] == command.EXIT_UNAVAILABLE
    error = capsys.readouterr().err
    for code in ('host_pseudonym_key_missing', 'invalid_local_net', 'shipped_manifest_missing'):
        assert code in error
    assert 'marker' not in error
    assert db.query(HostImport).count() == db.query(FindingRecord).count() == 0


def test_a_failed_import_rolls_back(db, tmp_path, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError('invented')
    monkeypatch.setattr('app.services.findings.record_findings', broken)
    with pytest.raises(RuntimeError):
        run(db, tmp_path, [log_file(tmp_path / 'logs')])
    assert db.query(HostImport).count() == 0


# ---------------------------------------------------------------- correlation

def test_a_download_host_joins_the_open_phishing_incident_of_the_same_domain(db, tmp_path):
    now = datetime(2026, 1, 5, 9, tzinfo=timezone.utc)
    digest = sha256_hex('phish-invented.example')
    (phish,) = record_findings(db, [Finding.model_validate(dict(
        engine={'name': 'phishing.analyze', 'version': 'invented-1'}, domain='phishing', kind='url_phishing',
        severity='high', confidence='corroborated', observed_at=now, created_at=now,
        indicators=[{'type': 'domain', 'value_hash': digest, 'value': None, 'role': 'link_host',
                     'registered_domain_hash': digest}], source={'kind': 'scan', 'ref': 'scan_requests:1'}))])
    db.commit()
    log = write_evtx(tmp_path / 'ps.evtx', [event(
        4104, computer=PC, ScriptBlockText='invented-cradle https://phish-invented.example/a.ps1', **PS)])
    engine = build([(3, 'script', SCRIPT_BLOCK)], native={'H7': 'samples'})
    assert run(db, tmp_path, [log], engine=engine)[0] == command.EXIT_OK
    host = db.query(FindingRecord).filter_by(engine_name='host.windows').one()
    assert host.incident_id == phish.incident_id is not None


def test_the_same_pc_and_account_alone_never_join_findings(db, tmp_path):
    log = write_evtx(tmp_path / 'a.evtx', [
        event(4624, at=n * 8000, computer=PC, LogonType=10, IpAddress=address, TargetUserName='marker-user',
              TargetDomainName=PC) for n, address in enumerate((OUTSIDE, '198.51.100.7'))])
    run(db, tmp_path, [log])
    incidents = {r.incident_id for r in db.query(FindingRecord).filter_by(engine_name='host.windows')}
    assert len(incidents) == db.query(Incident).count() == 2


# ---------------------------------------------------------------- retention

def test_retention_removes_old_imports_and_their_orphan_indicators_only(db, tmp_path):
    for name in ('a', 'b'):
        run(db, tmp_path, [log_file(tmp_path / name)])
    old, recent = db.query(HostImport).order_by(HostImport.id).all()

    def age(row, days):
        row.started_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
        db.commit()
    age(old, 31)
    assert retention.delete_expired_host(db) == {'host_imports': 1, 'findings': 4, 'indicators': 0}   # default: 30 days
    assert [r.id for r in db.query(HostImport)] == [recent.id]
    assert db.query(IncidentEvent).filter_by(action='findings_expired').count() >= 1
    age(recent, 31)
    assert retention.delete_expired_host(db)['indicators'] == 2                    # the address and the file hash
    assert db.query(FindingRecord).filter_by(engine_name='host.windows').count() == 0
    assert db.query(Indicator).filter(Indicator.value_hash.in_([sha256_hex(OUTSIDE), sha256_hex('3' * 64)])).count() == 0
    assert db.query(IndicatorSighting).filter_by(source_name='host.windows').count() == 0


# ---------------------------------------------------------------- API

def test_api_lists_imports_and_shows_findings_without_private_values(client, db, tmp_path):
    for name in ('a', 'b'):
        run(db, tmp_path, [log_file(tmp_path / name)])
    body = client.get('/host/imports?limit=1').json()
    assert (body['total_matching'], [i['id'] for i in body['results']]) == (2, [2])
    detail = client.get('/host/imports/2').json()
    assert [f['kind'] for f in detail['findings']] == ['new_local_admin', 'new_scheduled_task', 'outside_rdp_logon',
                                                       'office_spawned_shell']
    office = detail['findings'][3]
    assert (office['parent'], office['child'], office['sigma']) == ('winword.exe', 'powershell.exe', None)
    assert office['host_ref'].startswith('srv:') and office['rule_validation'] == 'unvalidated_on_samples'
    text = json.dumps(detail).lower()
    assert not [m for m in MARKERS if m in text]
    assert client.get('/host/imports/99').status_code == 404
    health = client.get('/host/health').json()
    assert health['available'] and len(health['shipped_rules']) == 14 and health['last_import']['id'] == 2


def test_api_shows_sigma_attribution(client, db, tmp_path):
    log = write_evtx(tmp_path / 'ps.evtx', [event(4104, computer=PC, ScriptBlockText='invented-cradle', **PS)])
    run(db, tmp_path, [log], engine=build([(3, 'script', SCRIPT_BLOCK)], native={'H7': 'samples'}))
    (finding,) = client.get('/host/imports/1').json()['findings']
    assert finding['sigma']['author'] == 'ETIS tests (invented rule)' and finding['sigma']['licence'] == 'DRL-1.1'
    assert finding['sigma']['link'].startswith('https://github.com/SigmaHQ/sigma/blob/')


def test_api_is_read_only_and_needs_the_key(client, monkeypatch):
    from app.core import security
    from app.main import app
    paths = {p: set(ops) for p, ops in app.openapi()['paths'].items() if p.startswith('/host/')}
    assert paths == {p: {'get'} for p in ('/host/imports', '/host/imports/{import_id}', '/host/health')}
    from dataclasses import replace
    monkeypatch.setattr(security, 'settings', replace(security.settings, api_key='server-only-test-key'))
    for path in ('/host/imports', '/host/imports/1', '/host/health'):
        assert client.get(path).status_code == 401


def test_console_page_links_only_to_the_rule_source_and_shows_commands_as_text():
    page = (ROOT / 'etis-frontend/src/pages/HostImportsPage.tsx').read_text(encoding='utf-8')
    assert page.count('https://') == 1 and page.count('<Link') == 1 and 'startsWith(SIGMA_LINK_PREFIX)' in page
    for forbidden in ('window.open', 'dangerouslySetInnerHTML', 'fetch(', 'XMLHttpRequest', 'method:'):
        assert forbidden not in page, forbidden
    client = (ROOT / 'etis-frontend/src/api/client.ts').read_text(encoding='utf-8')
    block = client.split('host.windows imports', 1)[1].split('// ----', 1)[0]
    assert 'method' not in block and block.count('request<') == 3


def test_console_translates_every_code_the_engine_can_show():
    for language in ('en', 'ar'):
        text = json.loads((ROOT / f'etis-frontend/src/i18n/locales/{language}.json').read_text(encoding='utf-8'))
        shipped = host_engine.verify_manifest()
        assert set(text['host']['reason']) == host_engine.REASON_CODES
        assert {*host_engine.KINDS.values(), host_engine.SIGMA_KIND} <= set(text['soc']['kind'])
        assert set(text['host']['detection']) == {*shipped.native, 'sigma'}
        assert {'sigma:' + rule for rule in text['host']['sigmaTitle']} == set(shipped.sigma)
        assert {'executed_file', 'download_host', 'download_url', 'remote_endpoint'} <= set(text['soc']['role'])


# ---------------------------------------------------------------- LAN agent

def agent_run(paths, engine=None):
    collector = host_collector(engine=engine or native_engine(), pseudonymizer=Pseudonymizer(KEY), evtx=paths)
    return AgentRunner(KEY, {'host.windows': collector}, device_name=PC).run()


def test_agent_reports_host_findings_and_coverage(tmp_path):
    result = agent_run([log_file(tmp_path / 'logs'), tmp_path / 'absent.evtx'])
    assert len(result.findings) == 4 and result.dropped == {}
    coverage = result.coverage.engines['host.windows']
    assert {k: (s.status, s.records) for k, s in coverage.sources.items()} == {
        'evtx_1': ('read', 6), 'evtx_2': ('unreadable_or_absent', 0)}
    assert coverage.detections['H4'] == 'visible' and coverage.detections['H1'] == 'inactive' and coverage.health == []


def test_agent_drops_findings_about_another_computer(tmp_path):
    result = agent_run([log_file(tmp_path / 'logs', computer='OTHER-PC')])
    assert result.findings == [] and result.dropped == {'host.windows': {'device_ref_mismatch': 4}}


def test_agent_cli_option_configures_the_host_engine(tmp_path):
    args = cli.build_parser().parse_args(['run', '--host-evtx', 'a.evtx', '--host-evtx', 'b.evtx'])
    collectors = cli.default_collectors(args, {'host_pseudonym_key': KEY.hex()}, {'local_nets': []}, PC)
    assert set(collectors) == {'host.windows'}
    args = cli.build_parser().parse_args(['run'])
    assert cli.default_collectors(args, {}, {}, PC) == {}
