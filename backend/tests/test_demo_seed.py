"""Demo database builder (scripts/demo_seed.py). Every value it writes is invented demo data.

The builder runs in a subprocess against a SQLite file and a key file in tmp_path only, so the
configured database and the project's var/demo files are never touched.
"""
import importlib.util
import json
import os
import sqlite3
from contextlib import closing
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('etis_demo_seed', ROOT / 'scripts/demo_seed.py')
demo_seed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo_seed)


def run(*args, env=None):
    environ = {**os.environ, 'PYTHONUTF8': '1', **(env or {})}
    # The child must build its own settings: drop the test-session values conftest set.
    for name in ('DATABASE_URL', 'ETIS_API_KEY', 'ETIS_SERVER_REF_KEY', 'ETIS_RATE_LIMIT'):
        if env is None or name not in env:
            environ.pop(name, None)
    return subprocess.run([sys.executable, str(ROOT / 'scripts/demo_seed.py'), *args], cwd=ROOT, env=environ,
                          capture_output=True, text=True, encoding='utf-8', timeout=600)


# ---------------------------------------------------------------- refusals (no subprocess)

def test_refuses_the_configured_database(tmp_path):
    target = tmp_path / 'etis.db'
    with pytest.raises(demo_seed.Refused, match='demo_db_is_configured_database'):
        demo_seed.check_target(target, False, f'sqlite:///{target.as_posix()}')
    with pytest.raises(demo_seed.Refused, match='demo_db_is_configured_database'):
        demo_seed.check_target(target, True, f'sqlite:///{target.as_posix()}')


def test_refuses_an_existing_file_without_reset(tmp_path):
    target = tmp_path / 'demo.db'
    target.write_bytes(b'')
    with pytest.raises(demo_seed.Refused, match='demo_db_exists_use_reset'):
        demo_seed.check_target(target, False, 'sqlite:///elsewhere.db')
    demo_seed.check_target(target, True, 'sqlite:///elsewhere.db')


def test_configured_url_follows_environment_then_env_file_then_default(tmp_path):
    env_file = tmp_path / '.env'
    assert demo_seed.configured_database_url({'DATABASE_URL': 'sqlite:///a.db'}, env_file) == 'sqlite:///a.db'
    env_file.write_text('DATABASE_URL=sqlite:///b.db\n', encoding='utf-8')
    assert demo_seed.configured_database_url({}, env_file) == 'sqlite:///b.db'
    assert demo_seed.configured_database_url({}, tmp_path / 'none.env').endswith('var/etis.db')


def test_demo_keys_are_generated_once_and_reused(tmp_path):
    path = tmp_path / 'demo.env'
    first = demo_seed.demo_keys(path)
    assert set(first) == {'ETIS_API_KEY', 'ETIS_SERVER_REF_KEY', 'ETIS_HOST_PSEUDONYM_KEY',
                          'ETIS_MALWARE_PSEUDONYM_KEY', 'ETIS_STIX_NAMESPACE'}
    assert len(bytes.fromhex(first['ETIS_SERVER_REF_KEY'])) == 32
    assert demo_seed.demo_keys(path) == first


def test_cli_refuses_the_configured_database_and_leaves_it_alone(tmp_path):
    target = tmp_path / 'configured.db'
    target.write_bytes(b'not a database')
    result = run('--db', str(target), '--reset', '--keys', str(tmp_path / 'k.env'),
                 env={'DATABASE_URL': f'sqlite:///{target.as_posix()}'})
    assert result.returncode == demo_seed.EXIT_REFUSED
    assert json.loads(result.stdout) == {'refused': 'demo_db_is_configured_database'}
    assert target.read_bytes() == b'not a database'
    assert not (tmp_path / 'k.env').exists()


def test_cli_refuses_an_existing_demo_file_without_reset(tmp_path):
    target = tmp_path / 'demo.db'
    target.write_bytes(b'keep')
    result = run('--db', str(target), '--keys', str(tmp_path / 'k.env'))
    assert result.returncode == demo_seed.EXIT_REFUSED
    assert json.loads(result.stdout) == {'refused': 'demo_db_exists_use_reset'}
    assert target.read_bytes() == b'keep'


# ---------------------------------------------------------------- full build (slow: two builds)

TABLES = ('scan_requests', 'findings', 'incidents', 'indicators', 'community_reports', 'blacklist_entries',
          'devices', 'finding_devices', 'malware_scans', 'network_windows_imports', 'host_imports', 'campaigns')


def counts(db: Path) -> dict:
    with closing(sqlite3.connect(db)) as conn:
        return {t: conn.execute(f'select count(*) from {t}').fetchone()[0] for t in TABLES}


@pytest.fixture(scope='module')
def built(tmp_path_factory):
    tmp = tmp_path_factory.mktemp('demo')
    db, keys = tmp / 'demo.db', tmp / 'demo.env'
    first = run('--db', str(db), '--keys', str(keys))
    assert first.returncode == 0, first.stderr[-2000:]
    return db, keys, json.loads(first.stdout), counts(db)


def test_build_covers_every_verdict_language_and_risk_band(built):
    db, keys, summary, _ = built
    verdicts = {v['verdict'] for v in summary['scans'].values()}
    assert {'LOW', 'MEDIUM', 'HIGH'} <= verdicts
    assert any(label.startswith('sms_ar') for label in summary['scans'])
    assert any(label.startswith('sms_en') for label in summary['scans'])
    assert any(label.startswith('email_') for label in summary['scans'])
    assert any(label.startswith('url_') for label in summary['scans'])
    with closing(sqlite3.connect(db)) as conn:
        refs = [r[0] for r in conn.execute('select distinct device_ref from finding_devices')]
        assert len(refs) == 4 and all(r.startswith('srv:') for r in refs)
        stored = ' '.join(r[0] for r in conn.execute('select evidence from findings'))
        assert 'hmac:' not in stored.replace('"path_ref": "hmac:', '')  # device/account refs are srv: only
        techniques = {r[0] for r in conn.execute('select technique_id from finding_attack')}
        assert {'T1204.002', 'T1571', 'T1071.004'} <= techniques
        # Only rules that ship may appear, with the confidence the engine would give them.
        shipped = {e['id']: e for e in json.loads((ROOT / 'evaluation/reports/2026-11-host-v1/step9/shipped_manifest.json')
                                                  .read_text(encoding='utf-8'))['native_rules']}
        host = [(json.loads(e)['details'], c) for e, c in conn.execute(
            "select evidence, confidence from findings where engine_name = 'host.windows'")]
        assert {d['detection'] for d, _ in host} == {'H4', 'H7', 'H8', 'H9', 'H11'} and set(shipped) >= {'H4', 'H7', 'H8'}
        for details, confidence in host:
            assert details['detection'] in shipped
            if details['rule_validation'] == 'unvalidated_on_samples':
                assert confidence == 'single_signal'


def test_every_console_endpoint_is_non_empty(built):
    db, keys, _, _ = built
    result = run('--db', str(db), '--keys', str(keys), '--check')
    assert result.returncode == 0, result.stdout + result.stderr[-2000:]
    report = json.loads(result.stdout)
    assert set(report) == set(demo_seed.CONSOLE_ENDPOINTS)
    assert all(count > 0 for count in report.values()), report
    bands = run_bands(db, keys)
    assert bands == ['high', 'elevated', 'low', 'none']


def run_bands(db: Path, keys: Path) -> list[str]:
    code = ('import json,sys,os;sys.argv=["x"];'
            'import importlib.util as u;s=u.spec_from_file_location("d",r"%s");m=u.module_from_spec(s);'
            's.loader.exec_module(m);k=m.demo_keys(m.Path(r"%s"));m._use_demo_env(m.demo_environment(m.Path(r"%s"),k));'
            'from fastapi.testclient import TestClient;from app.main import app;'
            'c=TestClient(app);print(json.dumps([d["band"] for d in c.get("/device-risk",'
            'headers={"X-API-Key":k["ETIS_API_KEY"]}).json()["results"]]))') % (
        ROOT / 'scripts/demo_seed.py', keys, db)
    env = {k: v for k, v in os.environ.items() if k not in ('DATABASE_URL', 'ETIS_API_KEY', 'ETIS_SERVER_REF_KEY')}
    out = subprocess.run([sys.executable, '-c', code], cwd=ROOT, env={**env, 'PYTHONUTF8': '1'},
                         capture_output=True, text=True, encoding='utf-8', timeout=300)
    assert out.returncode == 0, out.stderr[-2000:]
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_reset_is_idempotent(built):
    db, keys, _, before = built
    again = run('--db', str(db), '--keys', str(keys), '--reset')
    assert again.returncode == 0, again.stderr[-2000:]
    assert counts(db) == before
