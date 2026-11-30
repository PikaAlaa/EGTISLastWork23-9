"""End-to-end pipeline on an isolated in-memory SQLite database (conftest `db`/`client`), real services only.

Every input is INVENTED: domains under example.com and the reserved .test TLD, addresses from 192.0.2.0/24
and 2001:db8::/32, made-up hashes and device names. Nothing is fetched; no message is real Egyptian SMS.

Flow: (1) /analyze an Arabic SMS and an English URL; (2) record host, malware and network findings for two
devices through record_findings; (3) incident correlation with ATT&CK techniques, device-risk bands, draft
recommended actions hidden, STIX export of allowed sources only with a de-fanged note; (4) agent pairing,
batch and revoke through the HTTP API.
"""
import importlib.util
import io
import json
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy.orm import sessionmaker

from agent_fixtures import batch, host_finding
from app.core import device_names as dn
from app.core.findings import Finding
from app.core.indicators import normalize_hash, normalize_ip, sha256_hex
from app.core.url_utils import parse_url, url_hash
from app.engines.host.pseudonyms import Pseudonymizer
from app.models import BlacklistEntry, FindingDevice, FindingRecord, Incident, ScanResult
from app.services.feeds import activate_snapshot
from app.services.findings import record_findings
from app.services.indicators import sync_feed_indicators

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('etis_export_stix_e2e', ROOT / 'data/scripts/export_stix.py')
export_stix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(export_stix)

NOW = datetime.now(timezone.utc).replace(microsecond=0)
ARABIC_SMS_URL = 'https://secure-verify.bank-alerts.test/login'
ARABIC_SMS = f'عميلنا العزيز، تم إيقاف حسابك مؤقتاً. أدخل الرقم السري ورمز التحقق فوراً: {ARABIC_SMS_URL}'
ENGLISH_URL = 'http://192.0.2.45:8080/login/verify'
RESTRICTED_URL = 'https://prize-claim.example.com/winner'       # only on an OpenPhish feed: never exported
FILE_HASH = sha256_hex('etis-e2e-invented-dropper')
C2_V4, C2_V6 = '192.0.2.77', '2001:db8::77'
HOST_KEY = bytes(range(32))                                      # invented endpoint pseudonym key


def add_feed(db, url, source):
    p = parse_url(url)
    db.add(BlacklistEntry(url=p.canonical, url_hash=url_hash(p.canonical), domain=p.host, source=source,
                          first_seen=date.today(), last_seen=date.today(), reputation_score=90.0))
    db.commit()


# ---------------------------------------------------------------- (1) analyze

def analyze(client, payload):
    response = client.post('/analyze', json=payload)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['saved'] is True and body['save_error'] is None
    return body


def test_analyze_arabic_sms_and_english_url(client, db):
    activate_snapshot(db, 'manual', [ARABIC_SMS_URL], validate=False)
    sync_feed_indicators(db)
    sms = analyze(client, {'text': ARABIC_SMS, 'sender_type': 'mobile_number'})
    assert sms['verdict'] == 'HIGH' and sms['decisive_reason'] == 'blacklist_exact'
    url = analyze(client, {'url': ENGLISH_URL})
    assert url['verdict'] == 'MEDIUM' and url['decisive_reason'] == 'url_patterns'
    # Scan records keep hashes, verdicts and reason codes only; no submitted text or URL is stored.
    assert db.query(ScanResult).count() == 2
    stored = json.dumps([r.engine_breakdown for r in db.query(ScanResult)], ensure_ascii=False)
    stored += json.dumps([r.evidence for r in db.query(FindingRecord)], ensure_ascii=False)
    for marker in ('عميلنا', 'bank-alerts', '192.0.2.45', 'login/verify'):
        assert marker not in stored
    # Both warnings became phishing findings with incidents.
    phishing = db.query(FindingRecord).filter(FindingRecord.engine_name == 'phishing.analyze').all()
    assert sorted(f.severity for f in phishing) == ['high', 'medium']
    assert all(f.incident_id for f in phishing)


# ---------------------------------------------------------------- (2) device findings

def endpoint_ref(name):
    return dn.endpoint_device_ref(Pseudonymizer(HOST_KEY), name)


def make(engine, domain, kind, severity, confidence, device, *, refs=(), attack=(), reasons=(), hours=3):
    observed = NOW - timedelta(hours=hours)
    return Finding.model_validate_json(json.dumps({
        'engine': {'name': engine, 'version': 'e2e-invented-v1'}, 'domain': domain, 'kind': kind,
        'severity': severity, 'confidence': confidence, 'indicators': list(refs),
        'attack': [{'technique_id': t, 'matrix': 'enterprise', 'attack_version': '20.0', 'basis': b}
                   for t, b in attack],
        'evidence': {'reasons': list(reasons), 'details': {'device_ref': device}},
        'observed_at': observed.isoformat(), 'created_at': NOW.isoformat(),
        'source': {'kind': 'import', 'ref': f'e2e:{uuid.uuid4()}'}}))


def file_ref(role):
    return {'type': 'hash', 'value_hash': normalize_hash(FILE_HASH, 'sha256').value_hash, 'value': None,
            'role': role, 'hash_algo': 'sha256'}


def ip_ref(ip):
    return {'type': 'ip', 'value_hash': normalize_ip(ip).value_hash, 'value': None, 'role': 'remote_endpoint'}


@pytest.fixture
def devices(db):
    a, b = endpoint_ref('e2e-invented-pc-a'), endpoint_ref('e2e-invented-pc-b')
    record_findings(db, [
        make('malware.files', 'malware', 'known_bad_hash', 'high', 'confirmed', a, refs=[file_ref('scanned_file')],
             attack=[('T1027.002', 'yara_packer_tag')], reasons=['hash_list_malicious', 'yara_rule_match']),
        make('host.windows', 'host', 'office_spawned_shell', 'high', 'corroborated', a,
             refs=[file_ref('executed_file')], reasons=['office_child_shell'],
             attack=[('T1204.002', 'h11_office_child'), ('T1059.001', 'h11_powershell_child')]),
        make('network.windows', 'network', 'known_bad_destination', 'high', 'single_signal', a,
             refs=[ip_ref(C2_V4), file_ref('connecting_process')], reasons=['blocklist_ip_connection']),
        make('network.windows', 'network', 'unusual_port', 'medium', 'single_signal', a, refs=[ip_ref(C2_V4)],
             attack=[('T1571', 'n7_with_n1')], reasons=['unusual_remote_port']),
        make('network.windows', 'network', 'known_bad_destination', 'medium', 'corroborated', b,
             refs=[ip_ref(C2_V4), ip_ref(C2_V6)], reasons=['blocklist_ip_dropped'], hours=30),
    ])
    db.commit()
    key = dn.load_server_key()
    return dn.wrap_ref(a, 'device', key), dn.wrap_ref(b, 'device', key)


def test_device_findings_are_stored_with_srv_refs_only(db, devices):
    stored_a, stored_b = devices
    assert {r.device_ref for r in db.query(FindingDevice)} == {stored_a, stored_b}
    evidence = json.dumps([r.evidence for r in db.query(FindingRecord)])
    assert 'hmac:' not in evidence and evidence.count('srv:') == 5


# ---------------------------------------------------------------- (3) correlation, risk, actions, STIX

def test_findings_correlate_into_one_incident_with_attack_techniques(client, db, devices):
    incident_ids = {r.incident_id for r in db.query(FindingRecord)}
    assert len(incident_ids) == 1 and None not in incident_ids      # shared file hash and C2 address
    incident = db.get(Incident, incident_ids.pop())
    assert incident.severity == 'high' and incident.status == 'open'
    detail = client.get(f'/incidents/{incident.id}').json()
    assert len(detail['findings']) == 5
    assert {t['technique_id'] for t in detail['techniques']} >= {'T1027.002', 'T1204.002', 'T1059.001', 'T1571'}


def test_device_risk_bands(client, devices):
    stored_a, stored_b = devices
    listing = client.get('/device-risk').json()
    bands = {d['device_ref']: (d['band'], d['points']) for d in listing['results']}
    # A: 6 + 5 + 3 + 1 + cross-engine 6 (malware, host, network each >= 3 points) = 21; B: medium/corroborated 2.
    assert bands == {stored_a: ('high', 21), stored_b: ('low', 2)}
    detail = client.get('/device-risk/detail', params={'device_ref': stored_a}).json()
    assert detail['cross_engine'] == {'points': 6, 'domains': ['host', 'malware', 'network']}


def test_draft_recommended_actions_are_hidden(client, devices):
    catalogue = client.get('/recommended-actions').json()
    assert catalogue['show_drafts'] is False and catalogue['reviewed_texts'] == 0
    assert catalogue['entries'] == {} and catalogue['kind_defaults'] == {} and catalogue['fallback'] is None
    incident_id = client.get('/incidents').json()['results'][0]['id']
    detail = client.get(f'/incidents/{incident_id}').json()
    assert detail['recommended_actions'] == []
    assert all(f['recommended_actions'] == [] for f in detail['findings'])
    risk = client.get('/device-risk/detail', params={'device_ref': devices[0]}).json()
    assert all(r['recommended_action'] is None for r in risk['counted'])


def test_stix_export_writes_allowed_sources_only_with_defanged_note(client, db, tmp_path):
    activate_snapshot(db, 'manual', [ARABIC_SMS_URL], validate=False)
    activate_snapshot(db, 'openphish', [RESTRICTED_URL], validate=False)
    sync_feed_indicators(db)
    analyze(client, {'text': ARABIC_SMS, 'sender_type': 'mobile_number'})
    analyze(client, {'url': RESTRICTED_URL})
    env = tmp_path / '.env'
    env.write_text(f'ETIS_STIX_NAMESPACE={uuid.UUID(int=0xe2e)}\n', encoding='utf-8')
    target, out = tmp_path / 'bundle.json', io.StringIO()
    code = export_stix.main(['--open', '--out', str(target)], session_factory=sessionmaker(bind=db.get_bind()),
                            env_file=env, out=out, lists_loader=lambda: None, now=NOW)
    assert code == export_stix.EXIT_OK, out.getvalue()
    summary = json.loads(out.getvalue())
    text = target.read_text(encoding='utf-8')
    bundle = json.loads(text)
    patterns = [o['pattern'] for o in bundle['objects'] if o['type'] == 'indicator']
    canonical = parse_url(ARABIC_SMS_URL).canonical
    assert f"[url:value = '{canonical}']" in patterns                 # analyst-entered (manual feed): real value
    assert 'prize-claim' not in text                                   # OpenPhish value: counted, never written
    assert summary['not_exported_by_reason'].get('restricted_feed', 0) >= 1
    notes = [o for o in bundle['objects'] if o['type'] == 'note']
    assert len(notes) == 1
    assert 'hxxps://secure-verify[.]bank-alerts[.]test' in notes[0]['content']
    assert 'https://secure-verify.bank-alerts.test' not in notes[0]['content']
    assert all(o.get('object_marking_refs') for o in bundle['objects'] if o['type'] != 'marking-definition')


# ---------------------------------------------------------------- (4) agent pairing, batch, revoke

def test_agent_pairing_batch_and_revoke(client, db):
    device = endpoint_ref('e2e-invented-agent-pc')
    invite = client.post('/devices/pairing-invites', json={'display_label': 'e2e-invented-pc'})
    assert invite.status_code == 200, invite.text
    paired = client.post('/agent/v1/pair', json={
        'schema_version': 'agent-pair-v1', 'pairing_code': invite.json()['pairing_code'], 'device_ref': device,
        'agent_instance_id': str(uuid.uuid4()), 'agent_version': 'agent-v1.0.0',
        'notice_version_ack': 'pdpl-notice-v1'})
    assert paired.status_code == 200, paired.text
    assert device not in paired.text                                   # the endpoint ref is never echoed
    token, device_id = paired.json()['agent_token'], paired.json()['device_id']
    auth = {'Authorization': f'Bearer {token}'}
    reused = client.post('/agent/v1/pair', json={
        'schema_version': 'agent-pair-v1', 'pairing_code': invite.json()['pairing_code'], 'device_ref': device,
        'agent_instance_id': str(uuid.uuid4()), 'agent_version': 'agent-v1.0.0', 'notice_version_ack': 'pdpl-notice-v1'})
    assert reused.status_code == 401 and reused.json()['detail'] == 'pairing_code_invalid'

    payload = batch([host_finding(device, observed_at=(NOW - timedelta(hours=1)).isoformat())])
    accepted = client.post('/agent/v1/batches', json=payload, headers=auth)
    assert accepted.status_code == 200, accepted.text
    assert accepted.json()['accepted_findings'] == 1
    again = client.post('/agent/v1/batches', json=payload, headers=auth)
    assert again.json()['duplicate_batch'] is True
    other = endpoint_ref('e2e-invented-other-pc')
    spoofed = client.post('/agent/v1/batches', json=batch([host_finding(other)]), headers=auth)
    assert spoofed.status_code == 422 and spoofed.json()['detail'] == 'device_ref_mismatch'
    stored = dn.wrap_ref(device, 'device', dn.load_server_key())
    record = db.query(FindingRecord).filter(FindingRecord.source_kind == 'sensor').one()
    assert record.evidence['details']['host_ref'] == stored and 'hmac:' not in json.dumps(record.evidence)

    revoked = client.post(f'/devices/{device_id}/revoke', json={'reason': 'e2e_invented'})
    assert revoked.status_code == 200 and revoked.json()['status'] == 'revoked'
    refused = client.post('/agent/v1/batches', json=batch([host_finding(device)]), headers=auth)
    assert refused.status_code == 401 and refused.json()['detail'] == 'device_revoked'
    detail = client.get(f'/devices/{device_id}').json()
    assert [f['from_revoked_device'] for f in detail['findings']['items']] == [True]


@pytest.mark.xfail(strict=True, reason='finding: /device-risk returns device_status null on main although '
                   '010_agent_devices exists (assert [None] == [\'revoked\']); fixed on feat/demo a72d6ef. '
                   'Strict: remove this marker when that fix is merged.')
def test_device_risk_marks_findings_of_a_revoked_agent_device(client, db):
    """core-v2 §3.3 / windows-agent-lan-v1 Q3: once 010_agent_devices exists, /device-risk joins
    devices.status and marks rows of a revoked device."""
    test_agent_pairing_batch_and_revoke(client, db)
    stored = dn.wrap_ref(endpoint_ref('e2e-invented-agent-pc'), 'device', dn.load_server_key())
    listing = client.get('/device-risk').json()
    assert [d['device_status'] for d in listing['results'] if d['device_ref'] == stored] == ['revoked']
    detail = client.get('/device-risk/detail', params={'device_ref': stored}).json()
    assert detail['device_status'] == 'revoked'
    assert detail['counted'] and all(r['from_revoked_device'] is True for r in detail['counted'])
