"""Build a separate, invented ETIS demo database through the real services.

    python scripts/demo_seed.py [--db PATH] [--reset]   build the demo database
    python scripts/demo_seed.py [--db PATH] --check     print how many rows every console endpoint returns

EVERY VALUE HERE IS INVENTED DEMO DATA. Domains use the reserved example.com/.org/.test names, addresses
use the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 2001:db8::/32, phone numbers are
fictitious, and hashes are made up. None of the messages is a real Egyptian SMS and none may be shown
as one. Nothing is fetched and no message or URL leaves this process.

Safety:
- The demo database is its own SQLite file (default `var/demo/etis-demo.db`, ignored by Git). The script
  refuses a path equal to the configured DATABASE_URL (the environment, else `.env`, else the default
  `var/etis.db`), and refuses an existing file unless `--reset` is given. `--reset` deletes only that file.
- The demo has its own keys (API key, server ref key, host pseudonym key, STIX namespace) in the ignored
  `var/demo/demo.env`, created once and never printed. The project `.env` is never read for them or written.

What is seeded (all through the code paths the product uses):
- threat feed: `feeds.activate_snapshot('manual', ...)` and `indicators.sync_feed_indicators`;
- SMS/e-mail/URL scans in Arabic and English: `POST /analyze` (the real pipeline, LOW/MEDIUM/HIGH);
- an e-mail header review: `mail_import.import_eml` on an invented .eml, then `record_findings`;
- community reports, some confirmed with `indicators.review_community_report`;
- four invented devices paired with `agent_devices.create_invite`/`pair`, whose host, malware and network
  Findings arrive with `agent_devices.ingest_batch` (privacy gate, `wrap_ref`, correlation);
- one standalone file scan, one network import and one host import of the first device, written like
  `scan_files.py`/`import_network_windows.py`/`import_host.py` do (record row, `attach_device_ref`, `record_findings`);
- incident workflow steps with `transition_incident` and `add_incident_note`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / 'var' / 'demo' / 'etis-demo.db'
DEMO_ENV = ROOT / 'var' / 'demo' / 'demo.env'
DEMO_MARK = 'DEMO DATA - INVENTED'
EXIT_OK, EXIT_REFUSED = 0, 2

# Console endpoints the pages read (etis-frontend/src/api/client.ts). Each must be non-empty on the demo DB.
CONSOLE_ENDPOINTS = (
    '/stats', '/threats', '/incidents', '/campaigns', '/campaigns/suggestions', '/indicators/{indicator}',
    '/community-reports', '/attack/coverage?matrix=enterprise', '/attack/techniques/{technique}?matrix=enterprise',
    '/malware/scans', '/malware/scans/{malware_scan}', '/malware/health', '/network/windows/imports',
    '/network/windows/imports/{network_import}', '/network/windows/health', '/host/imports',
    '/host/imports/{host_import}', '/host/health', '/recommended-actions',
    '/device-risk', '/device-risk/detail?device_ref={device}', '/incidents/{incident}',
)


class Refused(Exception):
    """Raised with a fixed reason code."""


# ---------------------------------------------------------------- paths, keys and refusals

def sqlite_path(url: str) -> Path | None:
    if not url.startswith('sqlite:///'):
        return None
    return Path(url[len('sqlite:///'):]).resolve()


def configured_database_url(environ=None, env_file: Path = ROOT / '.env') -> str:
    """The DATABASE_URL the normal console would use: environment, else `.env`, else the default."""
    environ = os.environ if environ is None else environ
    value = (environ.get('DATABASE_URL') or '').strip()
    if not value and env_file.is_file():
        from dotenv import dotenv_values
        value = (dotenv_values(env_file).get('DATABASE_URL') or '').strip()
    return value or f'sqlite:///{(ROOT / "var/etis.db").as_posix()}'


def check_target(db_path: Path, reset: bool, configured_url: str) -> None:
    target = db_path.resolve()
    configured = sqlite_path(configured_url)
    if configured is not None and os.path.normcase(str(configured)) == os.path.normcase(str(target)):
        raise Refused('demo_db_is_configured_database')
    if target.exists() and not reset:
        raise Refused('demo_db_exists_use_reset')


def demo_keys(path: Path = DEMO_ENV) -> dict[str, str]:
    """The demo's own keys, generated once into an ignored file and reused. Never printed."""
    names = {'ETIS_API_KEY': lambda: secrets.token_urlsafe(32),
             'ETIS_SERVER_REF_KEY': lambda: secrets.token_hex(32),
             'ETIS_HOST_PSEUDONYM_KEY': lambda: secrets.token_hex(32),
             'ETIS_MALWARE_PSEUDONYM_KEY': lambda: secrets.token_hex(32),
             'ETIS_STIX_NAMESPACE': lambda: str(uuid.uuid4())}
    values = {}
    if path.is_file():
        for line in path.read_text(encoding='utf-8').splitlines():
            name, sep, value = line.partition('=')
            if sep and name in names and value.strip():
                values[name] = value.strip()
    if set(values) != set(names):
        for name, make in names.items():
            values.setdefault(name, make())
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('# ETIS demo keys (invented demo database only). Ignored by Git; never commit.\n'
                        + ''.join(f'{k}={values[k]}\n' for k in names), encoding='utf-8')
    return values


def demo_environment(db_path: Path, keys: dict[str, str]) -> dict[str, str]:
    """Variables that point the backend at the demo database with the demo keys only."""
    return {**keys, 'DATABASE_URL': f'sqlite:///{db_path.resolve().as_posix()}', 'ETIS_FINDINGS_ENABLED': '1',
            'ETIS_SHOW_DRAFT_ACTIONS': os.environ.get('ETIS_SHOW_DRAFT_ACTIONS', '1'),
            'ETIS_REQUIRED_FEEDS': 'manual', 'ETIS_RATE_LIMIT': '1000/minute'}


def remove_db(db_path: Path) -> None:
    for suffix in ('', '-wal', '-shm', '-journal'):
        candidate = Path(str(db_path) + suffix)
        if candidate.exists():
            candidate.unlink()


# ---------------------------------------------------------------- invented content

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def ago(**delta) -> datetime:
    return NOW - timedelta(**delta)


def iso(value: datetime) -> str:
    return value.isoformat().replace('+00:00', 'Z')


# Each invented site has its own registered domain under the reserved .test TLD, so unrelated demo
# findings do not correlate just because they share example.com/.org. Phone numbers use the fictitious
# +1 202 555 01xx range; none is an Egyptian number.
FEED_URLS = [  # invented phishing pages; the analyst-entered "manual" feed
    'https://secure-login.bank-alerts.test/account/verify',
    'https://parcel-fees.test/customs/pay',
    'https://wallet-refund.test/claim',
    'http://otp-update.test/confirm',
    'https://prize-centre.test/winner',
    'https://mail-quota.example.com/upgrade',
]
DEMO_PHONE = '+1 202 555 0143'
DEMO_REPLY = 'unlock-desk@account-help.test'
FOLLOW_UP_SCAN = ('sms_en_follow_up', {'text': f'Your bank account is blocked. Reply to {DEMO_REPLY} with your OTP '
                                               'code immediately to unlock it.', 'sender_type': 'mobile_number'})

SCANS = [  # (label, payload). Invented messages; none is a real Egyptian SMS.
    ('sms_ar_bank_link', {'text': 'عميلنا العزيز، تم إيقاف حسابك البنكي مؤقتاً. لتفعيله أدخل الرقم السري ورمز التحقق '
                                  'فوراً: https://secure-login.bank-alerts.test/account/verify',
                          'sender_type': 'mobile_number'}),
    ('sms_ar_prize', {'text': 'مبروك! ربحت جائزة قيمتها ٥٠٠٠ جنيه. أرسل بياناتك خلال ٢٤ ساعة للاستلام.',
                      'sender_type': 'mobile_number'}),
    ('sms_ar_meeting', {'text': 'موعد اجتماع فريق المشروع غداً الساعة العاشرة صباحاً في القاعة الثانية.',
                        'sender_type': 'unknown'}),
    ('sms_en_parcel', {'text': 'URGENT: your parcel is held. Pay the customs fee now or it will be returned: '
                               'https://parcel-fees.test/customs/pay', 'sender_type': 'mobile_number'}),
    ('sms_en_reply_lure', {'text': f'URGENT: your account will be suspended today. Confirm your password by email to '
                                    f'{DEMO_REPLY} to avoid closure.', 'sender_type': 'mobile_number'}),
    ('sms_en_library', {'text': 'Reminder: the library closes at 6 pm on Thursday. See you next week.',
                        'sender_type': 'company_name'}),
    ('email_en_quota', {'text': 'Subject: Mailbox quota exceeded\n\nDear user, your mailbox is full and incoming mail '
                                'will be deleted. Verify your password within 24 hours to keep your account: '
                                'https://mail-quota.example.com/upgrade'}),
    ('email_ar_update', {'text': 'الموضوع: تحديث بيانات الحساب\n\nيرجى تحديث بيانات حسابك وكلمة المرور خلال يومين '
                                 'لتجنب إيقاف الخدمة.'}),
    ('url_wallet', {'url': 'https://wallet-refund.test/claim'}),
    ('url_ip_port', {'url': 'http://192.0.2.45:8080/login/verify'}),
    ('url_plain', {'url': 'https://www.example.org/about'}),
]

EML = """From: "Account Team" <billing@payments-desk.test>
To: demo.user@example.com
Subject: Invoice overdue - confirm new bank details
Date: Mon, 23 Nov 2026 09:15:00 +0000
Message-ID: <demo-0001@payments-desk.test>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

DEMO DATA - INVENTED. Our bank details have changed. Please send today's payment to the new account
and confirm here: https://otp-update.test/confirm
"""

COMMUNITY_REPORTS = [  # (value, note, review) - invented
    ('https://prize-centre.test/winner', 'Prize SMS asking for card details', 'confirmed'),
    (DEMO_PHONE, 'Caller claimed to be a bank (fictitious number)', None),
    ('billing@payments-desk.test', 'Invoice e-mail with changed bank details', 'confirmed'),
    ('https://www.example.com/', 'Turned out to be a normal page', 'rejected'),
    ('198.51.100.23', 'Address in a suspicious attachment', None),
]

# Invented file/process hashes and remote addresses (documentation ranges only).
HASH_DROPPER = hashlib.sha256(b'etis-demo-invented-dropper').hexdigest()
HASH_LOADER = hashlib.sha256(b'etis-demo-invented-loader').hexdigest()
HASH_PACKED = hashlib.sha256(b'etis-demo-invented-packed').hexdigest()
IP_C2 = '198.51.100.77'
IP_RARE = '2001:db8::5'
IP_RDP = '192.0.2.150'
DOMAIN_DGA = 'qxzv7kplw.test'
DOMAIN_TUNNEL = 'relay.dns-tunnel.test'


def sha(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _hash_ref(value: str, role: str) -> dict:
    from app.core.indicators import normalize_hash
    return {'type': 'hash', 'value_hash': normalize_hash(value, 'sha256').value_hash, 'value': None, 'role': role,
            'hash_algo': 'sha256'}


def _ip_ref(value: str) -> dict:
    from app.core.indicators import normalize_ip
    return {'type': 'ip', 'value_hash': normalize_ip(value).value_hash, 'value': None, 'role': 'remote_endpoint'}


def _domain_ref(value: str) -> dict:
    from app.core.url_utils import registered_domain
    digest = sha(registered_domain(value))
    return {'type': 'domain', 'value_hash': digest, 'value': None, 'role': 'resolved_name',
            'registered_domain_hash': digest}


def _attack(*pairs) -> list[dict]:
    return [{'technique_id': t, 'matrix': 'enterprise', 'attack_version': '20.0', 'basis': b} for t, b in pairs]


def _finding(engine, version, domain, kind, severity, confidence, details, *, indicators=(), attack=(),
             reasons=(), observed=None, source=('import', 'demo:invented')) -> dict:
    observed = observed or ago(hours=3)
    return {'id': str(uuid.uuid4()), 'schema_version': 'finding-v1', 'engine': {'name': engine, 'version': version},
            'domain': domain, 'kind': kind, 'severity': severity, 'confidence': confidence,
            'indicators': list(indicators), 'attack': list(attack),
            'evidence': {'reasons': list(reasons), 'details': details}, 'observed_at': iso(observed),
            'created_at': iso(observed), 'source': {'kind': source[0], 'ref': source[1]}}


MALWARE_VERSION = 'malware-v1+model:none+yara:demo0invented+hashes:demo0invented'
NETWORK_VERSION = 'netwin-v1+rules:demo-invented'
HOST_VERSION = 'host-v1+sigma:demo-invented'
SYSMON_1 = 'Microsoft-Windows-Sysmon/Operational:1'


def malware_details(device_ref, *, hash_hit, yara_rule=None, model_score=None, pe='pe32', ext='.exe',
                    location='downloads', attack_basis=()):
    rules = []
    if yara_rule:
        commit = '0' * 40
        rules = [{'rule': yara_rule, 'source': 'signature-base', 'author': 'Invented Demo Author',
                  'licence': 'Detection Rule License 1.1', 'licence_class': 'drl', 'pinned_commit': commit,
                  'rule_file': 'yara/demo_invented.yar',
                  'link': f'https://github.com/Neo23x0/signature-base/blob/{commit}/yara/demo_invented.yar#L1',
                  'attack_tags': [], 'packer': 'upx' if 'Packed' in yara_rule else None}]
    model = {'status': 'model_none'} if model_score is None else {
        'status': 'ok', 'model_id': 'demo-invented-model', 'threshold': 0.9, 'score': model_score,
        'above_threshold': model_score >= 0.9}
    fired = [n for n, on in (('hash_list', hash_hit), ('yara', bool(yara_rule)),
                             ('model', bool(model_score and model_score >= 0.9))) if on]
    return {'layers': {'hash_lists': {'status': 'loaded', 'known_software_match': False, 'lists': [
                {'name': 'demo_invented_list', 'role': 'malicious', 'version': 'demo-1', 'match': hash_hit,
                 'algorithm': 'sha256'}]},
                       'yara': {'status': 'ok', 'dropped_matches': 0, 'rules': rules}, 'model': model},
            'layers_fired': fired, 'model_counts': False, 'known_software_conflict': False, 'pe_type': pe,
            'size_band': '100kb_to_1mb', 'extension': ext, 'location_class': location,
            'path_ref': 'hmac:' + secrets.token_hex(16), 'path_count': 1, 'signature_present': False,
            'signature_verified': False, 'attack_basis': list(attack_basis), 'device_ref': device_ref}


def network_details(device_ref, detection, reasons, *, events=12, lists=None, combined=(), attack_basis=()):
    details = {'detection': detection, 'reason_codes': sorted(reasons), 'events': events,
               'window': {'first': iso(ago(hours=5)), 'last': iso(ago(hours=2))},
               'values': {'lists': list(lists or [])} if lists else {}, 'combined_with': sorted(combined),
               'device_ref': device_ref, 'rule_validation': 'unvalidated_on_samples',
               'coverage': {detection: 'visible'}, 'baseline': 'none', 'input_files_sha256': [sha('demo-evtx')],
               'process_category': 'unknown', 'attack_basis': list(attack_basis)}
    if detection == 'N1':
        details['lists'] = [{'list': 'feodo_tracker', 'title': 'abuse.ch Feodo Tracker IP blocklist',
                             'version': 'demo-invented', 'licence': 'CC0 (abuse.ch terms of use §3.4)',
                             'link': 'https://feodotracker.abuse.ch/blocklist/'}]
    return details


def host_details(device_ref, account_ref, detection, level, *, event, parent=None, child=None, locality=None,
                 validation='samples', attack_basis=()):
    details = {'detection': detection, 'level': level,
               'event_counts': {event: 1},
               'window': {'start': iso(ago(hours=6)), 'end': iso(ago(hours=6))}, 'host_ref': device_ref,
               'account_ref': account_ref, 'coverage': {'security': True, 'sysmon': True},
               'input_files_sha256': [sha('demo-sysmon')], 'record_ids': [1001],
               'rule_validation': validation, 'attack_basis': list(attack_basis)}
    details.update({'parent': parent, 'child': child, 'source_locality': locality})
    return {k: v for k, v in details.items() if v is not None}


def device_batches(refs: dict[str, str], account: dict[str, str]) -> dict[str, list[dict]]:
    """Agent findings per invented device, chosen to give one device per device-risk-v1 band."""
    a, b, c, d = refs['demo-pc-a'], refs['demo-pc-b'], refs['demo-pc-c'], refs['demo-pc-d']
    return {
        # high: malware + host + network on one PC, sharing the dropper hash and the C2 address.
        'demo-pc-a': [
            _finding('host.windows', HOST_VERSION, 'host', 'office_spawned_shell', 'high', 'single_signal',
                     host_details(a, account['demo-pc-a'], 'H11', 'high', event=SYSMON_1, parent='winword.exe',
                                  child='powershell.exe', validation='unvalidated_on_samples', attack_basis=['office_child_shell']),
                     indicators=[_hash_ref(HASH_DROPPER, 'executed_file')],
                     attack=_attack(('T1204.002', 'h11_office_child'), ('T1059.001', 'h11_powershell_child')),
                     reasons=['office_child_shell'], observed=ago(hours=6)),
            _finding('host.windows', HOST_VERSION, 'host', 'audit_log_tampering', 'high', 'corroborated',
                     host_details(a, account['demo-pc-a'], 'H8', 'high', event='Security:1102',
                                  attack_basis=['h8_log_cleared']),
                     attack=_attack(('T1685.005', 'h8_log_cleared')), reasons=['audit_log_cleared'],
                     observed=ago(hours=5)),
            _finding('network.windows', NETWORK_VERSION, 'network', 'known_bad_destination', 'high', 'single_signal',
                     network_details(a, 'N1', ['blocklist_ip_connection'], lists=['feodo_tracker'],
                                     combined=['N6']),
                     indicators=[_ip_ref(IP_C2), _hash_ref(HASH_DROPPER, 'connecting_process')],
                     reasons=['blocklist_ip_connection'], observed=ago(hours=4)),
            _finding('network.windows', NETWORK_VERSION, 'network', 'beaconing', 'high', 'single_signal',
                     network_details(a, 'N6', ['periodic_beaconing'], events=48, combined=['N1']),
                     indicators=[_ip_ref(IP_C2)], reasons=['periodic_beaconing'], observed=ago(hours=4)),
            _finding('network.windows', NETWORK_VERSION, 'network', 'unusual_port', 'medium', 'single_signal',
                     network_details(a, 'N7', ['unusual_remote_port'], combined=['N1', 'N6'],
                                     attack_basis=['n7_with_n1_n6']),
                     indicators=[_ip_ref(IP_C2)], attack=_attack(('T1571', 'n7_with_n1_n6')),
                     reasons=['unusual_remote_port'], observed=ago(hours=4)),
        ],
        # elevated: one strong host signal plus the same C2 address seen from a second PC.
        'demo-pc-b': [
            _finding('host.windows', HOST_VERSION, 'host', 'new_local_admin', 'high', 'corroborated',
                     host_details(b, account['demo-pc-b'], 'H4', 'high', event='Security:4732',
                                  attack_basis=['h4_admin_group_add']),
                     attack=_attack(('T1098.007', 'h4_admin_group_add')), reasons=['local_admin_added'],
                     observed=ago(days=1, hours=2)),
            _finding('network.windows', NETWORK_VERSION, 'network', 'known_bad_destination', 'medium',
                     'corroborated', network_details(b, 'N1', ['blocklist_ip_dropped'], lists=['feodo_tracker']),
                     indicators=[_ip_ref(IP_C2)], reasons=['blocklist_ip_dropped'], observed=ago(days=1)),
        ],
        # low: a DGA-like name burst and an advisory model-only file result.
        'demo-pc-c': [
            _finding('network.windows', NETWORK_VERSION, 'network', 'suspicious_domain', 'medium', 'single_signal',
                     network_details(c, 'N5', ['dga_like_domain', 'dga_nxdomain_burst'],
                                     attack_basis=['n5_dga_nxdomain_burst']),
                     indicators=[_domain_ref(DOMAIN_DGA)], attack=_attack(('T1568.002', 'n5_dga_nxdomain_burst')),
                     reasons=['dga_like_domain', 'dga_nxdomain_burst'], observed=ago(days=2)),
            _finding('malware.files', MALWARE_VERSION, 'malware', 'ml_suspicious_pe', 'low', 'single_signal',
                     malware_details(c, hash_hit=False, model_score=0.93),
                     indicators=[_hash_ref(HASH_PACKED, 'scanned_file')],
                     reasons=['model_above_threshold', 'model_parity_unverified'], observed=ago(days=2)),
        ],
        # none: one informational first-seen destination (0 points).
        'demo-pc-d': [
            _finding('network.windows', NETWORK_VERSION, 'network', 'rare_destination', 'info', 'single_signal',
                     network_details(d, 'N9', ['rare_first_seen_destination'], events=1),
                     indicators=[_ip_ref(IP_RARE)], reasons=['rare_first_seen_destination'], observed=ago(days=3)),
        ],
    }


def standalone_scan_findings(observed: datetime) -> list[dict]:
    """The first device's own `scan_files.py` run: the dropper (hash list + YARA) and a packed loader."""
    return [
        _finding('malware.files', MALWARE_VERSION, 'malware', 'known_bad_hash', 'high', 'confirmed',
                 malware_details(None, hash_hit=True, yara_rule='Demo_Invented_Dropper'),
                 indicators=[_hash_ref(HASH_DROPPER, 'scanned_file')],
                 reasons=['hash_list_malicious', 'yara_rule_match'], observed=observed),
        _finding('malware.files', MALWARE_VERSION, 'malware', 'yara_match', 'medium', 'single_signal',
                 malware_details(None, hash_hit=False, yara_rule='Demo_Invented_Packed_Loader', ext='.dll',
                                 pe='pe64', attack_basis=['yara_packer_tag']),
                 indicators=[_hash_ref(HASH_LOADER, 'scanned_file')],
                 attack=_attack(('T1027.002', 'yara_packer_tag')), reasons=['yara_rule_match'], observed=observed),
    ]


def network_import_findings(observed: datetime) -> list[dict]:
    """The first device's own `import_network_windows.py` run: DNS tunnelling signs."""
    return [
        _finding('network.windows', NETWORK_VERSION, 'network', 'dns_tunnelling_signs', 'medium', 'single_signal',
                 network_details(None, 'N8', ['dns_long_labels', 'dns_high_entropy_labels'],
                                 attack_basis=['n8_two_or_more_signs']),
                 indicators=[_domain_ref(DOMAIN_TUNNEL)], attack=_attack(('T1071.004', 'n8_two_or_more_signs')),
                 reasons=['dns_high_entropy_labels', 'dns_long_labels'], observed=observed),
    ]


def host_import_findings(observed: datetime) -> list[dict]:
    """The first device's own `import_host.py` run: a remote logon from outside and a new scheduled task."""
    return [
        _finding('host.windows', HOST_VERSION, 'host', 'outside_rdp_logon', 'medium', 'single_signal',
                 host_details(None, None, 'H9', 'medium', event='Security:4624', locality='outside',
                              validation='unvalidated_on_samples', attack_basis=['h9_rdp_outside']),
                 indicators=[_ip_ref(IP_RDP)], attack=_attack(('T1021.001', 'h9_rdp_outside'), ('T1133', 'h9_rdp_outside')),
                 reasons=['rdp_logon_from_outside'], observed=observed),
        _finding('host.windows', HOST_VERSION, 'host', 'new_scheduled_task', 'low', 'single_signal',
                 host_details(None, None, 'H7', 'low', event='Security:4698', attack_basis=['h7_new_task']),
                 attack=_attack(('T1053.005', 'h7_new_task')), reasons=['scheduled_task_created'],
                 observed=observed + timedelta(minutes=20)),
    ]


# ---------------------------------------------------------------- seeding steps

def _strip_device(findings: list[dict]) -> list[dict]:
    for f in findings:
        f['evidence']['details'].pop('device_ref', None)
    return findings


def seed_feed(db) -> dict:
    from app.services.feeds import activate_snapshot
    from app.services.indicators import sync_feed_indicators
    activated = activate_snapshot(db, 'manual', FEED_URLS, captured_at=datetime.now() - timedelta(days=1))
    return {'feed': activated['rows'], 'projection': sync_feed_indicators(db)}


def seed_scans(api_key: str, scans=SCANS) -> dict:
    from fastapi.testclient import TestClient
    from app.main import app
    verdicts = {}
    with TestClient(app) as client:
        for label, payload in scans:
            response = client.post('/analyze', json=payload, headers={'X-API-Key': api_key})
            response.raise_for_status()
            body = response.json()
            if not body.get('saved'):
                raise RuntimeError('demo_scan_not_saved')
            verdicts[label] = {'verdict': body['verdict'], 'reason': body['decisive_reason']}
    return verdicts


def seed_email_review(db) -> dict:
    from app.services.findings import record_findings
    from app.services.mail_import import import_eml
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / 'demo-invented.eml'
        path.write_text(EML, encoding='utf-8')
        review = import_eml(path)
    records = record_findings(db, review.findings)
    db.commit()
    return {'email_findings': len(records)}


def seed_community(db) -> dict:
    from app.models import CommunityReport
    from app.services.indicators import review_community_report
    rows = []
    for index, (value, note, _) in enumerate(COMMUNITY_REPORTS):
        row = CommunityReport(reported_value=value, reporter_note=f'{DEMO_MARK}: {note}', status='pending',
                              submitted_at=(NOW - timedelta(days=4 - index)).replace(tzinfo=None))
        db.add(row)
        rows.append(row)
    db.commit()
    for row, (value, _, review) in zip(rows, COMMUNITY_REPORTS):
        if review:
            kind = 'url' if '://' in value else 'email' if '@' in value else None
            review_community_report(db, row.id, review, kind if review == 'confirmed' else None)
    db.commit()
    return {'community_reports': len(rows)}


def seed_devices(db) -> dict:
    from app.core.device_names import endpoint_device_ref
    from app.engines.host.pseudonyms import Pseudonymizer
    from app.services import agent_devices
    from app.services.agent_schemas import AgentBatchRequest, AgentPairRequest, parse_request

    pseudo = Pseudonymizer(bytes.fromhex(os.environ['ETIS_HOST_PSEUDONYM_KEY']))
    names = ('demo-pc-a', 'demo-pc-b', 'demo-pc-c', 'demo-pc-d')
    refs = {n: endpoint_device_ref(pseudo, n) for n in names}
    accounts = {n: pseudo.account_ref(name='demo-user', domain=n) for n in names}
    devices = {}
    for name in names:
        invite = agent_devices.create_invite(db, f'{name}-invented')
        request = parse_request(AgentPairRequest, json.dumps({
            'schema_version': 'agent-pair-v1', 'pairing_code': invite['pairing_code'], 'device_ref': refs[name],
            'agent_instance_id': str(uuid.uuid4()), 'agent_version': 'agent-v1.0.0-demo',
            'notice_version_ack': 'pdpl-notice-v1'}).encode())
        paired = agent_devices.pair(db, request, '127.0.0.1')
        devices[name] = db.get(agent_devices.Device, paired['device_id'])
    accepted = {}
    for name, findings in device_batches(refs, accounts).items():
        payload = {'schema_version': 'agent-batch-v1', 'batch_id': str(uuid.uuid4()), 'sent_at': iso(NOW),
                   'agent_version': 'agent-v1.0.0-demo',
                   'engine_versions': {f['engine']['name']: f['engine']['version'] for f in findings},
                   'findings': findings}
        request = parse_request(AgentBatchRequest, json.dumps(payload).encode())
        accepted[name] = agent_devices.ingest_batch(db, devices[name], request)['accepted_findings']
    return {'devices': accepted, 'endpoint_ref_pc_a': refs['demo-pc-a']}


def seed_standalone(db, host_key: bytes) -> dict:
    """Records shaped like scan_files.py and import_network_windows.py write them, for demo-pc-a."""
    from collections import Counter
    from app.core.device_names import attach_device_ref
    from app.core.findings import Finding
    from app.engines.host.engine import verify_manifest
    from app.models import HostImport, MalwareScan, NetworkWindowsImport
    from app.services.findings import record_findings

    started = ago(hours=2)
    naive = lambda value: value.replace(tzinfo=None)  # noqa: E731
    scan = MalwareScan(started_at=naive(started), engine_version=MALWARE_VERSION, yara_lock='demo0invented',
                       hashes_lock='demo0invented', model_id='none', counts={}, findings_by_kind={})
    db.add(scan)
    db.flush()
    findings = [Finding.model_validate_json(json.dumps({**f, 'source': {'kind': 'import', 'ref': f'malware_scans:{scan.id}'}}))
                for f in _strip_device(standalone_scan_findings(started))]
    record_findings(db, [attach_device_ref(f, host_key, 'demo-pc-a') for f in findings])
    scan.finished_at = naive(started + timedelta(seconds=42))
    scan.counts = {'walk': {'files_seen': 214, 'pe_files': 37, 'skipped_size': 2},
                   'engine': {'yara_ok': 37, 'model_model_none': 37, 'no_layer_fired': 35}}
    scan.findings_by_kind = dict(sorted(Counter(f.kind for f in findings).items()))

    first = ago(hours=26)
    imported = NetworkWindowsImport(
        started_at=naive(ago(hours=1)), finished_at=naive(ago(minutes=59)), engine_version=NETWORK_VERSION,
        manifest_sha256=sha('demo-manifest'), lists_lock_sha256=sha('demo-lists'), span_first=naive(first),
        span_last=naive(ago(hours=2)),
        files=[{'sha256': sha('demo-dns-client.evtx'), 'size': 1_048_576, 'source': 'dns_client'},
               {'sha256': sha('demo-sysmon.evtx'), 'size': 2_097_152, 'source': 'sysmon'}],
        counts={'dns_client': {'3008': 1840}, 'sysmon': {'3': 612, '22': 1795}},
        coverage={'sources': {'dns_client': {'records': 1840}, 'sysmon22': {'records': 1795},
                              'sysmon3': {'records': 612}, 'firewall': {'records': 0}},
                  'detections': {f'N{i}': 'visible' for i in range(1, 10)}},
        findings_by_kind={})
    db.add(imported)
    db.flush()
    net = [Finding.model_validate_json(json.dumps(
               {**f, 'source': {'kind': 'import', 'ref': f'network_windows_imports:{imported.id}'}}))
           for f in _strip_device(network_import_findings(first + timedelta(hours=3)))]
    record_findings(db, [attach_device_ref(f, host_key, 'demo-pc-a') for f in net])
    imported.findings_by_kind = dict(sorted(Counter(f.kind for f in net).items()))

    shipped = verify_manifest()
    rules = {**{f'H{i}': 'visible' if f'H{i}' in shipped.native else 'inactive' for i in range(1, 14)},
             **{rule: 'visible' for rule in shipped.sigma}}
    host_first = ago(hours=30)
    host = HostImport(
        started_at=naive(ago(minutes=50)), finished_at=naive(ago(minutes=49)), engine_version=HOST_VERSION,
        manifest_sha256=shipped.sha256, span_first=naive(host_first), span_last=naive(ago(hours=2)),
        files=[{'sha256': sha('demo-security.evtx'), 'size': 4_194_304, 'events': 5230}],
        counts={'events': {'Security:4624': 1204, 'Security:4625': 6, 'Security:4688': 4019, 'Security:4698': 1},
                'alerts': 2},
        coverage={'detections': rules, 'reasons': {}, 'other_channels': 0,
                  'channels': {'Security': {'events': 5230, 'first': iso(host_first), 'last': iso(ago(hours=2))}},
                  'span': {'first': iso(host_first), 'last': iso(ago(hours=2))}},
        findings_by_kind={})
    db.add(host)
    db.flush()
    host_findings = [Finding.model_validate_json(json.dumps(
                         {**f, 'source': {'kind': 'import', 'ref': f'host_imports:{host.id}'}}))
                     for f in host_import_findings(host_first + timedelta(hours=2))]
    record_findings(db, [attach_device_ref(f, host_key, 'demo-pc-a') for f in host_findings])
    host.findings_by_kind = dict(sorted(Counter(f.kind for f in host_findings).items()))
    db.commit()
    return {'malware_scan_id': scan.id, 'network_import_id': imported.id, 'host_import_id': host.id}


def _incident_with(db, indicator_type: str):
    from app.models import FindingIndicator, FindingRecord, Incident, Indicator
    return (db.query(Incident).join(FindingRecord, FindingRecord.incident_id == Incident.id)
            .join(FindingIndicator, FindingIndicator.finding_id == FindingRecord.id)
            .join(Indicator, Indicator.id == FindingIndicator.indicator_id)
            .filter(Indicator.type == indicator_type, Incident.status != 'resolved')
            .order_by(Incident.id).first())


def seed_workflow(db, api_key: str) -> dict:
    """Analyst steps through the real workflow services, then a follow-up scan that reuses the
    resolved incident's reply e-mail address, so a campaign suggestion appears for a real reason (a shared e-mail indicator)."""
    from app.models import Incident
    from app.services.findings import add_incident_note, assign_campaign, create_campaign, transition_incident
    incidents = db.query(Incident).order_by(Incident.id).all()
    if not incidents:
        raise RuntimeError('demo_no_incidents')
    steps = 0
    host = next((i for i in incidents if i.domain == 'host'), incidents[0])
    transition_incident(db, host.id, 'investigating', note=f'{DEMO_MARK}: isolating the PC for review.')
    add_incident_note(db, host.id, f'{DEMO_MARK}: the same file hash was seen by the file scan and the host log.')
    steps += 2
    reply = _incident_with(db, 'email')
    if reply is not None:
        transition_incident(db, reply.id, 'resolved', resolution='true_positive',
                            note=f'{DEMO_MARK}: reply address reported to the mail provider.')
        steps += 1
    phishing = [i for i in incidents if i.domain == 'phishing' and i.status != 'resolved']
    if len(phishing) >= 2:
        campaign = create_campaign(db, 'Account-suspension lures (invented demo)',
                                   f'{DEMO_MARK}: messages that threaten to lock an account.')
        for incident in phishing[:2]:
            assign_campaign(db, campaign.id, incident.id)
        steps += 1
    db.commit()
    follow_up = seed_scans(api_key, [FOLLOW_UP_SCAN])
    return {'incidents': db.query(Incident).count(), 'workflow_steps': steps, 'follow_up_scan': follow_up}


def migrate_and_reference(env: dict[str, str]) -> dict:
    subprocess.run([sys.executable, '-m', 'alembic', 'upgrade', 'head'], cwd=ROOT, check=True,
                   env={**os.environ, **env}, stdout=subprocess.DEVNULL)
    from app.core.database import SessionLocal
    from app.services.attack import load_catalogue
    from app.services.findings import seed_correlation_stoplist
    from app.services.registry import populate_registry
    with SessionLocal() as db:
        populate_registry(db)
    with SessionLocal() as db:
        seed_correlation_stoplist(db)
    with SessionLocal() as db:
        return load_catalogue(db)


def _use_demo_env(env: dict[str, str]) -> None:
    """Point this process at the demo DB and demo keys before anything imports app settings."""
    if 'app.core.settings' in sys.modules:
        raise RuntimeError('settings_already_loaded')
    os.environ.update(env)
    if str(ROOT / 'backend') not in sys.path:
        sys.path.insert(0, str(ROOT / 'backend'))


def seed(db_path: Path, reset: bool = False, keys_file: Path = DEMO_ENV) -> dict:
    db_path = db_path.resolve()
    check_target(db_path, reset, configured_database_url())
    keys = demo_keys(keys_file)
    env = demo_environment(db_path, keys)
    _use_demo_env(env)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if reset:
        from app.core.database import engine
        engine.dispose()
        remove_db(db_path)
    summary = {'demo': DEMO_MARK, 'attack_catalogue': migrate_and_reference(env)}
    from app.core.database import SessionLocal
    with SessionLocal() as db:
        summary['threat_feed'] = seed_feed(db)
    summary['scans'] = seed_scans(keys['ETIS_API_KEY'])
    with SessionLocal() as db:
        summary['email_review'] = seed_email_review(db)
        summary['community'] = seed_community(db)
        devices = seed_devices(db)
        summary['devices'] = devices['devices']
        summary['standalone'] = seed_standalone(db, bytes.fromhex(keys['ETIS_HOST_PSEUDONYM_KEY']))
        summary['workflow'] = seed_workflow(db, keys['ETIS_API_KEY'])
    return summary


# ---------------------------------------------------------------- endpoint check

def _count(body) -> int:
    if isinstance(body, list):
        return len(body)
    if not isinstance(body, dict):
        return 0
    for key in ('results', 'techniques', 'entries', 'counted', 'findings'):
        if key in body:
            value = body[key]
            return len(value) if hasattr(value, '__len__') else int(bool(value))
    if 'by_verdict' in body or 'scans' in body:
        return int((body.get('scans') or {}).get('total_scans', 0))
    return len([v for v in body.values() if v not in (None, [], {}, '')])


def check(db_path: Path, keys_file: Path = DEMO_ENV) -> dict:
    """GET every console endpoint on the demo DB; {path: item count}. Read-only."""
    db_path = db_path.resolve()
    if not db_path.is_file():
        raise Refused('demo_db_missing')
    if sqlite_path(configured_database_url()) == db_path:
        raise Refused('demo_db_is_configured_database')
    keys = demo_keys(keys_file)
    _use_demo_env(demo_environment(db_path, keys))
    from fastapi.testclient import TestClient
    from app.main import app
    from app.core.database import SessionLocal
    from app.models import FindingDevice, HostImport, Incident, Indicator, MalwareScan, NetworkWindowsImport
    with SessionLocal() as db:
        ids = {'incident': db.query(Incident.id).order_by(Incident.id).first()[0],
               'indicator': db.query(Indicator.id).filter(Indicator.value.isnot(None)).order_by(Indicator.id).first()[0],
               'malware_scan': db.query(MalwareScan.id).first()[0],
               'network_import': db.query(NetworkWindowsImport.id).first()[0],
               'host_import': db.query(HostImport.id).first()[0],
               'device': db.query(FindingDevice.device_ref).first()[0]}
    counts = {}
    with TestClient(app) as client:
        headers = {'X-API-Key': keys['ETIS_API_KEY']}
        coverage = client.get('/attack/coverage?matrix=enterprise', headers=headers).json()
        mapped = [t for t in coverage.get('techniques', []) if t.get('findings') or t.get('count')]
        ids['technique'] = (mapped or coverage.get('techniques') or [{'technique_id': 'T1204.002'}])[0]['technique_id']
        for template in CONSOLE_ENDPOINTS:
            path = template.format(**ids)
            response = client.get(path, headers=headers)
            counts[template] = _count(response.json()) if response.status_code == 200 else -response.status_code
    return counts


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Build the invented ETIS demo database (never the real one).')
    parser.add_argument('--db', type=Path, default=DEFAULT_DB, help='demo SQLite file (default var/demo/etis-demo.db)')
    parser.add_argument('--reset', action='store_true', help='delete and rebuild an existing demo database file')
    parser.add_argument('--check', action='store_true', help='only report row counts of every console endpoint')
    parser.add_argument('--keys', type=Path, default=DEMO_ENV, help='demo key file (default var/demo/demo.env)')
    args = parser.parse_args(argv)
    try:
        result = check(args.db, args.keys) if args.check else seed(args.db, args.reset, args.keys)
    except Refused as exc:
        print(json.dumps({'refused': str(exc)}))
        return EXIT_REFUSED
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if args.check and any(v <= 0 for v in result.values()):
        return 1
    return EXIT_OK


if __name__ == '__main__':
    sys.exit(main())
