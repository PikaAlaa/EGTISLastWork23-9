"""Egypt threat landscape matches are explanation only (all messages here are invented for tests)."""
import json

import pytest

from app.engines import egypt_threats
from app.engines.egypt_threats import egypt_threat_matches, load_catalog, normalize

PPO = {'url': 'https://ppo.gov.eg/tr', 'host': 'ppo.gov.eg'}
FAKE = {'url': 'https://invented-fines.example/pay', 'host': 'invented-fines.example'}


def ids(text, links=None):
    return [m['id'] for m in egypt_threat_matches(text, links)]


def test_catalog_loads_and_every_entry_is_sourced_and_mapped():
    catalog = load_catalog()
    assert len(catalog['entries']) >= 10
    for entry in catalog['entries']:
        assert entry['sources'] and all(s['url'].startswith('https://') for s in entry['sources'])
        assert isinstance(entry['attack'], list) and entry['etis_checks']


def test_attack_ids_exist_in_bundled_attack_data():
    known = set()
    folder = egypt_threats.CATALOG_PATH.parents[3] / 'data' / 'external' / 'attack'
    if not (folder / 'enterprise-attack-20.0.json').exists():
        pytest.skip('ATT&CK v20.0 not installed (python data/scripts/fetch_attack.py)')
    for name in ('enterprise', 'mobile'):
        bundle = json.loads((folder / f'{name}-attack-20.0.json').read_text(encoding='utf-8'))
        for obj in bundle['objects']:
            if obj.get('type') == 'attack-pattern' and not obj.get('revoked'):
                known.update(r['external_id'] for r in obj.get('external_references', []) if r.get('external_id'))
    for entry in load_catalog()['entries']:
        assert set(entry['attack']) <= known, entry['id']


def test_normalize_unifies_arabic_letters():
    assert normalize('إنستاباى') == normalize('انستاباي')
    assert normalize('مُخالَفة') == 'مخالفه'


def test_bank_impersonation():
    assert 'EG-BANK-IMPERSONATION' in ids('عميل البنك الأهلي: تم إيقاف كارتك، ابعت كود التحقق لتحديث بياناتك')


def test_instapay_freeze():
    assert 'EG-INSTAPAY-WALLET' in ids('حساب إنستاباي هيتوقف خلال 24 ساعة، حدّث بياناتك')


def test_traffic_fine_with_fake_link_matches_but_official_only_link_does_not():
    text = 'لديك مخالفة مرور جديدة، سدد الآن لتجنب الغرامة'
    assert 'EG-TRAFFIC-FINE' in ids(text, [FAKE])
    assert 'EG-TRAFFIC-FINE' not in ids(text, [PPO])
    assert 'EG-TRAFFIC-FINE' in ids(text, [PPO, FAKE])


def test_post_parcel():
    assert 'EG-POST-PARCEL' in ids('البريد المصري: شحنتك معلقة، ادفع رسوم التوصيل')
    assert 'EG-POST-PARCEL' in ids('Egypt Post: your parcel is held, pay the customs fee')


def test_job_scam_and_investment_app():
    assert 'EG-FAKE-JOB' in ids('وظيفة بدوام جزئي من المنزل واكسب 1000 جنيه يوميا')
    assert 'EG-INVESTMENT-APP' in ids('تطبيق تعدين بيتكوين، ربح يومي 5%')


def test_whatsapp_code_request_but_not_the_genuine_code_message():
    assert 'EG-WHATSAPP-CODE' in ids('معلش بعتلك كود واتساب بالغلط ابعتهولي')
    assert 'EG-WHATSAPP-CODE' not in ids("Your WhatsApp code: 123-456. Don't share this code with others")


def test_prize_and_doc_share():
    assert 'EG-FAKE-OFFER-PRIZE' in ids('مبروك! فزت بجائزة، ادخل بيانات بطاقتك على الرابط')
    assert 'EG-DOC-SHARE-PHISH' in ids('Ahmed shared a document with you on Google Drive: open document')


def test_host_level_entries_never_match_messages_and_ordinary_text_matches_nothing():
    assert ids('Predator spyware ransomware') == []
    assert ids('هنتقابل الساعة 7 عند النادي') == []
    assert ids('') == [] and ids(None) == []


def test_matches_are_capped_and_carry_advice():
    found = egypt_threat_matches('البنك: حساب إنستاباي هيتوقف، ابعت الرقم السري. مبروك فزت بجائزة على الرابط. البريد المصري شحنة رسوم')
    assert 1 <= len(found) <= egypt_threats.MAX_MATCHES
    assert all(m['do_ar'] and m['do_en'] and m['source_url'].startswith('https://') for m in found)


def test_analyze_returns_matches_without_changing_the_verdict(client, db):
    body = {'text': 'لديك مخالفة مرور جديدة، سدد الآن https://invented-fines.example/pay'}
    response = client.post('/analyze', json=body).json()
    assert 'EG-TRAFFIC-FINE' in [m['id'] for m in response['egypt_threats']]
    from app.engines.risk_scoring import calculate_final_risk_score
    plain = calculate_final_risk_score(text=body['text'], db=db)
    assert (response['verdict'], response['decisive_reason'], response['supporting_signals']) == (
        plain['verdict'], plain['decisive_reason'], plain['supporting_signals'])


def test_landscape_endpoint_lists_sourced_entries(client):
    data = client.get('/threats/egypt-landscape').json()
    assert len(data['entries']) == len(load_catalog()['entries'])
    first = data['entries'][0]
    assert 'match' not in first and first['sources'] and first['rule_id'] and first['detection']['logic']
    assert sum(e['ioc_count'] for e in data['entries']) == 73


# ---- intel.egypt findings and the IOC pack (invented messages) ----

def test_egypt_finding_rides_beside_a_phishing_finding_only():
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from app.engines.egypt_threats import FINDING_KIND, egypt_findings
    from app.engines.phishing_findings import phishing_findings
    now = datetime(2026, 12, 20, tzinfo=timezone.utc)
    text = 'لديك مخالفة مرور جديدة، سدد الآن'
    result = {'verdict': 'MEDIUM', 'final_score': 50.0, 'decisive_reason': 'text_model_high_uncorroborated',
              'supporting_signals': ['text_keywords'], 'checked_links': [], 'policy_version': 'test',
              'text_finding': {'version': 't'}, 'checks_unavailable': [], 'links_truncated': False}
    phishing = phishing_findings(result, SimpleNamespace(text=text), 7, now=now)
    matches = egypt_threat_matches(text)
    out = egypt_findings(phishing, matches, now=now)
    assert len(out) == 1 and out[0].kind == FINDING_KIND and out[0].engine.name == 'intel.egypt'
    assert out[0].evidence.reasons == ['egy_fake_traffic_fine'] and out[0].severity == 'low'
    assert {a.technique_id for a in out[0].attack} >= {'T1660'} and out[0].source == phishing[0].source
    assert egypt_findings([], matches, now=now) == [] and egypt_findings(phishing, [], now=now) == []


def test_reason_codes_match_text_rules_and_have_actions():
    from app.engines.egypt_threats import REASON_CODES, text_rule_ids
    from app.services import recommended_actions as ra
    assert REASON_CODES == text_rule_ids()
    catalogue = ra.load_catalogue()
    assert REASON_CODES <= set(catalogue.entries) and 'egypt_threat_pattern' in catalogue.kind_defaults


def test_every_entry_has_a_rule_and_detection_logic():
    for entry in load_catalog()['entries']:
        assert entry['rule_id'].startswith('egy_')
        assert entry['detection']['kind'] and entry['detection']['logic'] and entry['detection']['engine']


def test_ioc_pack_is_defanged_linked_and_counted():
    from app.engines.egypt_threats import ioc_counts, load_ioc_pack, refang
    pack = load_ioc_pack()
    assert all('[.]' in i['value'] for i in pack['indicators'])
    assert refang('cibeg[.]online') == 'cibeg.online'
    counts = ioc_counts()
    assert counts['EG-POST-PARCEL'] >= 3 and counts['EG-TARGETED-SPYWARE'] >= 10


def test_analyze_records_the_egypt_finding(client, db):
    from app.models.finding import FindingRecord
    body = {'text': 'لديك مخالفة مرور جديدة، سدد الآن https://invented-fines.example/pay'}
    response = client.post('/analyze', json=body).json()
    engines = {row.engine_name for row in db.query(FindingRecord).all()}
    if response['verdict'] in ('MEDIUM', 'HIGH') or (response['verdict'] == 'INCOMPLETE' and response['supporting_signals']):
        assert 'intel.egypt' in engines
    else:
        assert 'intel.egypt' not in engines


def test_ioc_import_makes_a_pack_domain_a_blacklist_hit(client, db):
    import importlib.util
    from pathlib import Path
    from app.models import BlacklistEntry
    spec = importlib.util.spec_from_file_location(
        'import_egypt_iocs', Path(__file__).resolve().parents[2] / 'data' / 'scripts' / 'import_egypt_iocs.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    out = module.run(db)
    assert out['rows'] == len(module.pack_urls())
    assert db.query(BlacklistEntry).filter_by(source='egypt_intel', domain='cibeg.online').count() == 1
    response = client.post('/analyze', json={'url': 'https://cibeg.online/login'}).json()
    assert response['verdict'] in ('HIGH', 'MEDIUM', 'INCOMPLETE')
    assert 'blacklist' in response['decisive_reason'] or any('blacklist' in s for s in response['supporting_signals'])
