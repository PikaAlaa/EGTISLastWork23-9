"""Sender checks are explanation only (invented messages and numbers)."""
from app.engines.sender_checks import sender_checks

OFFICIAL = {'url': 'https://myo.invented-telecom.example/offer', 'host': 'myo.invented-telecom.example',
            'verified_official_host': True, 'brand': {'matched_brand': 'Invented Telecom'}}
FOREIGN_WA = {'url': 'https://wa.me/999000111222?x=1', 'host': 'wa.me', 'verified_official_host': False}
EGYPT_WA = {'url': 'https://wa.me/201000000000', 'host': 'wa.me', 'verified_official_host': False}
SHORT = {'url': 'https://bit.ly/invented', 'host': 'bit.ly', 'verified_official_host': False}
JOB_AR = 'وظيفة بدوام جزئي من المنزل واكسب 1000 جنيه يوميا'


def codes(*args):
    return [c['code'] for c in sender_checks(*args)]


def test_company_sender_with_only_official_links_is_reassuring():
    checks = sender_checks('عرض جديد', 'company_name', [OFFICIAL])
    assert checks == [{'code': 'links_match_official_domain', 'tone': 'reassuring', 'brands': ['Invented Telecom']}]


def test_official_link_from_a_mobile_number_is_not_reassuring():
    assert 'links_match_official_domain' not in codes('عرض جديد', 'mobile_number', [OFFICIAL])


def test_mixed_links_are_not_reassuring():
    assert 'links_match_official_domain' not in codes('عرض', 'company_name', [OFFICIAL, SHORT])


def test_job_scam_pattern_needs_mobile_sender_offer_and_foreign_whatsapp_or_shortener():
    assert 'job_scam_pattern' in codes(JOB_AR, 'mobile_number', [FOREIGN_WA])
    assert 'job_scam_pattern' in codes('Part-time job, earn 500 EGP per day', 'mobile_number', [SHORT])
    assert 'job_scam_pattern' not in codes(JOB_AR, 'company_name', [FOREIGN_WA])
    assert 'job_scam_pattern' not in codes(JOB_AR, 'mobile_number', [EGYPT_WA])
    assert 'job_scam_pattern' not in codes('مرحبا كيف حالك', 'mobile_number', [FOREIGN_WA])


def test_egyptian_whatsapp_number_is_not_foreign():
    assert 'whatsapp_foreign_number' not in codes('تواصل معنا', None, [EGYPT_WA])
    assert 'whatsapp_foreign_number' in codes('تواصل معنا', None, [FOREIGN_WA])


def test_no_input_gives_no_checks():
    assert sender_checks(None, None, []) == []


def test_checks_never_change_the_verdict(client, db):
    body = {'text': JOB_AR + ' https://wa.me/999000111222', 'sender_type': 'mobile_number'}
    with_checks = client.post('/analyze', json=body).json()
    assert 'job_scam_pattern' in [c['code'] for c in with_checks['sender_checks']]
    from app.engines.risk_scoring import calculate_final_risk_score
    plain = calculate_final_risk_score(text=body['text'], sender_type='mobile_number', db=db)
    assert with_checks['verdict'] == plain['verdict']
    assert with_checks['decisive_reason'] == plain['decisive_reason']
    assert with_checks['supporting_signals'] == plain['supporting_signals']
