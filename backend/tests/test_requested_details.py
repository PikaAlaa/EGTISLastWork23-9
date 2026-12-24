"""What a message asks for is explanation only (invented messages)."""
import pytest

from app.engines.requested_details import CATEGORIES, requested_details


@pytest.mark.parametrize('text, expected', [
    ('ادخل الرقم السري للبطاقة فورا', ['card_pin']),
    ('ابعت كود التحقق اللي وصلك', ['one_time_code']),
    ('ابعتلنا الكود اللي وصلك', ['one_time_code']),
    ('اكتب رقم البطاقة و CVV لتأكيد الحساب', ['card_number', 'card_cvv']),
    ('أدخل الرقم القومي وكلمة المرور', ['password', 'national_id']),
    ('Enter your card number, CVV and card PIN now', ['card_number', 'card_cvv', 'card_pin']),
    ('Reply with your National ID number', ['national_id']),
    ('Please confirm your password using the link', ['password']),
    ('Send us the 6-digit code', ['one_time_code']),
])
def test_names_the_requested_details(text, expected):
    assert requested_details(text) == expected


@pytest.mark.parametrize('text', [
    'Never share your PIN or password with anyone',
    'لا تشارك الرقم السري أو كود التحقق مع أي شخص',
    'متبعتش الكود لأي حد',
    'Track your shipping: enter the order page to see it',
    'Enter the shopping festival and win',
    'مرحبا، موعدنا اليوم الساعة 5',
    'Your order 123 was delivered',
])
def test_advice_and_ordinary_messages_are_not_requests(text):
    assert requested_details(text) == []


def test_no_text_means_not_checked():
    assert requested_details(None) is None
    assert requested_details('   ') is None


def test_list_never_changes_the_verdict(client, db):
    from app.engines.risk_scoring import calculate_final_risk_score
    text = 'Enter your National ID number and card PIN https://invented-shop.example/a'
    body = client.post('/analyze', json={'text': text}).json()
    plain = calculate_final_risk_score(text=text, db=db)
    assert body['requested_details'] == ['card_pin', 'national_id']
    assert set(body['requested_details']) <= set(CATEGORIES)
    for key in ('verdict', 'final_score', 'decisive_reason', 'supporting_signals'):
        assert body[key] == plain[key]
    assert client.post('/analyze', json={'url': 'https://invented-shop.example/a'}).json()['requested_details'] is None
