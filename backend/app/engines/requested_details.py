"""Which personal details a message asks for (24 December 2026).

Design: docs/design/phishing-four-steps-v1.md, sections 1 and 5. **Explanation only**: the list never
changes the verdict, the score, the decisive reason or the supporting signals. The categories are the same
ones the browser extension uses for page fields. This module only reads the supplied text.
"""
from __future__ import annotations

import re

from app.core.detection_signals import _fold, _keywords

CATEGORIES = ('password', 'card_number', 'card_cvv', 'card_pin', 'one_time_code', 'national_id')
MAX_GAP = 100

# Arabic words may carry a joined prefix (و، ب، ل، ف، ك) and the article (ال).
_AR = r'(?<![\u0621-\u064a])[وفبلك]{0,2}(?:ال|لل)?'
_AR_END = r'(?![\u0621-\u064a])'


def _ar(*terms: str) -> str:
    return _AR + '(?:' + '|'.join(terms) + ')' + _AR_END


def _en(*terms: str) -> str:
    return r'(?<![a-z0-9])(?:' + '|'.join(terms) + r')(?![a-z0-9])'


# Order matters: an earlier, more specific match hides a later one that overlaps it.
_TERMS = tuple((category, re.compile('|'.join(patterns))) for category, patterns in (
    ('national_id', (
        _en(r'national\s+id(?:\s+(?:number|no))?', r'id\s+card\s+number', r'national\s+number'),
        _ar(r'رقم\s+القومي', r'رقم\s+(?:ال)?بطاقة\s+(?:ال)?(?:شخصية|رقم\s+القومي)', r'بطاقة\s+(?:ال)?شخصية', r'رقم\s+(?:ال)?هوية'))),
    ('card_cvv', (
        _en(r'cvv2?', r'cvc2?', r'cvn', r'card\s+security\s+code', r'(?:3|three)[-\s]digits?\s+(?:code\s+)?on\s+the\s+back'),
        _ar(r'رقم\s+(?:ال)?سري\s+خلف\s+(?:ال)?(?:بطاقة|كارت)', r'(?:3|ثلاثة|ثلاث|٣)\s+(?:أرقام|ارقام)\s+(?:خلف|ظهر)'))),
    ('card_pin', (
        _en(r'(?:card|atm|wallet|bank)\s+pin(?:\s+(?:code|number))?', r'pin(?:\s+(?:code|number))?', r'mpin'),
        _ar(r'رقم\s+(?:ال)?سري\s+(?:لل|ل|بتاع\s+ال|الخاص\s+ب?ال)?(?:بطاقة|بطاقتك|كارت|كارتك|محفظة|محفظتك|فيزا|ماكينة)'))),
    ('one_time_code', (
        _en(r'otp', r'(?:verification|security|confirmation|activation|login|sms|one[-\s]time)\s+(?:code|password)', r'passcode', r'\d[-\s]digit\s+code'),
        _ar(r'(?:رمز|كود)\s+(?:ال)?(?:تحقق|تأكيد|تاكيد|تفعيل|دخول|otp)', r'(?:رمز|كود)\s+(?:اللي|الذي|المرسل|المكون)', r'كود'))),
    ('card_number', (
        _en(r'(?:credit\s+|debit\s+|bank\s+)?card\s+(?:number|no|details|info(?:rmation)?|data)', r'16[-\s]digits?\s+(?:card\s+)?number'),
        _ar(r'(?:رقم|بيانات)\s+(?:ال)?(?:بطاقة|بطاقتك|كارت|كارتك|فيزا|فيزتك)(?:\s+(?:ال)?(?:بنكية|ائتمان))?'))),
    ('password', (
        _en(r'pass\s?words?', r'login\s+(?:details|credentials)', r'el\s+password'),
        _ar(r'كلمة\s+(?:ال)?(?:مرور|سر)', r'باسوورد', r'باسورد', r'رقم\s+(?:ال)?سري'))),
))


def _spans(terms, text: str) -> list[tuple[int, int]]:
    spans = []
    for term in sorted({_fold(t) for t in terms}, key=len, reverse=True):
        # Whole words only for Latin terms ("send", not "sender"); Arabic verbs keep their suffixes.
        pattern = rf'(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])' if term.isascii() else re.escape(term)
        spans += [m.span() for m in re.finditer(pattern, text)]
    return spans


def requested_details(text: str | None) -> list[str] | None:
    """Categories the message asks for, in a fixed order; None when there is no text to read."""
    if not isinstance(text, str) or not text.strip():
        return None
    folded = _fold(text)
    data = _keywords()
    requests = _spans((t for group in data['request_terms'].values() for t in group), folded)
    # The shared list is frozen with the verdict rule, so extra negations are kept here.
    negations = [_fold(n) for n in data['negation_terms']] + [
        'do not enter', 'do not send', 'لا تدخل', 'لا تكتب', 'لا تعط', 'متبعتش', 'ما تدخلش', 'متدخلش', 'متكتبش', 'لا تفصح']
    taken: list[tuple[int, int]] = []
    found = set()
    for category, pattern in _TERMS:
        for match in pattern.finditer(folded):
            start, end = match.span()
            if any(start < b and a < end for a, b in taken):
                continue
            taken.append((start, end))
            for a, b in requests:
                left, right = min(start, a), max(end, b)
                if right - left > MAX_GAP:
                    continue
                context = folded[max(0, left - 45):right + 15]
                if not any(n in context for n in negations):
                    found.add(category)
                    break
    return [c for c in CATEGORIES if c in found]
