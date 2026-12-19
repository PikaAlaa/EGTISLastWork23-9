"""Sender checks: extra evidence shown beside a verdict, never part of it (18 December 2026).

Prompted by the genuine Egyptian SMS spot check v1 (evaluation/reports/2026-12-genuine-sms-v1).
Each check explains what the sender, the links and the offer suggest together. They are
**explanation only**: they do not change the verdict, the score, the decisive reason or the
supporting signals, because turning them into verdict rules needs a new frozen rule and new
data (RESULTS.md, "Observations for a future rule"). A displayed sender name can be spoofed, so
no check ever says a sender is genuine.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

WHATSAPP_HOSTS = {'wa.me', 'api.whatsapp.com', 'chat.whatsapp.com'}
SHORTENER_HOSTS = {'bit.ly', 'rb.gy', 'tinyurl.com', 't.co', 'rebrand.ly', 'cutt.ly', 'is.gd', 'shorturl.at', 'goo.su'}
EGYPT_PREFIX = '20'

# Job and easy-money offers, in Arabic (with and without hamza/alef variants) and English.
_OFFER = re.compile(
    r'(بدوام\s*جزئ|عمل\s*من\s*المنزل|من\s*المنزل|مسؤول\s*التوظيف|مدير\s*توظيف|توظيف|راتبك|راتب\s*يومي|'
    r'اكسب|تكسب|كسب\s*\d|يومي[اًا]?|كل\s*يوم|مهام\s*بسيطة|'
    r'part[-\s]?time|work\s+from\s+home|per\s+day|daily\s+(?:salary|pay|income)|earn\s+\d|simple\s+tasks)',
    re.IGNORECASE)
_MONEY = re.compile(r'(\d[\d,٬.]*\s*(?:جنيه|ج\.م|egp|le|usd|\$))|(?:جنيه|egp)\s*\d', re.IGNORECASE)


def _host(link: dict) -> str:
    host = (link.get('host') or '').lower()
    if host:
        return host
    try:
        return (urlsplit(link.get('url') or '').hostname or '').lower()
    except ValueError:
        return ''


def _whatsapp_number(link: dict) -> str | None:
    if _host(link) not in WHATSAPP_HOSTS:
        return None
    path = urlsplit(link.get('url') or '').path.strip('/')
    digits = re.match(r'\+?(\d{6,15})', path)
    return digits.group(1) if digits else None


def has_easy_money_offer(text: str | None) -> bool:
    """A job or easy-money offer with a stated amount (Arabic or English)."""
    text = text or ''
    return bool(_OFFER.search(text)) and bool(_MONEY.search(text))


def has_hidden_or_foreign_contact(links: list[dict]) -> bool:
    """A shortened link, or a WhatsApp link to a non-Egyptian number."""
    return any(_host(link) in SHORTENER_HOSTS for link in links) or any(
        n and not n.startswith(EGYPT_PREFIX) for n in (_whatsapp_number(link) for link in links))


def sender_checks(text: str | None, sender_type: str | None, links: list[dict]) -> list[dict]:
    """Return explanation-only checks: [{'code': ..., 'tone': 'reassuring' | 'warning'}]."""
    text = text or ''
    checks: list[dict] = []
    named_sender = sender_type in ('company_name', 'short_code')
    if named_sender and links and all(link.get('verified_official_host') for link in links):
        brands = sorted({(link.get('brand') or {}).get('matched_brand') for link in links} - {None})
        checks.append({'code': 'links_match_official_domain', 'tone': 'reassuring', 'brands': brands})
    foreign_whatsapp = [n for n in (_whatsapp_number(link) for link in links) if n and not n.startswith(EGYPT_PREFIX)]
    if foreign_whatsapp:
        checks.append({'code': 'whatsapp_foreign_number', 'tone': 'warning'})
    if any(_host(link) in SHORTENER_HOSTS for link in links):
        checks.append({'code': 'shortened_link', 'tone': 'warning'})
    offer = bool(_OFFER.search(text)) and bool(_MONEY.search(text))
    if offer:
        checks.append({'code': 'job_or_easy_money_offer', 'tone': 'warning'})
    if sender_type == 'mobile_number':
        checks.append({'code': 'personal_number_sender', 'tone': 'warning'})
        if offer and (foreign_whatsapp or any(_host(link) in SHORTENER_HOSTS for link in links)):
            checks.append({'code': 'job_scam_pattern', 'tone': 'warning'})
    return checks
