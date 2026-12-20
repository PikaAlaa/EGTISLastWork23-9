"""Egypt threat landscape: known local scam and attack methods shown beside a verdict (20 December 2026).

The catalog (app/data/egypt_threat_catalog.json) lists attack methods documented against
people and organisations in Egypt: official warnings from the Central Bank, the Ministry of
Interior, Egypt Post and NTRA/EG-CERT, plus published investigations (Citizen Lab). Each entry
is mapped to ATT&CK v20.0 and to the ETIS checks that see it. Design: docs/design/egypt-threat-landscape-v1.md.

Matches are **explanation only**, like sender checks: they never change the verdict, the
score, the decisive reason or the supporting signals. A match says a message *resembles* a
documented local method and what the official advice is; it is not a finding on its own.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

from app.engines.sender_checks import has_easy_money_offer

CATALOG_PATH = Path(__file__).resolve().parents[1] / 'data' / 'egypt_threat_catalog.json'
SCHEMA_VERSION = 'egypt-threat-catalog-v1'
MAX_MATCHES = 3

_TASHKEEL = re.compile(r'[\u064B-\u0652\u0640]')
_LETTERS = str.maketrans({'أ': 'ا', 'إ': 'ا', 'آ': 'ا', 'ى': 'ي', 'ة': 'ه', '٠': '0', '١': '1', '٢': '2',
                          '٣': '3', '٤': '4', '٥': '5', '٦': '6', '٧': '7', '٨': '8', '٩': '9'})

# Someone asking for a code to be sent to them. "Don't share this code" (the genuine WhatsApp
# message) must not count, so "share" is deliberately not a request word here.
_CODE_REQUEST = re.compile(
    r'(ابعت|ابعتلي|ابعتهولي|ابعته|ارسله|ارسلي|ارسل ?لي|بعتلك|اتبعتلك|وصلك|بالغلط|بالخطا|'
    r'send (?:me|it)|forward|sent (?:you|to you)|by mistake)')
_CODE_WORD = re.compile(r'(كود|رمز|code)')
_WHATSAPP_WORD = re.compile(r'(واتساب|واتس|whatsapp)')


def normalize(text: str | None) -> str:
    """Lower-case, strip Arabic diacritics and unify alef/yaa/taa-marbuta and Arabic digits."""
    return _TASHKEEL.sub('', (text or '').translate(_LETTERS)).lower()


def _compile(patterns: list[str]) -> list[re.Pattern]:
    return [re.compile(normalize(p)) for p in patterns]


@lru_cache(maxsize=1)
def load_catalog() -> dict:
    """Load and check the catalog once. Raises ValueError on a malformed catalog."""
    data = json.loads(CATALOG_PATH.read_text(encoding='utf-8'))
    if data.get('schema_version') != SCHEMA_VERSION:
        raise ValueError('unexpected egypt threat catalog schema')
    seen: set[str] = set()
    for entry in data['entries']:
        for key in ('id', 'name_en', 'name_ar', 'how_en', 'how_ar', 'do_en', 'do_ar', 'etis_checks', 'sources'):
            if not entry.get(key):
                raise ValueError(f'catalog entry missing {key}')
        if not isinstance(entry.get('attack'), list):
            raise ValueError('catalog entry attack must be a list')  # may be empty: GNSS interference has no ATT&CK technique
        if entry['id'] in seen:
            raise ValueError('duplicate catalog id')
        seen.add(entry['id'])
        if not all(s.get('url', '').startswith('https://') for s in entry['sources']):
            raise ValueError('catalog sources must be https links')
    return data


@lru_cache(maxsize=1)
def _rules() -> list[tuple[dict, dict]]:
    rules = []
    for entry in load_catalog()['entries']:
        match = entry.get('match') or {}
        compiled = {'all': _compile(match.get('all', [])), 'any': _compile(match.get('any', [])),
                    'function': match.get('function'), 'none': bool(match.get('none'))}
        rules.append((entry, compiled))
    return rules


def _host(link: dict) -> str:
    host = (link.get('host') or '').lower()
    if host:
        return host
    try:
        return (urlsplit(link.get('url') or '').hostname or '').lower()
    except ValueError:
        return ''


def _all_links_official(links: list[dict], official: list[str]) -> bool:
    hosts = [_host(link) for link in links]
    return bool(hosts) and all(h and any(h == o or h.endswith('.' + o) for o in official) for h in hosts)


def _matches(entry: dict, rule: dict, raw: str, text: str, links: list[dict]) -> bool:
    if rule['none']:
        return False
    if entry.get('official_link_hosts') and _all_links_official(links, entry['official_link_hosts']):
        return False  # e.g. a traffic-fine message whose only links go to ppo.gov.eg
    if rule['function'] == 'job_scam':
        return has_easy_money_offer(raw)
    if rule['function'] == 'whatsapp_code':
        return bool(_CODE_WORD.search(text) and _WHATSAPP_WORD.search(text) and _CODE_REQUEST.search(text))
    if rule['all'] and not all(p.search(text) for p in rule['all']):
        return False
    if rule['any'] and not any(p.search(text) for p in rule['any']):
        return False
    return bool(rule['all'] or rule['any'])


def egypt_threat_matches(text: str | None, links: list[dict] | None = None) -> list[dict]:
    """Return up to MAX_MATCHES catalog entries the message resembles, in catalog order."""
    if not text:
        return []
    normalized = normalize(text)
    links = links or []
    found = []
    for entry, rule in _rules():
        if _matches(entry, rule, text, normalized, links):
            found.append({'id': entry['id'], 'name_en': entry['name_en'], 'name_ar': entry['name_ar'],
                          'do_en': entry['do_en'], 'do_ar': entry['do_ar'], 'attack': entry['attack'],
                          'source_url': entry['sources'][0]['url']})
        if len(found) == MAX_MATCHES:
            break
    return found
