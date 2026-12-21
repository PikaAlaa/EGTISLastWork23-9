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


# ---- Findings (finding-v1) and the IOC pack ----------------------------------------------------

ENGINE_NAME = 'intel.egypt'
FINDING_KIND = 'egypt_threat_pattern'
IOC_PACK_PATH = Path(__file__).resolve().parents[1] / 'data' / 'egypt_ioc_pack.json'
MOBILE_TECHNIQUES = frozenset({'T1660', 'T1456', 'T1474', 'T1474.003', 'T1636', 'T1417', 'T1406', 'T1476', 'T1644'})
ATTACK_VERSION = '20.0'


def text_rule_ids() -> frozenset[str]:
    """Rule ids the message matcher can emit: every catalog entry whose detection is a text rule."""
    return frozenset(e['rule_id'] for e in load_catalog()['entries'] if 'text_rule' in e['detection']['kind'])


REASON_CODES = frozenset({
    'egy_bank_impersonation', 'egy_wallet_freeze', 'egy_fake_traffic_fine', 'egy_fake_parcel_fee',
    'egy_fake_job_offer', 'egy_investment_app', 'egy_whatsapp_code_request', 'egy_fake_prize',
    'egy_document_share_lure'})


def egypt_findings(phishing: list, matches: list[dict], now=None) -> list:
    """One low, single-signal Finding beside a phishing Finding, carrying the matched Egyptian rules.

    Emitted only when `phishing.analyze` already emitted a Finding (a MEDIUM, HIGH or INCOMPLETE-with-signals
    result), so a LOW scan never creates one. It reuses that Finding's hash-only indicators, so incident
    correlation joins both, and adds the matched rules' ATT&CK techniques. It never changes the verdict.
    """
    from app.core.findings import Finding, utc_now
    if not phishing or not matches:
        return []
    base = phishing[0]
    by_id = {e['id']: e for e in load_catalog()['entries']}
    rules, attack, seen = [], [], set()
    for match in matches:
        entry = by_id[match['id']]
        rules.append(entry['rule_id'])
        for technique in entry['attack']:
            if technique not in seen:
                seen.add(technique)
                attack.append({'technique_id': technique, 'matrix': 'mobile' if technique in MOBILE_TECHNIQUES else 'enterprise',
                               'attack_version': ATTACK_VERSION, 'basis': entry['rule_id']})
    now = now or utc_now()
    return [Finding.model_validate({
        'engine': {'name': ENGINE_NAME, 'version': f"{SCHEMA_VERSION}:{load_catalog()['catalog_version']}"},
        'domain': 'phishing',
        'kind': FINDING_KIND,
        'severity': 'low',
        'confidence': 'single_signal',
        'indicators': [ref.model_dump() for ref in base.indicators],
        'attack': attack,
        'evidence': {'reasons': rules, 'details': {'catalog_version': load_catalog()['catalog_version'],
                                                  'threat_ids': [m['id'] for m in matches],
                                                  'companion_kind': base.kind}},
        'observed_at': now,
        'created_at': now,
        'source': base.source.model_dump(),
    })]


def refang(value: str) -> str:
    return value.replace('[.]', '.').replace('hxxp', 'http')


@lru_cache(maxsize=1)
def load_ioc_pack() -> dict:
    data = json.loads(IOC_PACK_PATH.read_text(encoding='utf-8'))
    if data.get('schema_version') != 'egypt-ioc-pack-v1':
        raise ValueError('unexpected egypt ioc pack schema')
    threats = {e['id'] for e in load_catalog()['entries']}
    for ind in data['indicators']:
        if ind['type'] not in ('domain', 'ip') or ind['threat'] not in threats or ind['source'] not in data['sources']:
            raise ValueError('bad egypt ioc entry')
        if '.' in ind['value'].replace('[.]', ''):
            raise ValueError('egypt ioc values must be stored de-fanged')
    return data


def ioc_counts() -> dict[str, int]:
    counts: dict[str, int] = {}
    for ind in load_ioc_pack()['indicators']:
        counts[ind['threat']] = counts.get(ind['threat'], 0) + 1
    return counts
