"""How often each Egypt threat catalog entry matches real Egyptian ham and spam (Zenodo record 24934692).

Descriptive only: the matches are explanation-only and never change a verdict, so there is no
pass/fail gate. The numbers show how noisy each entry would look to a user on genuine messages.

  python evaluation/egypt_threat_match_eval.py

Needs the dataset already downloaded and locked by evaluation/sender_consistency_eval.py download.
Writes counts only to evaluation/reports/2026-12-egypt-threat-landscape-v1/match_rates.json.
No message, number or URL is printed or written. Nothing is fetched.
"""
from __future__ import annotations

import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'backend'), str(ROOT / 'evaluation')]

from sender_consistency_eval import DATA, LABEL_NAMES, REPORT as LOCK_DIR, TEXT_NAMES, normalise_label, pick, sha256  # noqa: E402
from app.engines.egypt_threats import egypt_threat_matches, load_catalog  # noqa: E402

OUT = ROOT / 'evaluation' / 'reports' / '2026-12-egypt-threat-landscape-v1' / 'match_rates.json'
_URL = re.compile(r'(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(/\S*)?', re.IGNORECASE)


def links_in(text: str) -> list[dict]:
    """Inert host strings only, for the official-link exemption. Nothing is resolved or fetched."""
    return [{'host': m.group(1).lower(), 'url': m.group(0)} for m in _URL.finditer(text)]


def main() -> None:
    lock = json.loads((LOCK_DIR / 'data_lock.json').read_text(encoding='utf-8'))
    csv_path = DATA / 'ARA_SMS_Dataset_Final.csv'
    if sha256(csv_path) != lock['files']['ARA_SMS_Dataset_Final.csv']['sha256']:
        raise SystemExit('dataset_changed_since_lock')
    with csv_path.open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        text_col, label_col = pick(header, TEXT_NAMES, 'text'), pick(header, LABEL_NAMES, 'label')
        rows = [(r[text_col] or '', normalise_label(r[label_col])) for r in reader]
    totals = Counter(label for _, label in rows)
    hits: Counter = Counter()
    any_hit: Counter = Counter()
    for text, label in rows:
        found = egypt_threat_matches(text[:5000], links_in(text))
        for m in found:
            hits[(m['id'], label)] += 1
        if found:
            any_hit[label] += 1
    entries = [e['id'] for e in load_catalog()['entries']]
    report = {
        'dataset': 'zenodo-24934692 ARA_SMS_Dataset_Final.csv',
        'dataset_sha256': lock['files']['ARA_SMS_Dataset_Final.csv']['sha256'],
        'catalog_version': load_catalog()['catalog_version'],
        'messages': dict(totals),
        'any_match': {k: {'count': any_hit[k], 'rate': round(any_hit[k] / totals[k], 4)} for k in totals},
        'per_entry': {e: {k: hits[(e, k)] for k in totals} for e in entries},
    }
    OUT.write_text(json.dumps(report, indent=1) + '\n', encoding='utf-8')
    print(json.dumps(report['any_match']))


if __name__ == '__main__':
    main()
