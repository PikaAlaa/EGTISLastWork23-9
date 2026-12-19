"""Sender-consistency v1 evaluation on the Zenodo Egyptian SMS dataset (frozen rule:
evaluation/reports/2026-12-sender-consistency-v1/rule.md).

  python evaluation/sender_consistency_eval.py download   # fetch + lock the dataset (owner PC)
  python evaluation/sender_consistency_eval.py run        # pass A and pass B, aggregates only

Only counts are written to the report folder. Per-message results go to the ignored
evaluation/local-results/sender-consistency-v1/. No message, number or URL is printed.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import socket
import sys
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data' / 'external' / 'egypt-sms-zenodo-24934692'
REPORT = ROOT / 'evaluation' / 'reports' / '2026-12-sender-consistency-v1'
LOCAL = ROOT / 'evaluation' / 'local-results' / 'sender-consistency-v1'
RECORD = 'https://zenodo.org/records/24934692/files/{}?download=1'
FILES = ('README.md', 'ARA_SMS_Dataset_Final.csv', 'splits_holdout10_cv5_seed42.npz')
TEXT_NAMES = ('text', 'message', 'sms', 'content', 'body', 'msg')
LABEL_NAMES = ('label', 'class', 'category', 'target', 'type')


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def download() -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    lock = {'record': 'zenodo 10.5281/zenodo.24934692 v1.0.0', 'licence': 'CC BY 4.0', 'files': {}}
    for name in FILES:
        target = DATA / name
        if not target.exists():
            with urllib.request.urlopen(RECORD.format(name), timeout=120) as response, target.open('wb') as out:
                out.write(response.read())
        lock['files'][name] = {'sha256': sha256(target), 'bytes': target.stat().st_size}
    REPORT.mkdir(parents=True, exist_ok=True)
    (REPORT / 'data_lock.json').write_text(json.dumps(lock, indent=1), encoding='utf-8')
    print('downloaded and locked:', {k: v['bytes'] for k, v in lock['files'].items()})


def pick(header: list[str], names: tuple[str, ...], what: str) -> str:
    found = [h for h in header if h.strip().lower() in names]
    if len(found) != 1:
        raise SystemExit(f'ambiguous_{what}_column: {header} - read README.md and pass --{what}-column')
    return found[0]


def normalise_label(value: str) -> str | None:
    v = str(value).strip().lower()
    if v in ('ham', '0', 'legitimate', 'not spam'):
        return 'ham'
    if v in ('spam', '1'):
        return 'spam'
    return None


def holdout_indices() -> set[int] | None:
    try:
        import numpy as np
        data = np.load(DATA / 'splits_holdout10_cv5_seed42.npz', allow_pickle=False)
        for key in data.files:
            if 'holdout' in key.lower() or 'test' in key.lower():
                return {int(i) for i in data[key]}
    except Exception:
        return None
    return None


def run(text_col: str | None, label_col: str | None) -> None:
    lock = json.loads((REPORT / 'data_lock.json').read_text(encoding='utf-8'))
    csv_path = DATA / 'ARA_SMS_Dataset_Final.csv'
    if sha256(csv_path) != lock['files']['ARA_SMS_Dataset_Final.csv']['sha256']:
        raise SystemExit('dataset_changed_since_lock')
    with csv_path.open(encoding='utf-8-sig', newline='') as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        text_col = text_col or pick(header, TEXT_NAMES, 'text')
        label_col = label_col or pick(header, LABEL_NAMES, 'label')
        rows = [(r[text_col] or '', normalise_label(r[label_col])) for r in reader]
    if any(label is None for _, label in rows):
        raise SystemExit('unknown_label_values')
    holdout = holdout_indices()

    os.environ.update({'ETIS_RATE_LIMIT': '100000/minute', 'ETIS_API_KEY': '', 'ETIS_REQUIRED_FEEDS': 'phishtank,openphish',
                       'ETIS_SERVER_REF_KEY': '5a' * 32})
    def blocked(*a, **k):
        raise RuntimeError('network_blocked_in_evaluation')
    socket.create_connection = blocked
    socket.socket.connect = lambda *a, **k: blocked()
    sys.path.insert(0, str(ROOT / 'backend'))
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool
    from app.core.database import Base
    import app.models  # noqa: F401
    from app.services.feeds import activate_snapshot
    from app.services.registry import populate_registry
    from app.engines.risk_scoring import calculate_final_risk_score
    engine = create_engine('sqlite://', connect_args={'check_same_thread': False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine, expire_on_commit=False)()
    populate_registry(db)
    activate_snapshot(db, 'phishtank', ['https://invented-not-matching-1.example/login'], validate=False)
    activate_snapshot(db, 'openphish', ['https://invented-not-matching-2.example/login'], validate=False)
    db.commit()

    results = {}
    for name, policy in (('A_current', None), ('B_sender_consistency_v1', 'sender-consistency-v1')):
        if policy:
            os.environ['ETIS_SENDER_POLICY'] = policy
        else:
            os.environ.pop('ETIS_SENDER_POLICY', None)
        verdicts = []
        for text, _label in rows:
            try:
                out = calculate_final_risk_score(text=text[:5000] or None, db=db)
                verdicts.append((out['verdict'], tuple(out['supporting_signals'])))
            except Exception as exc:
                verdicts.append(('ERROR', (type(exc).__name__,)))
        results[name] = verdicts

    def summary(verdicts, subset=None):
        c = Counter()
        for i, ((verdict, _), (_, label)) in enumerate(zip(verdicts, rows)):
            if subset is not None and i not in subset:
                continue
            c[(label, verdict)] += 1
        ham = sum(v for (l, _), v in c.items() if l == 'ham'); spam = sum(v for (l, _), v in c.items() if l == 'spam')
        flag = lambda l: c[(l, 'MEDIUM')] + c[(l, 'HIGH')]
        return {'ham': ham, 'spam': spam, 'ham_flagged': flag('ham'), 'ham_high': c[('ham', 'HIGH')],
                'spam_flagged': flag('spam'), 'spam_high': c[('spam', 'HIGH')],
                'incomplete': c[('ham', 'INCOMPLETE')] + c[('spam', 'INCOMPLETE')],
                'errors': c[('ham', 'ERROR')] + c[('spam', 'ERROR')]}

    a, b = results['A_current'], results['B_sender_consistency_v1']
    changes = Counter()
    for (va, _), (vb, sb), (_, label) in zip(a, b, rows):
        if va != vb:
            rule = 'C1' if 'text_high_job_scam_pattern' in sb else 'C2'
            changes[(rule, label, f'{va}->{vb}')] += 1
    c1_ham = sum(v for (r, l, _), v in changes.items() if r == 'C1' and l == 'ham')
    c1_spam = sum(v for (r, l, _), v in changes.items() if r == 'C1' and l == 'spam')
    c2_ham = sum(v for (r, l, _), v in changes.items() if r == 'C2' and l == 'ham')
    c2_spam = sum(v for (r, l, _), v in changes.items() if r == 'C2' and l == 'spam')
    ham_total = sum(1 for _, l in rows if l == 'ham')
    gates = {'C1_ships': c1_ham <= 0.0005 * ham_total and c1_spam >= 1,
             'C2_ships': c2_ham >= 1 and c2_spam <= c2_ham}
    report = {'columns_used': {'text': text_col, 'label': label_col}, 'messages': len(rows),
              'pass_A_current': summary(a), 'pass_B_candidate': summary(b),
              'holdout_A': summary(a, holdout) if holdout else None, 'holdout_B': summary(b, holdout) if holdout else None,
              'changes': {f'{r}|{l}|{t}': v for (r, l, t), v in sorted(changes.items())},
              'C1': {'ham_raised': c1_ham, 'spam_raised': c1_spam}, 'C2': {'ham_lowered': c2_ham, 'spam_lowered': c2_spam},
              'gates': gates}
    (REPORT / 'results.json').write_text(json.dumps(report, indent=1), encoding='utf-8')
    LOCAL.mkdir(parents=True, exist_ok=True)
    (LOCAL / 'per_message.json').write_text(json.dumps([[i, va, vb] for i, ((va, _), (vb, _)) in enumerate(zip(a, b))]), encoding='utf-8')
    print(json.dumps({k: report[k] for k in ('messages', 'pass_A_current', 'pass_B_candidate', 'C1', 'C2', 'gates')}, indent=1))


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('step', choices=('download', 'run'))
    parser.add_argument('--text-column'); parser.add_argument('--label-column')
    args = parser.parse_args()
    download() if args.step == 'download' else run(args.text_column, args.label_column)
