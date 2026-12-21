"""Import the Egypt IOC pack (backend/app/data/egypt_ioc_pack.json) into the local blacklist as source `egypt_intel`.

Run it only after the network step 9 measurement (amendment 3): the blacklist feeds the indicator store, which the
network engine reads. The pack is stored de-fanged; values are re-fanged here as inert strings. Nothing is resolved,
fetched or visited. Entries expire 365 days after the import unless the pack is imported again.

  python data/scripts/import_egypt_iocs.py
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'backend'))

from app.core.database import SessionLocal  # noqa: E402
from app.engines.egypt_threats import load_ioc_pack, refang  # noqa: E402
from app.services.feeds import activate_snapshot  # noqa: E402
from app.services.indicators import sync_feed_indicators  # noqa: E402

SOURCE = 'egypt_intel'


def pack_urls() -> list[str]:
    return [f"http://{refang(ind['value'])}/" for ind in load_ioc_pack()['indicators']]


def run(db) -> dict:
    result = activate_snapshot(db, SOURCE, pack_urls(), validate=False)
    result['indicator_sync'] = sync_feed_indicators(db)
    db.commit()
    return {k: v for k, v in result.items() if k != 'version'} | {'pack_version': load_ioc_pack()['pack_version']}


if __name__ == '__main__':
    with SessionLocal() as session:
        print(json.dumps(run(session), indent=1))
