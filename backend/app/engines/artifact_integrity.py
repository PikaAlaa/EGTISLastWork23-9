"""Integrity check before any pickle-based model file is loaded (security scan, 18 December 2026).

`joblib.load` and `pickle.load` can run code hidden in the file, so ETIS only unpickles model
files whose SHA-256 is pinned in ml/models/TRUSTED_ARTIFACTS.json (the repository's own,
preserved artifacts). Anything else is refused with `untrusted_model_artifact`, unless the
operator deliberately sets ETIS_ALLOW_UNPINNED_ARTIFACTS=1 (development and tests only).
"""
from __future__ import annotations

import hashlib
import json
import os
from functools import lru_cache
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
TRUSTED_FILE = PROJECT_ROOT / 'ml' / 'models' / 'TRUSTED_ARTIFACTS.json'


class UntrustedArtifactError(RuntimeError):
    """A model file is not one of the pinned, trusted artifacts."""


@lru_cache(maxsize=1)
def trusted_hashes() -> frozenset[str]:
    data = json.loads(TRUSTED_FILE.read_text(encoding='utf-8'))
    return frozenset(entry['sha256'] for entry in data['artifacts'])


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def verify_trusted(path, allow_unpinned: bool | None = None) -> str:
    """Return the file's SHA-256 if it may be unpickled; raise UntrustedArtifactError otherwise."""
    sha = file_sha256(Path(path))
    if allow_unpinned is None:
        allow_unpinned = os.getenv('ETIS_ALLOW_UNPINNED_ARTIFACTS') == '1'
    if sha not in trusted_hashes() and not allow_unpinned:
        raise UntrustedArtifactError('untrusted_model_artifact')
    return sha
