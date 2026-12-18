"""Pickle-based model files load only when their SHA-256 is pinned (security scan, 18 December 2026)."""
import json
from pathlib import Path

import pytest

from app.engines import artifact_integrity as ai

ROOT = Path(__file__).resolve().parents[2]


def test_every_pinned_artifact_matches_the_file_in_the_repository():
    data = json.loads(ai.TRUSTED_FILE.read_text(encoding='utf-8'))
    for entry in data['artifacts']:
        path = ROOT / entry['path']
        if path.is_file():
            assert ai.file_sha256(path) == entry['sha256'], entry['path']


def test_an_unknown_pickle_is_refused_before_it_is_loaded(tmp_path, monkeypatch):
    monkeypatch.delenv('ETIS_ALLOW_UNPINNED_ARTIFACTS', raising=False)
    planted = tmp_path / 'replaced.joblib'
    planted.write_bytes(b'invented bytes standing in for a replaced model file')
    with pytest.raises(ai.UntrustedArtifactError, match='untrusted_model_artifact'):
        ai.verify_trusted(planted)


def test_the_development_switch_allows_an_unpinned_file(tmp_path):
    planted = tmp_path / 'dev.joblib'
    planted.write_bytes(b'invented')
    assert ai.verify_trusted(planted, allow_unpinned=True) == ai.file_sha256(planted)


def test_the_char_model_loader_refuses_an_unpinned_file(tmp_path, monkeypatch):
    from app.engines import text_model
    monkeypatch.delenv('ETIS_ALLOW_UNPINNED_ARTIFACTS', raising=False)
    planted = tmp_path / 'other.joblib'
    planted.write_bytes(b'invented')
    text_model.load_character_model.cache_clear()
    with pytest.raises(ai.UntrustedArtifactError):
        text_model.load_character_model(str(planted))
