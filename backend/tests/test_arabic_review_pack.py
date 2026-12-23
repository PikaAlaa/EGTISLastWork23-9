"""The Arabic review pack generator covers every recommended-action text and every new console key.

The default path reads the committed key snapshot, so these tests pass in a shallow clone
(`git clone --depth 1`) where the base commit 034137c is not available.
"""
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('etis_arabic_review_pack', ROOT / 'scripts/arabic_review_pack.py')
pack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pack)


def test_every_action_text_is_listed_with_an_empty_verdict():
    catalogue = json.loads(pack.CATALOGUE.read_text(encoding='utf-8'))
    text = pack.render()
    section = text.split('## 1.')[1].split('## 2.')[0]
    rows = [line for line in section.splitlines() if line.startswith('| ') and line[2].isdigit()]
    assert len(rows) == len(catalogue['entries']) + len(catalogue['kind_defaults']) + 1
    assert all(line.endswith('| |') for line in rows)
    for code in catalogue['entries']:
        assert f'`{code}`' in section


def test_console_section_lists_only_keys_added_since_the_base():
    text = pack.render()
    section = text.split('## 2.')[1]
    assert '`app.darkTheme`' in section            # added by the redesign
    assert '`nav.scan`' not in section             # existed before it


def test_cells_escape_table_breaking_characters():
    assert pack.cell('a|b\nc') == r'a\|b<br>c'


def test_the_default_render_needs_no_git_history(monkeypatch):
    def no_git(*args, **kwargs):
        raise AssertionError('git was called; a shallow clone has no 034137c')

    monkeypatch.setattr(pack.subprocess, 'run', no_git)
    assert '## 2. Console strings added since the redesign' in pack.render()


def test_the_snapshot_records_the_base_commit_and_sorted_keys():
    snapshot = json.loads(pack.SNAPSHOT.read_text(encoding='utf-8'))
    assert snapshot['revision'].startswith(pack.REDESIGN_BASE) and snapshot['short'] == pack.REDESIGN_BASE
    for lang in ('ar', 'en'):
        keys = snapshot['keys'][lang]
        assert keys == sorted(set(keys)) and 'nav.scan' in keys


def test_the_snapshot_equals_git_when_the_history_is_available():
    if shutil.which('git') is None:
        pytest.skip('git is not installed, the snapshot is used instead')
    found = subprocess.run(['git', 'cat-file', '-e', f'{pack.REDESIGN_BASE}^{{commit}}'], cwd=ROOT,
                           capture_output=True)
    if found.returncode != 0:
        pytest.skip('shallow clone: the base commit is not available, the snapshot is used instead')
    assert json.loads(pack.SNAPSHOT.read_text(encoding='utf-8')) == pack.snapshot_from_git(pack.REDESIGN_BASE)
    assert pack.render() == pack.render(pack.REDESIGN_BASE)


def test_the_committed_pack_is_up_to_date():
    assert pack.main(['--check']) == 0
