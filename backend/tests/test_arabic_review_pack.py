"""The Arabic review pack generator covers every recommended-action text and every new console key."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('etis_arabic_review_pack', ROOT / 'scripts/arabic_review_pack.py')
pack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pack)


def test_every_action_text_is_listed_with_an_empty_verdict():
    catalogue = json.loads(pack.CATALOGUE.read_text(encoding='utf-8'))
    text = pack.render(pack.REDESIGN_BASE)
    section = text.split('## 1.')[1].split('## 2.')[0]
    rows = [line for line in section.splitlines() if line.startswith('| ') and line[2].isdigit()]
    assert len(rows) == len(catalogue['entries']) + len(catalogue['kind_defaults']) + 1
    assert all(line.endswith('| |') for line in rows)
    for code in catalogue['entries']:
        assert f'`{code}`' in section


def test_console_section_lists_only_keys_added_since_the_base():
    text = pack.render(pack.REDESIGN_BASE)
    section = text.split('## 2.')[1]
    assert '`app.darkTheme`' in section            # added by the redesign
    assert '`nav.scan`' not in section             # existed before it


def test_cells_escape_table_breaking_characters():
    assert pack.cell('a|b\nc') == 'a\|b<br>c'
