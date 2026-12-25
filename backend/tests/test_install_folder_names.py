"""ETIS must start from any folder: Windows user names contain spaces and Arabic letters (docs/design/apps-v1.md)."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_migrations_run_from_a_folder_with_spaces_and_arabic_letters(tmp_path):
    root = tmp_path / 'First Last ملفات'
    ignore = shutil.ignore_patterns('__pycache__', 'tests')
    shutil.copytree(ROOT / 'backend', root / 'backend', ignore=ignore)
    shutil.copy(ROOT / 'alembic.ini', root / 'alembic.ini')
    environ = {k: v for k, v in os.environ.items() if k != 'PYTHONPATH'}
    environ.update(DATABASE_URL=f"sqlite:///{(root / 'etis.db').as_posix()}", PYTHONUTF8='1')
    result = subprocess.run([sys.executable, '-m', 'alembic', 'upgrade', 'head'], cwd=root, env=environ, capture_output=True, text=True, encoding='utf-8')
    assert result.returncode == 0, result.stderr[-2000:]
    assert (root / 'etis.db').stat().st_size > 0
