"""PostgreSQL: importing the database module writes nothing (read-only containers) and uses the installed driver."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize('url, creates', [('postgresql://u:p@127.0.0.1:1/x', False), ('sqlite:///:memory:', True)])
def test_directory_and_driver_per_database(url, creates):
    code = ('import pathlib\nmade = []\npathlib.Path.mkdir = lambda self, *a, **k: made.append(self.name)\n'
            'import app.core.database as d\nprint(made, d.engine.driver)')
    out = subprocess.run([sys.executable, '-c', code], cwd=ROOT / 'backend', capture_output=True, text=True, timeout=60,
                         env={**os.environ, 'DATABASE_URL': url})
    assert out.returncode == 0, out.stderr[-1000:]
    assert ("'var'" in out.stdout) is creates
    assert ('psycopg2' in out.stdout) is not creates     # the installed driver, whatever SQLAlchemy prefers
