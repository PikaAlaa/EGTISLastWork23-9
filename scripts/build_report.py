"""Build docs/report/ETIS-Final-Report.docx from docs/report/ETIS-Final-Report.md.

The markdown is the source of the final report from 20 December 2026 (exported from the team's report doc).
Styles come from the dated export (reference doc). Uses pandoc on PATH, else the pypandoc_binary package
installed in the project venv (`python -m pip install pypandoc_binary`). Nothing is fetched.
"""
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / 'docs' / 'report'
SOURCE, OUT = REPORT / 'ETIS-Final-Report.md', REPORT / 'ETIS-Final-Report.docx'
REFERENCE = REPORT / 'ETIS-Final-Report-2026-12-20.docx'


def pandoc() -> str:
    exe = shutil.which('pandoc')
    if exe:
        return exe
    try:
        import pypandoc
        return pypandoc.get_pandoc_path()
    except Exception:
        sys.exit('pandoc not found: run  python -m pip install pypandoc_binary  in the project venv')


def main() -> None:
    subprocess.run([pandoc(), str(SOURCE), '-f', 'gfm', '-o', str(OUT), f'--reference-doc={REFERENCE}',
                    f'--resource-path={REPORT}', '--toc'], check=True, cwd=REPORT)
    print(f'wrote {OUT.relative_to(ROOT)}')


if __name__ == '__main__':
    main()
