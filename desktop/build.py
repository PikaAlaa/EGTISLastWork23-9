"""Build ETIS-Setup.exe on Windows (docs/design/apps-v1.md). Downloads nothing.

    python desktop/build.py            run inside .venv, after `npm run build` in etis-frontend

Only tracked files are packaged, plus the built console, the Python packages named by
requirements-runtime.txt (copied from the running environment) and this PC's python and node programs.
`.env`, `var`, datasets and anything under data/external never enter the package.
"""
from __future__ import annotations

import hashlib
import importlib.metadata as metadata
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'release-artifacts' / 'desktop'
APP = OUT / 'app'
CSC = Path(r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe')
REFERENCES = ['System.dll', 'System.Core.dll', 'System.Drawing.dll', 'System.Windows.Forms.dll', 'System.IO.Compression.dll',
              'System.IO.Compression.FileSystem.dll', 'Microsoft.CSharp.dll']
TRACKED = ['backend/app', 'backend/migrations', 'scripts/initialize.py', 'data/scripts', 'data/*.json', 'ml/models', 'alembic.ini',
           '.env.example', 'LICENSE', 'browser-extension', 'etis-frontend/server.mjs', 'etis-frontend/proxy-routes.mjs',
           'etis-frontend/phone-gateway.mjs', 'evaluation/reports/2026-10-v3/public_suffix_list.dat',
           'evaluation/reports/2026-11-host-v1', 'evaluation/reports/2026-11-network-windows-v1', 'evaluation/reports/2026-11-malware-v1']
LEFT_OUT = {'ml/models/lstm_phishing_classifier.keras'}  # needs TensorFlow, which is not packaged
NOT_AT_RUN_TIME = {'pytest'}
PYTHON_LEFT_OUT = {'test', 'idlelib', 'tkinter', 'turtledemo', 'ensurepip', 'lib2to3', '__pycache__', 'site-packages'}


def normal(name: str) -> str:
    return re.sub(r'[-_.]+', '-', name).lower()


def runtime_packages() -> dict[str, metadata.Distribution]:
    """requirements-runtime.txt and everything it needs, as installed here."""
    from packaging.requirements import Requirement
    lines = [line.split('#')[0].strip() for line in (ROOT / 'requirements-runtime.txt').read_text(encoding='utf-8').splitlines()]
    queue = [(Requirement(line), '') for line in lines if line]
    found: dict[str, metadata.Distribution] = {}
    seen: set[tuple[str, str]] = set()
    while queue:
        requirement, _ = queue.pop()
        name = normal(requirement.name)
        for extra in {'', *requirement.extras}:
            if name in NOT_AT_RUN_TIME or (name, extra) in seen:
                continue
            seen.add((name, extra))
            found[name] = metadata.distribution(requirement.name)
            for text in found[name].requires or []:
                child = Requirement(text)
                if child.marker is None or child.marker.evaluate({'extra': extra}):
                    queue.append((child, extra))
    return found


def copy_python() -> None:
    home, target = Path(sys.base_prefix), APP / 'runtime' / 'python'
    target.mkdir(parents=True)
    for item in home.iterdir():
        if item.is_file() and item.suffix.lower() in {'.exe', '.dll', '.txt'}:
            shutil.copy2(item, target / item.name)
    shutil.copytree(home / 'DLLs', target / 'DLLs')
    shutil.copytree(home / 'Lib', target / 'Lib', ignore=lambda folder, names: [n for n in names if n in PYTHON_LEFT_OUT])
    site = target / 'Lib' / 'site-packages'
    installed = Path(metadata.distribution('fastapi').locate_file('')).resolve()
    for name, package in sorted(runtime_packages().items()):
        for entry in package.files or []:
            source = Path(package.locate_file(entry)).resolve()
            if installed not in source.parents or source.suffix in {'.pyc', '.whl'} or not source.is_file():
                continue  # command-line programs live outside site-packages and are not needed
            relative = source.relative_to(installed)
            if 'tests' in relative.parts[1:-1] and name in {'pandas', 'scipy', 'scikit-learn', 'numpy'}:
                continue
            (site / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, site / relative)


def copy_project() -> None:
    listed = subprocess.run(['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard', '--', *TRACKED],
                            cwd=ROOT, capture_output=True, check=True).stdout.decode('utf-8').split('\0')
    for name in filter(None, listed):
        if name in LEFT_OUT:
            continue
        (APP / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, APP / name)
    shutil.copytree(ROOT / 'etis-frontend' / 'dist', APP / 'etis-frontend' / 'dist')
    node = shutil.which('node')
    if not node:
        raise SystemExit('Node.js was not found.')
    (APP / 'runtime' / 'node').mkdir(parents=True)
    shutil.copy2(node, APP / 'runtime' / 'node' / 'node.exe')
    for name in ('LICENSE', 'LICENSE.txt'):
        if (Path(node).parent / name).is_file():
            shutil.copy2(Path(node).parent / name, APP / 'runtime' / 'node' / name)
    shutil.copy2(ROOT / 'desktop' / 'THIRD-PARTY.txt', APP / 'THIRD-PARTY.txt')


def compile_program(target: Path, source: str, *options: str) -> None:
    result = subprocess.run([str(CSC), '/nologo', '/target:winexe', '/platform:x64', '/optimize+', '/codepage:65001', f'/out:{target}',
                             f'/win32icon:{OUT / "etis.ico"}', '/reference:' + ','.join(REFERENCES), *options, str(ROOT / 'desktop' / source)],
                            capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(result.stdout + result.stderr)


def main() -> None:
    if sys.platform != 'win32' or not CSC.is_file():
        raise SystemExit('Build this on Windows 10 or 11.')
    if not (ROOT / 'etis-frontend' / 'dist' / 'index.html').is_file():
        raise SystemExit('Run `npm run build` in etis-frontend first.')
    if APP.exists():
        shutil.rmtree(APP)
    APP.mkdir(parents=True)
    from PIL import Image
    Image.open(ROOT / 'etis-frontend' / 'public' / 'icon-512.png').save(OUT / 'etis.ico', sizes=[(16, 16), (32, 32), (48, 48), (256, 256)])
    copy_python()
    copy_project()
    compile_program(APP / 'ETIS.exe', 'Launcher.cs')
    compile_program(APP / 'Uninstall.exe', 'Setup.cs', '/define:UNINSTALL')
    forbidden = [p for p in APP.rglob('*') if p.name == '.env' or p.suffix in {'.db', '.sqlite', '.sqlite3', '.log', '.pfx'}
                 or p.relative_to(APP).as_posix().startswith(('var/', 'data/external/', 'data/raw/', 'data/processed/'))]
    if forbidden:
        raise SystemExit(f'Private or unlicensed files must not be packaged: {forbidden[:3]}')
    payload, setup = OUT / 'payload.zip', OUT / 'ETIS-Setup.exe'
    with zipfile.ZipFile(payload, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for path in sorted(APP.rglob('*')):
            if path.is_file():
                archive.write(path, path.relative_to(APP).as_posix())
    compile_program(setup, 'Setup.cs', f'/resource:{payload},payload.zip')
    payload.unlink()
    size = sum(p.stat().st_size for p in APP.rglob('*') if p.is_file())
    digest = hashlib.sha256(setup.read_bytes()).hexdigest()
    (OUT / 'ETIS-Setup.exe.sha256').write_text(f'{digest}  ETIS-Setup.exe\n', encoding='utf-8')
    print(f'{setup} {setup.stat().st_size / 1e6:.0f} MB, installs {size / 1e6:.0f} MB\nSHA-256 {digest}')


if __name__ == '__main__':
    main()
