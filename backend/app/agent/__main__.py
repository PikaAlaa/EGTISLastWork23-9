"""`python -m app.agent <command>` (run from the backend folder, or with PYTHONPATH set to it)."""
import sys

from app.agent.cli import main

if __name__ == '__main__':
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding='utf-8', errors='replace')   # the notice is Arabic as well as English
        except (AttributeError, OSError):
            pass
    sys.exit(main())