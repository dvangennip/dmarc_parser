"""Entry point.

Works as ``python -m mockgen ...`` (from ``tools/``, or anywhere with ``tools`` on
``PYTHONPATH``) and as ``python tools/mockgen ...`` from the repository root.
"""

import sys
from pathlib import Path

if not __package__:  # executed as a script: python tools/mockgen
    here = Path(__file__).resolve().parent
    if sys.path and Path(sys.path[0]).resolve() == here:
        sys.path.pop(0)  # keep our modules (emails, render, ...) off the top-level namespace
    sys.path.insert(0, str(here.parent))
    src = here.parents[1] / "src"
    if src.is_dir() and str(src) not in sys.path:
        sys.path.append(str(src))
    from mockgen.cli import main
else:
    from .cli import main

if __name__ == "__main__":
    sys.exit(main())
