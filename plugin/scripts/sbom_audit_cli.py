#!/usr/bin/env python3
"""Launcher so the plugin can run the package without installing it."""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Plugin checkout: the package sits next to this file. Installed wheel: this file is the bundled copy in
# <site-packages>/sbomaudit/_plugin/scripts/, so the package's parent is three levels up.
sys.path.insert(0, str(HERE if (HERE / "sbomaudit").is_dir() else HERE.parents[2]))

from sbomaudit.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
