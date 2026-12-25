# SPDX-License-Identifier: GPL-2.0-only
"""HearthAV test suite package; bootstraps checkout import paths for unittest discovery."""
from pathlib import Path
import sys

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import _paths  # noqa: F401
