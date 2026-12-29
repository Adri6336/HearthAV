#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Zero-drift launcher delegating directly to HearthAV/tools/hearthaudit.py."""
from __future__ import annotations

from pathlib import Path
import sys
from typing import Sequence

_REPO_ROOT = Path(__file__).resolve().parents[2]
_TOOLS_DIR = _REPO_ROOT / "HearthAV" / "tools"
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

import hearthaudit  # noqa: E402


def main(argv: Sequence[str] | None = None) -> int:
    """Invoke canonical HearthAudit v1 CLI without copying audit_lab."""
    return hearthaudit.main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
