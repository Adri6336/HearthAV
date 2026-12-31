# Law 5 inventory addendum · 2026-12-31 UTC

**No discrepancies.** The unchanged worker and 16 frozen file bodies at
`66a5c76e5af889e8c03c88b2c92c947e5c12f30b` reproduced the complete saved
result for `341baea93e7ba61e78e5afd62b03e93d4d65b911`. All six states
agreed across cache modes. Source counts remained 7, 7, 9, 9, 9 and 7.
All four service links, four ownership diagnostics and five subsequent
cache-hit states matched. The canonical result SHA-256 is
`3ceca92c477f5a0d07ce77f235000855c4b88f6041bc7efbc734941d0f20f1b1`.

This checks public inventory outputs only. The frozen worker bypasses
the unit, audit-symbol and IPC cache pruning paths. It provides no direct
evidence about retention or performance.

Run from the repository root and substitute the path to the inventory
worker. Git resolves archive paths from the current directory. The same
root requirement applies to the original worker’s `--verify` command.

```sh
python3 -IBS - path/to/inventory/replay.py <<'PY'
import json, runpy, sys
from pathlib import Path
worker = Path(sys.argv[1]).resolve()
api = runpy.run_path(str(worker))
saved = json.loads(worker.with_name("results.json").read_bytes())["runs"]
new = api["snapshot"]("66a5c76e5af889e8c03c88b2c92c947e5c12f30b")
assert new == saved["341baea93e7ba61e78e5afd62b03e93d4d65b911"] and not new["failures"]
print(api["digest"](new))
PY
```
