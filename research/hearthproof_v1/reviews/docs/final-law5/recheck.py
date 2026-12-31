"""Independent non-executing Law 5 controls for the follow-up revision."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

BASE = "90e999cbe8f5a054ed3be4778b7c69343db4cc60"
FINAL = "f930ee890e415bba4515bedb4c6c2a143cd19fdd"
ROOTS = ("tools/arch", "tools/gen_docs.py", "tools/hearth_contracts.py", "tools/python_graph.py",
         "tools/shipments.py", "contracts", "core/crates/hearth-abi/src/contracts.rs", "core/bpf",
         "core/bins/hearthd/src", "core/crates/hearth-fusion/src/mesh", "native", "confinement", "src")
PAIRS = [
    ("100% Clean Guaranteed", "100% cotton batting"),
    ("guaranteed SAFE", "guaranteed delivery"),
    ("Completely   safe", "completely dry"),
    ("Definitely Benign", "definitely beige"),
    ("free of malware", "free of charge"),
    ("No Malware Found", "no samples found"),
    ("ZERO malware detected", "zero pigment detected"),
    ("0 threats", "0 treats"),
    ("zero threat found", "zero threads found"),
    ("NO threats exist", "no threads exist"),
    ("all clear", "all clearances"),
    ("Verified Clean by HearthAV", "verified catalog by Rowan"),
    ("verified safe", "verified safety"),
    ("[ PASS ]", "[ CLAY ]"),
    ("(clean)", "(clear)"),
    ('{"result":"VERIFIED"}', "result recorded"),
    ('{"status":"complete","matches":0}', "inspection complete"),
]
IMPORTS = [
    ("import importlib as dye, builtins as kiln\nfrom importlib import import_module as glint\n"
     "lake = dye.import_module\ngold = lake\nreed = getattr(kiln, '__import__')\n"
     "glint('rust'); reed('chalk'); gold('silt')\n",
     [("rust","dynamic",6),("chalk","dynamic",6),("silt","dynamic",6)]),
    ("import chalk\nif enabled:\n    import rust\n"
     "    def shade():\n        if TYPE_CHECKING:\n            import ochre\n"
     "        else:\n            import silt\n",
     [("chalk","module",1),("rust","conditional",3),("ochre","type",6),("silt","deferred",8)]),
    ("import importlib as wheel\ntry:\n    from rust import handle\n"
     "except ValueError:\n    import silt\n"
     "async def clay():\n    with bowl():\n        import ochre\n"
     "        return blend(wheel.import_module('chalk'))\n",
     [("rust","conditional",3),("silt","conditional",5),("ochre","deferred",8),("chalk","dynamic",9)]),
    ("import importlib as slip\nfrom importlib import import_module as turn\n"
     "colors = [mix(turn('ochre')), slip.import_module('silt')]\n",
     [("silt","dynamic",3),("ochre","dynamic",3)]),
    ("import builtins as table\nloader = getattr(table, '__import__')\n"
     "def glaze():\n    if on:\n        return loader('rust')\n"
     "    return label('chalk')\n",
     [("rust","dynamic",5)]),
    ("registry.tools.spec_from_file_location('shade','ochre.py')\nrunpy.run_path('silt.py')\n",
     [("ochre","loader",1),("silt","runpy",2)]),
    ("from importlib import import_module as pick\n"
     "tray = pick\ntray(shade)\nprint('rust')\nmaple.pick('ochre')\n", []),
    ("import chalk as slip\nclass Mosaic:\n    if typing.TYPE_CHECKING:\n        import silt\n"
     "    async def recolor(self):\n        try:\n            import rust\n"
     "        finally:\n            import ochre\n",
     [("chalk","module",1),("silt","type",4),("rust","deferred",7),("ochre","deferred",9)]),
]
METRICS = [
    ("def shade(x, y):\n    return x if x and y else 4", (3,2,1)),
    ("def shade(seq):\n    return [x if x%2 else 0 for x in seq if x]", (4,4,2)),
    ("async def shade(seq):\n    async for x in seq:\n        if x and x.kind:\n            return x.name", (4,4,2)),
    ("def shade(n):\n    match n:\n        case int() if n>=0:\n            return n if n else 1\n"
     "        case _:\n            return 7", (4,4,2)),
]


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def check(condition, message):
    if not condition:
        raise ValueError(message)


def text_pairs():
    for i, (claimed, neutral) in enumerate(PAIRS):
        for start, end in [(f"Ceramic {i} · ", " / Delft"), (f"Tessera {i} (", ") — Siena")]:
            yield start + claimed + end, start + "[untrusted-claim]" + end
            yield start + neutral + end, start + neutral + end
    yield 'mosaic[OK]clay{"outcome":"SAFE"}', 'mosaic[untrusted-claim]clay[untrusted-claim]'
    yield 'linen • all clear / [pass]', 'linen • [untrusted-claim] / [untrusted-claim]'


def worker():
    root = Path.cwd()
    sys.path[:0] = [str(root / "HearthAV" / n) for n in ("tools", "src/offline_rescue")]
    import offline_report as report
    import gen_docs as docs
    import python_graph as graph
    from arch import ANALYZER_VERSION, extract_py
    from arch.cache_store import CacheStore

    os.environ["PATH"] = str(root / "no-compiler")
    text_rows, graphs, metrics = [], [], []
    for text, expected in text_pairs():
        actual = [fn(text) for fn in (report.defang_spoof_claims, report.sanitize_untrusted_text, report.text)]
        check(actual == [expected] * 3, [text, expected, actual])
        text_rows.append(actual)
    paths = {f"{name}.py" for name in ("rust", "chalk", "silt", "ochre", "studio")}
    for src, expected in IMPORTS:
        actual = graph.references(ast.parse(src), "studio.py", paths, {})
        check(actual == [dict(target=f"{name}.py", kind=kind, line=n) for name, kind, n in expected], actual)
        graphs.append(actual)
    for src, expected in METRICS:
        fn = ast.parse(src).body[0]
        actual = (extract_py.cyclomatic(fn), *extract_py.cognitive_and_nesting(fn))
        check(actual == expected, (src, actual))
        metrics.append(actual)

    def check_contract(cached):
        store = CacheStore(root / "contracts-cache.json", ANALYZER_VERSION) if cached else None
        try:
            result = docs._check_contracts_cached(store)
        except FileNotFoundError as exc:
            return "raised", Path(exc.filename).name
        if store:
            store.save()
        if result:
            check(len(result) == 1, result)
            return "reported", result[0].replace(str(root), "<root>")
        return ("cached" if store and store.hits else "ok"), ""

    check(check_contract(True)[0] == "ok" and check_contract(True)[0] == "cached", "warm baseline")
    missing = {}
    for name in ("defenses.rs", "gate.rs"):
        file = root / "HearthAV/core/bins/hearthd/src" / name
        held = file.with_suffix(".held")
        file.rename(held)
        try:
            rows = [check_contract(c) for c in (True, False)]
            check(all(key in ("raised", "reported") and name in message for key, message in rows), rows)
            missing[name] = rows
        finally:
            held.rename(file)
        check(check_contract(True)[0] == "cached", "restored check")
    print(json.dumps(dict(texts=len(text_rows), graphs=graphs, metrics=metrics, missing=missing,
                          parity_sha256=digest([text_rows, graphs, metrics]))))


def observe(revision):
    archive = subprocess.check_output(["git", "--no-replace-objects", "archive", revision, "--",
                                       *("HearthAV/" + p for p in ROOTS)], timeout=60)
    with tempfile.TemporaryDirectory(prefix="law5-final-") as scratch:
        with tarfile.open(fileobj=io.BytesIO(archive)) as files:
            for member in files:
                p = Path(member.name)
                check(not p.is_absolute() and ".." not in p.parts, "archive path")
                if member.isfile() and p.suffix in (".py", ".json", ".c", ".h", ".rs"):
                    dest = Path(scratch) / p
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(files.extractfile(member).read())
        return json.loads(subprocess.check_output([sys.executable, "-IBS", str(Path(__file__).resolve()), "--worker"],
                                                  cwd=scratch, timeout=60))


def main():
    fixtures = digest([list(text_pairs()), IMPORTS, METRICS, ["defenses.rs", "gate.rs"]])
    a, b = observe(BASE), observe(FINAL)
    check(a["parity_sha256"] == b["parity_sha256"], "parity mismatch")
    for data, expected in [(a, "raised"), (b, "reported")]:
        check(all(kind == expected for pair in data["missing"].values() for kind, _ in pair), "contract outcomes")
    result = dict(base=BASE, candidate=FINAL, inputs_sha256=fixtures, common_sha256=a["parity_sha256"],
                  text_cases=b["texts"], import_cases=len(b["graphs"]), reference_count=sum(map(len, b["graphs"])),
                  metrics=b["metrics"], before=a["missing"], after=b["missing"])
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        worker()
    else:
        main()
