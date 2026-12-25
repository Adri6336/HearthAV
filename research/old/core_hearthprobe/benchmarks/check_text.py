#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Compare trusted builds of the two text scorers on inert words and dpkg data.

Use Python -IB and pass two trusted HearthAV source directories. Reads the same
installed packages as audit_controls.py. Never imports or executes sample data.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import sys
import tempfile


def load(root, name):
    spec = importlib.util.spec_from_file_location(name, root / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(cond, kind):
    if not cond:
        raise ValueError(kind)


def rules(acg, ml):
    patterns = {k: r for k, _, r in acg._DECODE_PATTERNS + acg._STRONG_EXEC_PATTERNS}
    patterns.update(walk=acg._FS_WALK_RE, reflect=ml._RE_REFLECTION_SINK,
                    dynamic=ml._RE_DYN_EXEC_SINK, read=ml._RE_RW_WALK)
    return patterns


def matched(match):
    if match is None:
        return None
    return match.span(), match.group(), match.groups()


def compare_patterns(before, after, ml):
    rng = random.Random(20261220)
    count = Counter()
    for label, candidate in after.items():
        if not hasattr(candidate, "_words"):
            continue
        count["variants"] += 1
        for word in candidate._words:
            for left in ("", " ", "è", "κ", "/", "⛄", "a", "_", "!"):
                for right in ("", " ", "(", " ()", " x", "  (", "\t", "①", "\n"):
                    pad = rng.choice(("x", " ", "&", "é", "🐦")) * rng.choice((0, 1023, 1024, 2560))
                    token = left + word + right
                    for text in (token + pad, pad + token, token * 20 + pad, (pad + token) * 2):
                        old = matched(before[label].search(text))
                        new = matched(candidate.search(text))
                        check(old == new, label + " search")
                        count["positive" if old else "negative"] += 1
    check(count["variants"] == 15, "pattern selection")
    for _ in range(5000):
        data = rng.randbytes(rng.randint(0, 2500))[:2048]
        expected = sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13))
        check(expected == len(data) - len(data.translate(None, ml._ASCII_TEXT)), "text ratio")
        count["text_ratios"] += 1
    return dict(seed=20261220, **count)


def compare_packages(old, new):
    import scanner
    controls = load(Path(__file__).resolve().parent, "audit_controls")
    corpus = hashlib.sha256()
    checks = Counter()
    for block in controls.blocks(scanner, 300, 3):
        for group, path, stamp, sha in block:
            with scanner.regular(path) as fd:
                st = os.fstat(fd)
                check(scanner.stamp(st) == stamp, "input drift")
                data = os.pread(fd, st.st_size, 0)
                check(hashlib.sha256(data).digest() == sha, "input digest")
            corpus.update(sha)
            sample = data[:131072]
            # Exercise just the two text scorers. Keep the compressed packages
            # as raw bytes, as this check does not measure archive inspection.
            def scores(a, m):
                return (a.analyze_script_acg(path, [("raw", sample)], len(data)),
                        m.score_unknown_script_obfuscation(path, sample))
            check(scores(*old) == scores(*new), "different text assessment")
            checks[group] += 1
    return dict(counts=checks, ordered_contents_sha256=corpus.hexdigest())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("original", type=Path)
    p.add_argument("candidate", type=Path)
    a = p.parse_args()
    roots = a.original.resolve(), a.candidate.resolve()
    modules = ("hearthprobe_acg", "hearthprobe_ml")
    with tempfile.TemporaryDirectory() as home:
        os.environ["HOME"] = home
        os.chdir(home)
        sys.path.insert(0, str(roots[1]))
        original, candidate = [tuple(load(r, n) for n in modules) for r in roots]
        result = dict(modules=[{m: hashlib.sha256((r / (m + ".py")).read_bytes()).hexdigest()
                                for m in modules} for r in roots],
                      patterns=compare_patterns(rules(*original), rules(*candidate), candidate[1]),
                      packages=compare_packages(original, candidate))
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
