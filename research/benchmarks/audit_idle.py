#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-2.0-only
"""Check two trusted portable builds using fabricated mappings and monitor state.

Run with a serial reference and the experimental combined parser and status
writer. This test reads no process maps and starts no monitoring services.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import stat
from statistics import median
import sys
import tempfile
import time
from unittest.mock import patch


def require(test):
    if not test:
        raise RuntimeError("Unexpected observation in synthetic replay")


def load(path):
    spec = importlib.util.spec_from_file_location("trial_" + path.stem, path)
    result = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = result
    spec.loader.exec_module(result)
    return result


def compare(ref, trial, samples):
    timings = []
    for method in [ref, trial, trial, ref] * 3:
        then = time.process_time()
        for entry in samples:
            method(entry)
        timings.append(round(1000 * (time.process_time() - then), 3))
    return dict(per_run=len(samples), process_ms=timings, abba_reference_ms=median(timings[::4]+timings[3::4]),
                abba_candidate_ms=median(timings[1::4]+timings[2::4]))


def mappings(old, new):
    exe = "/usr/bin/test-sample"
    # A literal for a path comparison only. A random temporary directory's
    # length would change some seeded truncations and the resulting digest.
    old.HOME = new.HOME = Path("/home/fixture")

    def reference(raw):
        hits = old.mapping_rules(raw, exe)
        fields = (line.split(None, 5) for line in raw.splitlines() if b"x" in line[:48])
        code = [f for f in fields if len(f) >= 5 and b"x" in f[1]]
        return sorted(hits), len(code), any(b"w" in f[1] for f in code), any(len(f) == 5 for f in code)

    def candidate(raw):
        areas = new.ExecutableAreas(raw)
        return sorted(new.mapping_rules(areas, exe)), areas.count, areas.wx, areas.anonymous

    rng = random.Random(20261220)
    prefix = (b"7f001010-7f002020", b"b"*50, b"80", b"1234")
    names = [b"", b" [heap]", b" /usr/bin/test-sample", b" /usr/lib/libm.so", b" /usr/lib/example.so",
             b" /var/tmp/data", b" /memfd:control", b" " + bytes(old.HOME) + b"/documents (deleted)",
             b" /var/tmp/test-\xff"]
    stream, examples = [], []
    for i in range(2048):
        lines = []
        for _ in range(rng.randrange(97)):
            fields = [rng.choice(prefix), rng.choice([b"r--p", b"r-xp", b"rwxp", b"rw-p", b"---p", b"x"]),
                      b"00000000", b"08:01", rng.choice([b"0", b"9", b"2234"])]
            line = b" ".join(fields) + rng.choice(names)
            if rng.random() < .2:
                line = line[:rng.randrange(len(line)+1)]
            lines.append(line)
        raw = b"\n".join(lines) + b"\n"
        before = reference(raw)
        require(before == candidate(raw))
        stream.append(before)
        if i % 8 == 0:
            examples.append(raw)
    return dict(cases=len(stream), seed=20261220, digest=hashlib.sha256(json.dumps(stream).encode()).hexdigest(),
                **compare(reference, candidate, examples*8))


def state(old, new, work):
    old.STATE = new.STATE = work
    name = "status.json"
    status = work / name
    sample = dict(engine="sample", phase="Monitoring", records=[
        dict(size=i, active=bool(i % 2), timestamp=i / 7, title="Entrée", detail=None) for i in range(44)])
    example = dict(sample, text=["", "ñ", "⚠️", "\udcff", "漢字", "a\0b"], signed=-(2**63))
    outcomes = []
    for fixture in [{}, example, sample, dict(example, entries=[example]*64)]:
        expected = json.dumps(fixture, ensure_ascii=True).encode()
        for writer in (old, new):
            writer.save(name, fixture)
            require(status.read_bytes() == expected and json.loads(expected) == fixture)
            require(stat.S_IMODE(status.stat().st_mode) == 0o600)
        outcomes.append(len(expected))
    for writer, encoder in ((old, "dump"), (new, "dumps")):
        try:
            writer.save(name, dict(bad=object()))
        except TypeError:
            require(list(work.iterdir()) == [status] and status.read_bytes() == expected)
        else:
            raise RuntimeError("Invalid object accepted")

        def change(*args, **kwargs):
            original, = set(work.iterdir()) - {status}
            replacement = work / "other"
            replacement.write_bytes(b"separate")
            replacement.replace(original)
            raise OSError("changed")

        with patch.object(json, encoder, side_effect=change):
            try:
                writer.save(name, {})
            except OSError as exc:
                require(str(exc) == "changed")
            else:
                raise RuntimeError("Expected an interrupted write")
        survivor, = set(work.iterdir()) - {status}
        require(survivor.read_bytes() == b"separate" and status.read_bytes() == expected)
        survivor.unlink()
    return dict(equivalent_bytes=outcomes, interrupted_writes=4,
                **compare(lambda o: old.save(name, o), lambda o: new.save(name, o), [sample]*256))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        os.environ["HOME"] = tmp
        sys.path.insert(0, str(args.reference.resolve(strict=True)))
        import behavior
        import events
        require(behavior.HOME == Path(tmp))
        evidence = mappings(behavior, load(args.candidate / "behavior.py"))
        results = state(events, load(args.candidate / "events.py"), Path(tmp))
        print(json.dumps(dict(mappings=evidence, state=results), sort_keys=True))


if __name__ == "__main__":
    main()
