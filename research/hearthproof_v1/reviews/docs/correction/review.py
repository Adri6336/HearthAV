#!/usr/bin/env python3
"""Compare warm contract validation to the real checker on inert local fixtures."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve()
INPUT = HERE.with_name("cases.json").read_bytes()
CASES = json.loads(INPUT)
ROOT = Path.cwd()
PRODUCT = ROOT / "HearthAV"
CONTRACTS = PRODUCT / "contracts"
TOOL = PRODUCT / "tools/hearth_contracts.py"
CACHE = ROOT / "cache.json"
IPC = CONTRACTS / "ipc_protocols.json"
FFI = CONTRACTS / "native_ffi.json"
GATE = PRODUCT / "core/bins/hearthd/src/gate.rs"
GENERATED = PRODUCT / "core/crates/hearth-abi/src/contracts.rs"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def stage(rev, folder):
    git = ["git", "--no-replace-objects"]
    tools = "HearthAV/tools/"
    names = subprocess.check_output(git + ["ls-tree", "-r", "--name-only", rev, "--",
                                           tools + "arch"]).decode().splitlines()
    paths = [p for p in names if p.endswith(".py")]
    paths.extend(tools + p + ".py" for p in ("python_graph", "shipments", "gen_docs", "hearth_contracts"))
    requests = "".join(f"{rev}:{p}\n" for p in paths).encode()
    stream = io.BytesIO(subprocess.check_output(git + ["cat-file", "--batch"], input=requests))
    hashes = {}
    for path in paths:
        _, kind, size = stream.readline().split()
        assert kind == b"blob"
        data = stream.read(int(size))
        assert len(data) == int(size) and stream.read(1) == b"\n"
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        hashes[path] = sha(data)
    assert not stream.read()
    return hashes


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())


def fixture():
    fruit, herb, rules, prefs, binding = CASES["edits"]
    enums = {}
    for name, label, wire, path in (("Fruit", "Pear", "pear", fruit), ("Herb", "Mint", "mint", herb)):
        write(ROOT / path, f"pub enum {name} {{ {label} = 1 }}\n" +
              f'impl {name} {{ fn as_str(self) -> &\'static str {{ match self {{ Self::{label} => "{wire}" }} }} }}\n')
        enums[name] = {"rust_source": path, "python_source": rules, "python_constant": name.upper(),
                       "variants": [{"rust": label, "value": 1, "wire": wire}]}
    write(ROOT / rules, 'FRUIT = ["pear"]\nHERB = ["mint"]\nKEY = "leaf"\n')
    write(ROOT / prefs, 'DEFAULTS = {"crop": 0}\nCHOICES = {}\n')
    write(ROOT / binding, 'SIZE = "<I"\n')
    write(GATE, "// garden\n")
    write(GATE.with_name("defenses.rs"), "// garden\n")
    write(GATE.with_name("wall.rs"), "struct WallCueFrame { leaf: u32 }\n")
    protocols = {"alerts-v3": {"python_source": rules, "defense_report_keys": [], "notices_keys": [],
                               "wall_required_keys": [], "gate_required_keys": []},
                 "wall-cues": {"python_source": rules, "frame_keys": ["leaf"], "accepted_kinds": []}}
    write(IPC, json.dumps({"enums": enums, "protocols": protocols, "preferences_store": {
        "source": prefs, "default_keys": ["crop"], "choice_keys": {}}}))
    write(FFI, json.dumps({"structs": [{"name": "tree", "fields": [{"name": "size", "type": "u32"}],
        "expected_size": 4, "py_struct_binding": {"module": binding, "format_const": "SIZE", "required_guard": False}}]}))
    write(CONTRACTS / "bpf_abi.json", '{"structs":[]}')
    hc.generate_all(ROOT)
    return {path: ROOT / path for path in CASES["edits"]}


def move(paths):
    for name, path in paths.items():
        dest = ROOT / CASES["move"] / path.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        path.rename(dest)
        for spec in (IPC, FFI):
            write(spec, spec.read_text().replace(name, dest.relative_to(ROOT).as_posix()))
        paths[name] = dest
    hc.generate_all(ROOT)


def normalized(errors):
    return [message.replace(str(ROOT) + "/", "") for message in errors]


def fresh():
    return gen_docs.cache_store.CacheStore(CACHE, gen_docs.ANALYZER_VERSION)


def check():
    cache = fresh()
    assert cache.entries["md:sentinel"]["data"] == ["orchard"] and not cache.dropped
    with patch.object(shutil, "which", return_value=None), patch.object(hc, "check_all", wraps=hc.check_all) as wrapped:
        try:
            result = {"errors": normalized(gen_docs._check_contracts_cached(cache))}
        except (OSError, ValueError, TypeError) as exc:
            result = {"exception": type(exc).__name__}
        result["calls"] = wrapped.call_count
    result["hits"] = cache.hits
    if result.get("errors") != []:
        assert not cache.dirty
    cache.save()
    return result


def expect_clean(calls):
    result = check()
    assert result == {"errors": [], "calls": calls, "hits": 1 - calls}, result
    return result


def direct():
    try:
        hc.check_all(ROOT, verify_c=False)
    except hc.ContractError as exc:
        return normalized([str(exc)])
    return []


def edits(paths, moved, after):
    assert not direct()
    rows = {}
    for name, path in paths.items():
        old, new, expected = CASES["edits"][name]
        raw = path.read_bytes()
        st = path.stat()
        changed = raw.replace(old.encode(), new.encode(), 1)
        assert len(raw) == len(changed) and raw != changed
        path.write_bytes(changed)
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
        assert path.stat().st_mtime_ns == st.st_mtime_ns and path.stat().st_size == st.st_size
        cold = direct()
        assert len(cold) == 1 and expected in cold[0], cold
        warm = check()
        assert warm == check()
        if after:
            assert warm == {"errors": cold, "calls": 1, "hits": 0}, warm
        rows[path.relative_to(ROOT).as_posix()] = row = {"direct": cold, "warm_twice": warm, "sha256": sha(changed)}
        path.write_bytes(raw)
        if moved:
            path.unlink()
            missing = check()
            if after:
                assert "Missing contract source" in str(missing.get("errors")) and not missing["hits"], missing
            row["missing"] = missing
            path.write_bytes(raw)
        expect_clean(0)
    return rows


def failures(after):
    rows = {}
    inputs = (TOOL, CONTRACTS, IPC, FFI, GENERATED, GATE, IPC, FFI, IPC)
    for name, path in zip(CASES["failures"], inputs, strict=True):
        holder = ROOT / "held"
        path.rename(holder)
        if name == "invalid IPC reference":
            spec = json.loads(holder.read_bytes())
            spec["preferences_store"]["source"] = None
            write(path, json.dumps(spec))
        elif name == "invalid FFI reference":
            spec = json.loads(holder.read_bytes())
            spec["structs"][0]["py_struct_binding"]["module"] = "orchard/binding.py"
            write(path, json.dumps(spec))
        elif name == "malformed IPC JSON":
            write(path, '{"enums":')
        result = check()
        rows[name] = result
        if after:
            assert (result.get("errors") or result.get("exception")) and not result["hits"], result
            if result.get("exception"):
                assert name == "missing literal gate.rs" and result["exception"] == "FileNotFoundError", result
            if name.startswith("invalid"):
                assert "Invalid contract source path" in str(result["errors"]), result
        holder.rename(path)
        expect_clean(0)
    return rows


def worker(after):
    paths = fixture()
    initial = {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in sorted(PRODUCT.rglob("*"))
               if p.is_file() and "tools" not in p.parts}
    baseline = ROOT.parent / "seed.json"
    if after:
        CACHE.write_bytes(baseline.read_bytes())
    else:
        cache = fresh()
        cache.put("md:sentinel", 1, sha(b"x"), ["orchard"])
        cache.save()
    first = expect_clean(1)
    key = fresh().entries["contracts:check_all"]
    if not after:
        baseline.write_bytes(CACHE.read_bytes())
    repeat = expect_clean(0)
    original = edits(paths, False, after)
    move(paths)
    new_key = expect_clean(1)
    repeat_moved = expect_clean(0)
    moved = edits(paths, True, after)
    negative = failures(after)
    expect_clean(0)
    return {"fixture": initial, "first": first, "contract_key": key, "repeat": repeat,
            "original": original, "after_move": new_key, "repeat_after_move": repeat_moved,
            "moved": moved, "failures": negative, "retained_entry": fresh().entries["md:sentinel"]}


def compare():
    records = {}
    with tempfile.TemporaryDirectory() as temp:
        for side in ("before", "after"):
            folder = Path(temp) / side
            hashes = stage(CASES[side], folder)
            raw = subprocess.check_output([sys.executable, "-IBS", str(HERE), side], cwd=folder,
                                          env={**os.environ, "REVIEW_WORKDIR": str(folder.resolve())})
            records[side] = {**json.loads(raw), "commit": CASES[side], "tools": hashes}
    before, after = records.values()
    assert before["fixture"] == after["fixture"]
    assert before["contract_key"]["sha256"] != after["contract_key"]["sha256"]
    for phase in ("original", "moved"):
        for path, row in after[phase].items():
            prior = before[phase][path]
            assert prior["direct"] == row["direct"] and prior["sha256"] == row["sha256"]
    return {"cases_sha256": sha(INPUT), "review_sha256": sha(HERE.read_bytes()), **records}


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(json.dumps(compare(), sort_keys=True, indent=2))
    else:
        assert sys.argv[1] in ("before", "after") and os.environ.get("REVIEW_WORKDIR") == str(ROOT)
        sys.path.insert(0, str(TOOL.parent))
        import gen_docs
        import hearth_contracts as hc
        print(json.dumps(worker(sys.argv[1] == "after")))
