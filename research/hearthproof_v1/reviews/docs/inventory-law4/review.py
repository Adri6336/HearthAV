#!/usr/bin/env python3
"""Replay a miniature source inventory in isolated exports of two documentation tool revisions."""
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve()
INPUT = HERE.with_name("cases.json").read_bytes()
CASES = json.loads(INPUT)
REPO = Path.cwd() / "fixture"
ROOT = REPO / "HearthAV"
CACHE = REPO / "cache.json"
MANIFEST = CASES["manifest"]
SHIP = CASES["shipments"]
ENTRY = "garden/branch/launch"
FIRST = ROOT / "garden/branch/first.py"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def signature(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def stage(rev, directory):
    git = ["git", "--no-replace-objects"]
    src = "HearthAV/tools/"
    files = subprocess.check_output(git + ["ls-tree", "-r", "--name-only", rev, "--", src+"arch"])
    paths = [p for p in files.decode().splitlines() if p.endswith(".py")] + [src+"python_graph.py"]
    requests = "".join(f"{rev}:{path}\n" for path in paths).encode()
    stream = io.BytesIO(subprocess.check_output(git+["cat-file", "--batch"], input=requests))
    hashes = {}
    for path in paths:
        _, kind, size = stream.readline().split()
        data = stream.read(int(size))
        assert kind == b"blob" and len(data) == int(size) and stream.read(1) == b"\n"
        dest = directory / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        hashes[path] = sha(data)
    assert not stream.read()
    return hashes


def put(name, text):
    path = ROOT / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())


def fixture():
    for path in CASES["sources"]:
        put(path, "# garden\n")
    put("guard.py", "SOURCES.update({'usr/lib/systemd/user/a.service':'units/a.service'})\n")
    put(ENTRY, "#!/usr/bin/env python3\n# research_lab/apple.tsv\n")
    put("garden/branch/first.py", "import leaf\n")
    put("garden/branch/pairs.h", '_Static_assert(1, "apple");\n')
    put("garden/test_sample.c", '_Static_assert(1, "test-only");\n')
    put("garden/test_sample.bpf.c", '_Static_assert(1, "bpf-test");\n')
    put("garden/notes", "#!/usr/bin/env sh\n# research_lab/not_a_source\n")
    put("garden/row.sh", "# garden\n")
    put("garden/readme.txt", "research_lab/not_a_source\n")
    put("garden/branch/list.rs", "// research_lab/pear.tsv\n")
    put("units/z.service", "[Service]\nExecStart=/bin/run\t/rescue/leaf /opt/leaf\nExecStartPre=/opt/leaf\n")
    put("units/a.service", "[Service]\nExecStart=/bin/run\nExecStartPre=/bin/run /opt/leaf\n")
    put("units/m.service", "[Service]\nExecStart=/opt/leaflet --source=/opt/leaf leaf\n")
    put("units/n.service", "[Service]\nExecStart=/opt/leaflet.bak leaflet\n")
    for suffix in ("timer", "slice", "target", "socket"):
        put("units/n." + suffix, "[Unit]\nDescription=Garden\n")
    put("units/tree.policy", '<policyconfig><action id="fixture.garden"/></policyconfig>')
    for path in ("core/crates/hearth-ipc/src/lib.rs", "core/bins/hearthd/src/service.rs", "core/bins/hearthd/src/gate.rs"):
        put(path, "// fixture\n")
    for folder in CASES["excluded"]:
        for suffix in ("py", "c", "h", "rs", "sh", "service", "policy"):
            put(f"{folder}/hidden.{suffix}", "research_lab/ignored\n")
        put(folder + "/guide.md", "[one](missing.dat) [two](missing.dat#leaf)\n")
    (ROOT / "garden/link").symlink_to("docs", target_is_directory=True)
    (REPO / "install-hearthav.sh").write_bytes(b"# fixture\n")
    (REPO / "README.md").write_bytes(b"[guard](HearthAV/guard.py)\n")


def adjust(step):
    added = ROOT / CASES["add_at"]
    moved = ROOT / CASES["move_to"]
    if step == "add":
        for name, data in zip(CASES["extra_files"], ("# item", '_Static_assert(1, "added");', "# shell",
                                                     "[Service]\nExecStart=/neutral", "[fruit](tree)"), strict=True):
            put(added / name, data + "\n")
    elif step == "move":
        added.rename(moved)
    elif step == "rewrite":
        stat = FIRST.stat()
        FIRST.write_bytes(b"import twig\n")
        os.utime(FIRST, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        assert (FIRST.stat().st_size, FIRST.stat().st_mtime_ns) == (stat.st_size, stat.st_mtime_ns)
    elif step == "remove":
        for filename in CASES["extra_files"]:
            (moved / filename).unlink()
    return CASES["add_at"] if step == "add" else CASES["move_to"] if step in ("move", "rewrite") else None


def gather(cache):
    with patch.object(os, "walk", wraps=os.walk) as walk:
        trust = extract_trust.extract_trust_boundaries(ROOT, REPO, cache)
        abi = extract_c_bpf.extract_abi_bpf_ipc(ROOT, REPO, cache)
        sources = cached_graph.cached_source_index(ROOT, MANIFEST, SHIP, graph, cache)
        metrics = extract_c_bpf.extract_c_and_bash_metrics(ROOT, REPO, cache)
        research = fitness_gates.audit_research_boundary(MANIFEST, ROOT, REPO, cache)
        assert all(call.args[0] == ROOT for call in walk.call_args_list)
        walks = walk.call_count
        md = fitness_gates.audit_markdown_links(ROOT, REPO, cache)
        assert walk.call_count == walks + 1
    source_map = render_docs.render_subsystem_map({"subsystems":[]}, {}, {}, SHIP,
        {"units":list(reversed(trust["units"]))}, REPO, ROOT / "docs/generated")
    return (trust, abi, sources, metrics, research, md, source_map), walks


def validate(values, cache, step, extra):
    trust, abi, sources, metrics, research, md, rendered = values
    owners = dict(CASES["sources"])
    units = ["units/" + name for name in ("a.service", "m.service", "n.service", "z.service",
                                         "n.socket", "n.slice", "n.target", "n.timer")]
    labels = ["apple", "bpf-test"]
    c_files = ["garden/branch/pairs.h", "garden/test_sample.c", "garden/test_sample.bpf.c"]
    shells = ["garden/notes", "garden/row.sh", "install-hearthav.sh"]
    docs = ["HearthAV/garden/docs/guide.md", "HearthAV/__pycache__/guide.md"]
    missing = [(name, "missing.dat") for name in docs for _ in range(2)]
    if extra:
        owners[extra + "/item.py"] = ["seed" if step == "add" else "garden", "other"]
        units.append(extra + "/item.service")
        labels.append("added")
        c_files.append(extra + "/item.h")
        shells.append(extra + "/item.sh")
        missing.append((f"HearthAV/{extra}/item.md", "tree"))
    assert list(sources) == sorted(owners)
    assert sources == graph.source_index(ROOT, MANIFEST, SHIP)
    assert {k:[v["owner"], v["role"]] for k,v in sources.items()} == owners
    target = "twig" if step in ("rewrite", "remove") else "leaf"
    assert sources["garden/branch/first.py"]["references"] == [
        {"target": f"src/zone/{target}.py", "line":1, "kind":"module"}]
    assert [u["unit"] for u in trust["units"]] == sorted(units)
    assert next(u for u in trust["units"] if u["unit"] == "units/a.service")["identity"] == "(user session)"
    assert [p["id"] for p in trust["polkit"]] == ["fixture.garden"]
    for source, expected in CASES["direct_links_in_reverse_unit_order"].items():
        line, = [line for line in rendered.splitlines() if f"(../../{source})" in line]
        links = ", ".join(f"[`{Path(name).name}`](../../{name})" for name in expected)
        assert line.endswith(" | " + links + " |")
    assert sorted(row["label"] for row in abi["static_asserts"]) == sorted(labels)
    assert sorted(r["file"] for r in metrics["c_files"]) == sorted(c_files)
    assert sorted(r["file"] for r in metrics["sh_files"]) == sorted(shells)
    assert [(r["target"], r["status"]) for r in research[0]] == [
        ("research_lab/apple.tsv", "allowlisted"), ("research_lab/pear.tsv", "unallowlisted")]
    assert len(research[1]) == 1 and "pear.tsv" in research[1][0]
    assert md == (1 + len(missing), sorted(missing))
    groups = {"unit:":units, "py_ref:":owners, "c_met:":c_files,
              "md:":["README.md"] + [m[0] for m in missing],
              "sh_met:":["../" + s if s == "install-hearthav.sh" else s for s in shells],
              "c_abi:":["HearthAV/" + c for c in c_files if c != "garden/test_sample.c"]}
    inactive_units = []
    for prefix, expected in groups.items():
        active = {k[len(prefix):] for k in cache.entries if k.startswith(prefix)}
        if prefix == "unit:":
            assert set(expected).issubset(active)
            inactive_units = sorted(active.difference(expected))
        else:
            assert active == set(expected), (prefix, step, sorted(active.symmetric_difference(expected)))
    if step in ("move","remove"):
        gone = CASES["add_at" if step == "move" else "move_to"]
        assert all(gone not in k for k in cache.entries if not k.startswith("unit:"))
    return {"phase":step, "outputs_sha256":signature(values), "python":len(owners), "units":len(units),
            "extra_folder":extra, "import":target, "inactive_unit_keys":inactive_units, "broken_markdown_links":len(md[1]),
            "hits":cache.hits, "misses":cache.misses}


def inventory(after):
    fixture()
    old_cache = REPO.parent.parent / "baseline.json"
    rows, walks, reused = [], [], None
    for step in CASES["phases"]:
        extra = adjust(step)
        cache = CacheStore(CACHE, ANALYZER_VERSION)
        assert not cache.dropped
        if after:
            assert not cache._source_trees
        enabled, count = gather(cache)
        disabled, disabled_count = gather(CacheStore(None, ANALYZER_VERSION, enabled=False))
        uncached, cold_count = gather(None)
        assert enabled == disabled == uncached
        assert (count, disabled_count, cold_count) == (1 if after else 5, 5, 5)
        walks.append(count)
        if step == "warm":
            assert cache.hits and cache.misses == 0
        row = validate(enabled, cache, step, extra)
        cache.save()
        row["cache_sha256"] = sha(CACHE.read_bytes())
        row["unshared_source_walks"] = {"disabled":disabled_count, "uncached":cold_count}
        assert json.loads(CACHE.read_bytes()).keys() == {"schema_version","analyzer_version","entries"}
        rows.append(row)
        if step == "fill":
            if after:
                seed = CacheStore(old_cache, ANALYZER_VERSION)
                assert gather(seed)[0] == enabled and seed.misses == 0 and not seed.dropped
                reused = seed.hits
            else:
                old_cache.write_bytes(CACHE.read_bytes())
    assert not (ROOT / CASES["move_to"] / "item.py").exists()
    return rows, walks, reused


def ownership_errors():
    errors = {}
    def expect(name, message):
        try:
            cached_graph.cached_source_index(ROOT, MANIFEST, SHIP, graph, CacheStore(CACHE, ANALYZER_VERSION))
        except ValueError as exc:
            assert message in str(exc)
            errors[name] = str(exc)
        else:
            raise AssertionError(name)
    put("gardenish/item.py", "# new\n")
    expect("non_owner_prefix", "Unclassified Python source")
    (ROOT / "gardenish/item.py").unlink()
    put("garden/new", "#!/usr/bin/python3\n")
    expect("unregistered_entrypoint", "Declare Python entrypoint")
    (ROOT / "garden/new").unlink()
    (ROOT / ENTRY).unlink()
    expect("missing_entrypoint", "Missing Python entrypoints")
    return errors


def lifecycle():
    a, b = REPO / "one", REPO / "two"
    for folder, name in ((a,"bud"),(b,"stem")):
        folder.mkdir()
        (folder / name).touch()
    active = CacheStore(CACHE, ANALYZER_VERSION)
    disabled = CacheStore(None, ANALYZER_VERSION)
    with patch.object(os, "walk", wraps=os.walk) as walk:
        one = store.source_directories(a, active)
        assert isinstance(one,tuple) and one == ((a, ("bud",)),)
        two = store.source_directories(b, active)
        assert two == ((b, ("stem",)),)
        assert store.source_directories(a, active) is one and walk.call_count == 2
        assert store.source_directories(a, disabled) == one
        (a / "bud").rename(a / "bloom")
        assert store.source_directories(a, active) is one
        for mode in (disabled, None, CacheStore(CACHE, ANALYZER_VERSION)):
            assert store.source_directories(a, mode) == ((a, ("bloom",)),)
        assert walk.call_count == 6
    return {"isolated_roots":True, "immutable_per_invocation":True, "disabled_cache_fresh":True}


def short_reads(after):
    path = REPO / "fruit.dat"
    data = "芽,plum,orchard\napple,tea\n".encode()
    path.write_bytes(data)
    assert store.read_and_hash(path) == (data,len(data),sha(data))
    assert store._read_bounded_regular(path, len(data)-1) is None
    assert store._read_bounded_regular(path, len(data)) == data
    read = os.read
    rows = []
    for cap in CASES["short_read_caps"]:
        with patch.object(os,"read",new=lambda fd, size: read(fd,min(cap,size))):
            got, size, digest = store.read_and_hash(path)
            expected = data if after else data[:cap]
            assert got == expected and size == len(expected) and digest == sha(expected)
            memo = CacheStore(None, ANALYZER_VERSION)
            assert memo.hash_file(path) == memo.hash_file(path) == (size,digest)
            assert store._read_bounded_regular(path, len(data)) == data
        rows.append({"cap":cap, "bytes":size, "sha256":digest, "complete":got==data})
    return {"input_bytes":len(data),"input_sha256":sha(data),"observed":rows}


def file_types(after):
    work = REPO / "kinds"
    work.mkdir()
    (work / "regular").write_bytes(CACHE.read_bytes())
    (work / "empty").touch()
    (work / "directory").mkdir()
    (work / "symlink").symlink_to("regular")
    (work / "malformed_cache").write_bytes(b'{"entries":')
    fifo = work / "fifo"
    os.mkfifo(fifo)
    # Keep an idle peer only on the baseline to avoid waiting for a writer.
    holder = None if after else os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
    original, reads = os.open, []
    def record(path, flags):
        assert flags & os.O_NOFOLLOW
        if after:
            assert flags & os.O_NONBLOCK
        if path == fifo:
            reads.append(bool(flags & os.O_NONBLOCK))
        return original(path, flags)
    outcomes = {}
    try:
        with patch.object(os, "open", new=record):
            for kind in CASES["input_types"]:
                path = work / kind
                try:
                    raw, size, digest = store.read_and_hash(path)
                except OSError as err:
                    if kind in ("fifo", "directory"):
                        assert "Not a regular file" in str(err)
                        source = "nonregular"
                    else:
                        assert err.errno == {"symlink":errno.ELOOP, "missing":errno.ENOENT}[kind]
                        source = errno.errorcode[err.errno]
                else:
                    assert kind in ("regular", "empty", "malformed_cache")
                    assert raw == path.read_bytes() and (size,digest) == (len(raw),sha(raw))
                    source = "complete"
                cache = CacheStore(path, ANALYZER_VERSION)
                assert cache.dropped == (kind not in ("regular","missing"))
                assert bool(cache.entries) == (kind == "regular")
                outcomes[kind] = {"read":source, "cache_dropped":cache.dropped, "loaded":bool(cache.entries)}
    finally:
        if holder is not None:
            os.close(holder)
    assert reads == [after,after]
    return outcomes, reads


def worker(after):
    rows, walks, reused = inventory(after)
    errors = ownership_errors()
    life = lifecycle() if after else {}
    if after:
        assert sorted([*life,*errors,"prior_cache_reuse"]) == sorted(CASES["additional_checks"])
    kinds, flags = file_types(after)
    return {"same":{"rows":rows,"ownership_errors":errors,"file_types":kinds,"analyzer":ANALYZER_VERSION},
            "details":{"source_walks":walks,"old_cache_hits":reused,"fifo_nonblocking":flags,
                       "lifecycle":life,"short_reads":short_reads(after)}}


def compare():
    by_side, records = {}, {}
    with tempfile.TemporaryDirectory() as tmp:
        for side in ("before","after"):
            directory = Path(tmp) / side
            hashes = stage(CASES[side], directory)
            raw = subprocess.check_output([sys.executable,"-IBS",str(HERE),side,str(directory.resolve())],
                                          cwd=directory)
            d = json.loads(raw)
            by_side[side] = d["same"]
            records[side] = {"commit":CASES[side], "modules":hashes, "shared_sha256":signature(d["same"]),
                             **d["details"]}
    assert by_side["before"] == by_side["after"]
    return {"cases_sha256":sha(INPUT), "review_sha256":sha(HERE.read_bytes()), "revisions":records,
            "shared":by_side["after"]}


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(json.dumps(compare(),sort_keys=True,indent=2))
    else:
        assert sys.argv[1] in ("before","after") and Path.cwd() == Path(sys.argv[2])
        sys.path.insert(0,str(Path.cwd() / "HearthAV/tools"))
        import python_graph as graph
        from arch import ANALYZER_VERSION, cache_store as store, cached_graph, extract_trust
        from arch import extract_c_bpf, fitness_gates, render_docs
        from arch.cache_store import CacheStore
        print(json.dumps(worker(sys.argv[1] == "after")))
