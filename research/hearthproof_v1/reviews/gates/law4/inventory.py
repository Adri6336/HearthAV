"""Recount AM-38 directly from Git unit blobs and check the fixed native build inputs."""

from configparser import ConfigParser
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
CASES = json.loads((HERE / "controls.json").read_bytes())
EXEC = "confinement/exec-gate/gate.c"
INPUT = "native/shield/shield.c"
HEADER = "native/shield/manager_root.h"
CENSUS = "tools/audit_lab/static_census.py"
GRAPH = "docs/generated/codebase_graph.json"
MANIFEST = "docs/subsystems.json"
UNITS = (".service", ".timer", ".socket", ".target", ".slice")
FLAGS = ["-std=c11", "-O2", "-fPIE", "-pie", "-Wall", "-Wextra", "-Werror", "-Wformat=2", "-Wformat-security",
         "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2", "-fstack-protector-strong", "-Wl,-z,relro,-z,now,-z,noexecstack"]


def digest(raw):
    return sha256(raw).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def git(*args):
    return subprocess.check_output(["git", "--no-replace-objects", *args], timeout=30)


def blob(side, path):
    return git("show", CASES[side] + ":HearthAV/" + path)


def units(side, paths, graph):
    recorded = {r["unit"]: r for r in graph["trust_boundaries"]["units"]}
    files = sorted(p for p in paths if p.endswith(UNITS))
    check(set(files) == recorded.keys(), "unit discovery")
    refs, services, caps = {}, {}, {}
    for p in files:
        raw = blob(side, p)
        refs[p] = digest(raw)
        if not p.endswith(".service"):
            continue
        ini = ConfigParser(interpolation=None, strict=False)
        ini.optionxform = str
        ini.read_string(raw.decode())
        row = services[p] = dict(ini["Service"])
        for name, key in (("ProtectSystem", "protect_system"), ("NoNewPrivileges", "no_new_privs")):
            check(row.get(name, "unset") == recorded[p][key], (p, key))
        for name, key in (("CapabilityBoundingSet", "bounding_caps"), ("AmbientCapabilities", "ambient_caps")):
            grants = row.get(name, "")
            if grants:
                check(grants == recorded[p][key], (p, key))
                caps[p] = row
    for name, (p, command, timeout, cap) in CASES["units"].items():
        expected = {"Type": "notify", "User": "hearthav-shield", "Group": "hearthav-shield",
                    "NoNewPrivileges": "yes", "WatchdogSec": timeout, "CapabilityBoundingSet": cap,
                    "AmbientCapabilities": cap, "ExecStart": command}
        if side == "after":
            expected.update(StandardInput="file:/", ProtectSystem="strict", ExecStart=command + " --manager-root")
        for key, value in expected.items():
            check(services[p][key] == value, (p, key))
        check(not {"ReadWritePaths", "BindPaths"}.intersection(services[p]), p)
    missing = sorted(k for k, r in caps.items() if r.get("ProtectSystem") != "strict")
    def count(rows, key, value):
        return sum(row.get(key) == value for row in rows.values())
    nnp = count(caps, "NoNewPrivileges", "yes")
    direct = [len(files), len(services), len(caps), nnp, len(caps) - len(missing), nnp / len(caps),
              nnp == len(caps) and not missing, nnp == len(caps)]
    check(direct == CASES["AM-38"][side], (side, direct))
    return {"direct": direct, "missing_strict": missing, "unit_hash": digest(json.dumps(refs, sort_keys=True).encode()),
            "all_service_nnp": count(services, "NoNewPrivileges", "yes"),
            "all_service_strict": count(services, "ProtectSystem", "strict")}, services


def privileged(side, paths, graph):
    manifest = json.loads(blob(side, MANIFEST))
    files = {p for s in manifest["subsystems"] if s["privilege"] == "privileged-kernel" for p in s["c_files"]}
    listed = {p for s in manifest["subsystems"] for p in s["c_files"]}
    files |= {p for p in paths if p.endswith((".h", ".c")) and (p.endswith(".bpf.c") or "/bpf/" in p)
              and p not in listed and not {"docs", "target"}.intersection(Path(p).parts)}
    lines = {p: len(blob(side, p).splitlines()) for p in files | ({INPUT, EXEC, HEADER} & paths)}
    metric = graph["architecture_health"]["tcb"]
    total = sum(lines[p] for p in files)
    check(total == metric["privileged_kernel_c_loc"], (total, metric["privileged_kernel_c_loc"]))
    tracked = {p: lines[p] for p in (INPUT, EXEC, HEADER) if p in lines}
    return {"registered_privileged_c": total, "registered_privileged_total": metric["privileged_kernel_total_loc"],
            "three_files_loc": tracked, "three_files_sum": sum(tracked.values()), "outside_metric": sorted(set(tracked) - files)}


def inventory(side, tmp):
    paths = set(git("ls-tree", "-r", "--name-only", CASES[side] + ":HearthAV").decode().splitlines())
    staged = [CENSUS, GRAPH, MANIFEST, EXEC, INPUT] + ([HEADER] if HEADER in paths else [])
    hashes = {}
    for p in staged:
        dest = tmp / p
        dest.parent.mkdir(exist_ok=True, parents=True)
        data = blob(side, p)
        dest.write_bytes(data)
        hashes[p] = digest(data)
    graph = json.loads((tmp / GRAPH).read_bytes())
    direct, service = units(side, paths, graph)
    spec = importlib.util.spec_from_file_location("static_census", tmp / CENSUS)
    audit = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit)
    metric = audit._measure_am38_pser(graph)
    details = metric["details"]
    ids = ("total_units", "service_units", "cap_holding_services", "cap_nnp_yes", "cap_protect_system_strict")
    check([details[i] for i in ids] + [metric["value"], metric["target_pass"], metric["veto_pass"]] == direct["direct"],
          "AM-38 disagrees with direct unit census")
    check(details["service_nnp_yes"] == direct["all_service_nnp"] and
          details["service_protect_system_strict"] == direct["all_service_strict"], "whole service count")
    binaries = {}
    for name, p in (("shield", INPUT), ("execution", EXEC)):
        subprocess.run(["cc", *FLAGS, "-o", name, p], cwd=tmp, check=True, timeout=60)
        binaries[name] = digest((tmp / name).read_bytes())
    prebuilt = digest(blob(side, "prebuilt/hearth-shield"))
    return {"commit": CASES[side], "sha256": hashes, "AM-38": direct, "census": metric,
            "source_lines": privileged(side, paths, graph), "compiled": binaries,
            "prebuilt_shield_sha256": prebuilt, "shield_build_identical": prebuilt == binaries["shield"]}, service


def main():
    git("merge-base", "--is-ancestor", CASES["before"], CASES["after"])
    data = {"controls_sha256": digest((HERE / "controls.json").read_bytes()),
            "compiler": subprocess.check_output(["cc", "--version"]).decode().splitlines()[0]}
    rows = {}
    for side in ("before", "after"):
        with tempfile.TemporaryDirectory() as tmp:
            data[side], rows[side] = inventory(side, Path(tmp))
    check(data["before"]["sha256"][CENSUS] == data["after"]["sha256"][CENSUS], "AM-38 tool changed")
    changed = {}
    for p, values in rows["before"].items():
        new = rows["after"][p]
        diff = sorted(k for k in values.keys() | new.keys() if values.get(k) != new.get(k))
        if diff:
            changed[p] = diff
    check(changed == {v[0]: ["ExecStart", "ProtectSystem", "StandardInput"] for v in CASES["units"].values()},
          changed)
    data["service_changes"] = changed
    print(json.dumps(data, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
