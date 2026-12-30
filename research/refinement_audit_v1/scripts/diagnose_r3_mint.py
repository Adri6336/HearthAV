#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only KVM diagnostic on Mint Round 3 residuals + per-stage archive latency profiling."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "research" / "iso_corpus_lab"))
from iso_vm_runner import run_iso_in_vm  # type: ignore[import-not-found]

GUEST_DIAG = r'''
import json, posixpath, struct, subprocess, sys, time
from pathlib import Path
for p in ("/workspace/HearthAV/src/scanning", "/workspace/HearthAV/src/hearthshell", "/workspace/HearthAV/src/audit_policy"):
    sys.path.insert(0, p)
import hearthprobe

def elf_info(data):
    if data[:4] != b"\x7fELF" or len(data) < 64:
        return None
    c, d, abi = data[4], data[5], data[7]
    e = "<" if d == 1 else ">"
    if c == 1:
        et, em, _, _, po, so, _, _, pe, pn, se, sn = struct.unpack_from(e+"HHIIIIIHHHHH", data, 16)
    else:
        et, em, _, _, po, so, _, _, pe, pn, se, sn = struct.unpack_from(e+"HHIQQQIHHHHH", data, 16)
    syms = [m.decode("ascii") for m in (b"__ctors_start", b"__dtors_start", b"__module_signature", b"com32_intcall", b"__syslinux", b"efi_main", b"main") if m in data[:131072]]
    ph = []
    for i in range(min(pn, 6)):
        o = po + i*pe
        if o+pe <= len(data):
            if c == 1:
                pt, pf_o, pv, _, pfs, _, pf, _ = struct.unpack_from(e+"IIIIIIII", data, o)
            else:
                pt, pf, pf_o, pv, _, pfs, _, _ = struct.unpack_from(e+"IIQQQQQQ", data, o)
            ph.append({"t": pt, "f": hex(pf), "va": hex(pv), "off": pf_o, "fsz": pfs})
    return {"cls": c, "osabi": abi, "type": et, "mach": em, "phnum": pn, "shnum": sn, "ph": ph, "markers": syms}

targets = json.loads(Path("/workspace/manifest.json").read_text())["targets"]
out = []
for rp in targets:
    fpath = Path("/target_rootfs") / rp.lstrip("/")
    if not fpath.is_file() or fpath.is_symlink():
        out.append({"rel_path": rp, "missing": True})
        continue
    data = fpath.read_bytes()[:16*1024*1024]
    hint = posixpath.basename(rp)
    pr = hearthprobe.scan_bytes(hint, data, raw_size=fpath.stat().st_size)
    proc = subprocess.run(["/usr/local/bin/probe_cli", "--mode", "both", "--max-bytes", str(16*1024*1024), "--manifest-jsonl", "-"],
        input=json.dumps({"path": str(fpath), "hint_name": hint})+"\n", capture_output=True, text=True, check=False)
    rr = json.loads(proc.stdout.splitlines()[0]) if proc.stdout.strip() else {}
    rec = {
        "rel_path": rp, "sz": fpath.stat().st_size,
        "py_det": pr.get("detected"),
        "py_ms": pr.get("elapsed_ms"),
        "py_sigs": [(s.get("code"), s.get("stage"), (s.get("detail") or "")[:180]) for s in (pr.get("signals") or [])],
        "rs_det": rr.get("detected"),
        "rs_sig": rr.get("top_signal"),
        "rs_ms": rr.get("elapsed_ms"),
    }
    if rp.endswith(".c32"):
        rec["elf"] = elf_info(data)
    if rp.endswith((".xpi", ".ja", ".whl", ".zip")):
        t0 = time.perf_counter()
        s0 = hearthprobe.inspect_containers_and_carve(Path(hint), data)
        t1 = time.perf_counter()
        views = s0.get("extracted_views", [])
        n_skip = 0; n_s1 = 0; t_s1 = 0.0; t_s2 = 0.0; t_s4b = 0.0; t_bin = 0.0
        slow_members = []
        budget = hearthprobe.MAX_STAGE1_BUDGET_BYTES
        for i, (vn, vb) in enumerate(views[:hearthprobe.MAX_EXTRACTED_VIEWS_ANALYZED]):
            if not vb: continue
            vp = hearthprobe._virtual_path_from_view(vn, Path(hint))
            if hearthprobe._is_binary_or_bytecode(vp, vb):
                tb = time.perf_counter()
                hearthprobe.analyze_binary_and_bytecode(vp, vb)
                t_bin += (time.perf_counter() - tb) * 1000
                continue
            take = min(len(vb), budget)
            if take <= 0: break
            budget -= take
            sl = vb[:take]
            if hearthprobe._archive_member_has_no_anchors(vp, sl):
                n_skip += 1
                continue
            n_s1 += 1
            ta = time.perf_counter()
            s1 = hearthprobe.deobfuscate_views(vp, sl)
            tb = time.perf_counter()
            s1v = s1.get("views", []) or [("raw", sl)]
            hearthprobe.analyze_script_acg(vp, s1v, len(vb))
            tc = time.perf_counter()
            hearthprobe.score_unknown_script_obfuscation(vp, sl)
            td = time.perf_counter()
            ds1, ds2, ds4 = (tb-ta)*1000, (tc-tb)*1000, (td-tc)*1000
            t_s1 += ds1; t_s2 += ds2; t_s4b += ds4
            if ds1+ds2+ds4 > 25.0:
                slow_members.append((vn[-40:], len(sl), round(ds1,1), round(ds2,1), round(ds4,1)))
        slow_members.sort(key=lambda x: -(x[2]+x[3]+x[4]))
        rec["profile"] = {
            "s0_ms": round((t1-t0)*1000, 1), "total_views": len(views),
            "n_skip": n_skip, "n_scanned": n_s1,
            "s1_ms": round(t_s1, 1), "s2_ms": round(t_s2, 1), "s4b_ms": round(t_s4b, 1), "bin_ms": round(t_bin, 1),
            "top_slow_members": slow_members[:8],
        }
    out.append(rec)

Path("/out/diag_r3.json").write_text(json.dumps(out, indent=2))
'''

if __name__ == "__main__":
    targets = [
        "/usr/lib/syslinux/modules/efi32/lua.c32",
        "/usr/lib/syslinux/modules/efi32/mboot.c32",
        "/usr/lib/syslinux/modules/efi32/reboot.c32",
        "/usr/lib/syslinux/modules/efi32/rosh.c32",
        "/usr/share/perl/5.40.1/CPAN.pm",
        "/usr/share/perl/5.40.1/App/Cpan.pm",
        "/usr/share/perl/5.40.1/CPAN/Distribution.pm",
        "/usr/share/perl/5.40.1/CPAN/FTP.pm",
        "/usr/share/perl/5.40.1/CPAN/FirstTime.pm",
        "/usr/share/perl/5.40.1/JSON/PP.pm",
        "/usr/share/perl/5.40.1/perl5db.pl",
        "/usr/share/bash-completion/completions/systemd-run",
        "/usr/share/doc/systemd/ENVIRONMENT.md.gz",
        "/usr/share/doc/systemd/NEWS.gz",
        "/usr/share/man/man1/run0.1.gz",
        "/usr/share/man/man5/capsule@.service.5.gz",
        "/usr/share/doc/sudo/TROUBLESHOOTING.md.gz",
        "/usr/lib/firefox/browser/omni.ja",
        "/usr/lib/firefox/distribution/extensions/langpack-de@firefox.mozilla.org.xpi",
    ]
    with tempfile.TemporaryDirectory(prefix="ra1_diag3_") as td:
        out_dir = Path(td)
        res = run_iso_in_vm(
            command=["python3", "-B", "/workspace/guest_diag.py"],
            iso_path=REPO_ROOT / "research/corpus/benign/linuxmint-27-cinnamon-64bit.iso",
            output_dir=out_dir,
            repo_root=REPO_ROOT,
            timeout_s=240,
            memory_mb=4096,
            cpus=4,
            out_mb=64,
            scratch_mb=1024,
            extra_files={"guest_diag.py": GUEST_DIAG, "manifest.json": json.dumps({"targets": targets})},
        )
        print(f"diag_r3 mint: ok={res['ok']} elapsed={res['elapsed_s']}s")
        p = out_dir / "diag_r3.json"
        if p.is_file():
            rows = json.loads(p.read_text())
            (REPO_ROOT / "research/refinement_audit_v1/state/diag_r3_mint.json").write_text(json.dumps(rows, indent=2))
            for r in rows:
                if r.get("missing"):
                    print(f"MISS {r['rel_path']}")
                    continue
                print(f"--- {r['rel_path']} ({r['sz']}B) py={r['py_det']}({r['py_ms']}ms) rs={r['rs_det']}:{r['rs_sig']}({r['rs_ms']}ms) ---")
                for c, st, d in r.get("py_sigs", []):
                    print(f"  PY [{st}] {c}: {d}")
                if r.get("elf"):
                    print(f"  ELF: {r['elf']}")
                if r.get("profile"):
                    print(f"  PROF: {r['profile']}")
