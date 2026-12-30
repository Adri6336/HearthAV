#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only KVM diagnostic: inspect exact signal details and headers of R2 residual samples."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "research" / "iso_corpus_lab"))
from iso_vm_runner import run_iso_in_vm  # type: ignore[import-not-found]

GUEST_DIAG = r'''
import json, os, posixpath, shutil, struct, subprocess, sys
from pathlib import Path
for p in ("/workspace/HearthAV/src/scanning", "/workspace/HearthAV/src/hearthshell", "/workspace/HearthAV/src/audit_policy"):
    sys.path.insert(0, p)
import hearthprobe

def inspect_elf_hdr(data):
    out = {}
    if data[:4] != b"\x7fELF" or len(data) < 64:
        return None
    ei_class, ei_data, ei_osabi = data[4], data[5], data[7]
    end = "<" if ei_data == 1 else ">"
    if ei_class == 1:
        e_type, e_machine, e_ver, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phent, e_phnum, e_shent, e_shnum = struct.unpack_from(end+"HHIIIIIHHHHH", data, 16)
    else:
        e_type, e_machine, e_ver, e_entry, e_phoff, e_shoff, e_flags, e_ehsize, e_phent, e_phnum, e_shent, e_shnum = struct.unpack_from(end+"HHIQQQIHHHHH", data, 16)
    ph = []
    for i in range(min(e_phnum, 8)):
        off = e_phoff + i * e_phent
        if off + e_phent <= len(data):
            if ei_class == 1:
                pt, po, pv, pp, pfs, pms, pf, pa = struct.unpack_from(end+"IIIIIIII", data, off)
            else:
                pt, pf, po, pv, pp, pfs, pms, pa = struct.unpack_from(end+"IIQQQQQQ", data, off)
            ph.append({"t": pt, "f": hex(pf), "off": po, "va": hex(pv), "fsz": pfs})
    return {"cls": ei_class, "end": end, "osabi": ei_osabi, "type": e_type, "mach": e_machine, "phnum": e_phnum, "shnum": e_shnum, "ph": ph}

def inspect_embedded_elfs(data):
    hits = []
    pos = 0
    while len(hits) < 4:
        idx = data.find(b"\x7fELF", pos)
        if idx < 0: break
        pos = idx + 4
        if idx == 0: continue
        info = inspect_elf_hdr(data[idx:])
        if info:
            hits.append({"off": idx, **info})
    return hits

manifest = json.loads(Path("/workspace/manifest.json").read_text())
mode = manifest["mode"]
targets = manifest["targets"]
out = []

def probe_one(rp, pkg, fpath):
    data = fpath.read_bytes()[:16*1024*1024]
    hint = posixpath.basename(rp)
    pr = hearthprobe.scan_bytes(hint, data, raw_size=fpath.stat().st_size)
    rp_proc = subprocess.run(["/usr/local/bin/probe_cli", "--mode", "both", "--max-bytes", str(16*1024*1024), "--manifest-jsonl", "-"],
        input=json.dumps({"path": str(fpath), "hint_name": hint})+"\n", capture_output=True, text=True, check=False)
    rr = json.loads(rp_proc.stdout.splitlines()[0]) if rp_proc.stdout.strip() else {}
    rec = {
        "rel_path": rp, "pkg": pkg, "sz": fpath.stat().st_size,
        "head_hex": data[:24].hex(),
        "head_ascii": data[:48].decode("latin1").replace("\n", "\\n"),
        "py_det": pr.get("detected"),
        "py_sigs": [(s.get("code"), s.get("stage"), (s.get("detail") or "")[:180]) for s in (pr.get("signals") or [])],
        "rs_det": rr.get("detected"),
        "rs_sig": rr.get("top_signal"),
        "rs_ms": rr.get("elapsed_ms"),
        "elf": inspect_elf_hdr(data),
        "emb_elf": inspect_embedded_elfs(data) if data[:4] != b"\x7fELF" else [],
    }
    out.append(rec)

if mode == "deb_pool":
    deb_index = {}
    for dp in sorted(Path("/iso").rglob("*.deb")) + sorted(Path("/iso").rglob("*.udeb")):
        deb_index.setdefault(dp.name.split("_", 1)[0], []).append(dp)
    by_pkg = {}
    for pkg, rp in targets:
        by_pkg.setdefault(pkg, []).append(rp)
    sc = Path("/scratch/diag")
    for pkg, rps in by_pkg.items():
        for dp in deb_index.get(pkg, []):
            shutil.rmtree(sc, ignore_errors=True); sc.mkdir(parents=True, exist_ok=True)
            subprocess.run(["dpkg-deb", "-x", str(dp), str(sc)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for rp in rps:
                c = sc / rp.lstrip("/")
                if not c.is_file() and rp.startswith("/usr/"): c = sc / rp[5:]
                if c.is_file() and not c.is_symlink():
                    probe_one(rp, pkg, c)
else:
    for pkg, rp in targets:
        c = Path("/target_rootfs") / rp.lstrip("/")
        if c.is_file() and not c.is_symlink():
            probe_one(rp, pkg, c)

Path("/out/diag.json").write_text(json.dumps(out, indent=2))
print(f"[diag] wrote {len(out)} records")
'''

def run_diag(iso_rel: str, mode: str, targets: list[tuple[str, str]]) -> list[dict]:
    with tempfile.TemporaryDirectory(prefix="ra1_diag_") as td:
        out_dir = Path(td)
        res = run_iso_in_vm(
            command=["python3", "-B", "/workspace/guest_diag.py"],
            iso_path=REPO_ROOT / iso_rel,
            output_dir=out_dir,
            repo_root=REPO_ROOT,
            timeout_s=300,
            memory_mb=4096,
            cpus=4,
            out_mb=64,
            scratch_mb=1024,
            extra_files={"guest_diag.py": GUEST_DIAG, "manifest.json": json.dumps({"mode": mode, "targets": targets})},
        )
        print(f"diag {iso_rel}: ok={res['ok']} elapsed={res['elapsed_s']}s")
        p = out_dir / "diag.json"
        return json.loads(p.read_text()) if p.is_file() else []

if __name__ == "__main__":
    deb_targets = [
        ("debootstrap-udeb", "/usr/sbin/debootstrap"),
        ("debootstrap-udeb", "/usr/share/debootstrap/functions"),
        ("cron", "/usr/share/bug/cron/script"),
        ("cron-daemon-common", "/usr/lib/tmpfiles.d/cron-daemon-common.conf"),
        ("finish-install", "/usr/lib/finish-install.d/07speakup"),
        ("console-setup", "/usr/bin/ckbcomp"),
        ("firmware-atheros", "/usr/lib/firmware/ath11k/QCA2066/hw2.1/board-2.bin"),
        ("firmware-atheros", "/usr/lib/firmware/ath12k/WCN7850/hw2.0/m3.bin"),
        ("firmware-atheros", "/usr/lib/firmware/qca/msbtfw11.mbn"),
        ("firmware-cavium", "/usr/lib/firmware/liquidio/lio_210nv_nic.bin"),
        ("firmware-nvidia-graphics", "/usr/lib/firmware/nvidia/tu102/gsp/gsp-535.113.01.bin"),
        ("libperl5.40", "/usr/lib/x86_64-linux-gnu/perl/5.40.1/Data/Dumper.pm"),
        ("libperl5.40", "/usr/lib/x86_64-linux-gnu/perl/5.40.1/Encode/MIME/Header.pm"),
        ("perl-modules-5.40", "/usr/share/perl/5.40.1/CPAN.pm"),
        ("perl-modules-5.40", "/usr/share/perl/5.40.1/JSON/PP.pm"),
        ("libpython3.13-minimal", "/usr/lib/python3.13/zipimport.py"),
        ("libpython3.13-stdlib", "/usr/lib/python3.13/http/server.py"),
        ("linux-image-6.12.117+deb13-amd64", "/usr/lib/modules/6.12.117+deb13-amd64/kernel/net/dccp/dccp.ko.xz"),
        ("grub-common", "/usr/lib/systemd/system/grub-common.service"),
        ("mdadm", "/usr/lib/systemd/system/mdmonitor-oneshot.service"),
        ("openssh-client", "/usr/lib/openssh/ssh-keysign"),
        ("bash", "/usr/share/doc/bash/CHANGES.gz"),
        ("bash", "/usr/share/doc/bash/NEWS.gz"),
        ("e2fsprogs", "/usr/share/doc/e2fsprogs/NEWS.gz"),
        ("libc6", "/usr/share/doc/libc6/NEWS.gz"),
        ("dahdi-firmware-nonfree", "/usr/share/doc/dahdi-firmware-nonfree/README.gz"),
    ]
    rows = run_diag("research/corpus/benign/debian-13.8.0-amd64-netinst.iso", "deb_pool", deb_targets)
    out_p = REPO_ROOT / "research/refinement_audit_v1/state/diag_r2_debian.json"
    out_p.write_text(json.dumps(rows, indent=2))
    print(f"Saved {len(rows)} rows to {out_p}")
    for r in rows:
        print(f"--- {r['rel_path']} ({r['sz']}B) py={r['py_det']} rs={r['rs_det']}:{r['rs_sig']} ---")
        if r["py_sigs"]:
            for c, st, d in r["py_sigs"]:
                print(f"  PY [{st}] {c}: {d}")
        if r["elf"]:
            print(f"  ELF: {r['elf']}")
        if r["emb_elf"]:
            print(f"  EMB_ELF: {r['emb_elf'][:2]}")
        if r["head_hex"]:
            print(f"  HEAD: {r['head_ascii'][:48]!r}")
