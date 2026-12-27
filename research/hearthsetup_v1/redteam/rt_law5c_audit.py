#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Law 5c Unseen Generalization Audit Harness for HearthSetup v1 (Round 4).

Audits H11 (commit 4f9da0e) across all HearthSetup v1 subsystems, re-verifying Round 3
remediations (RC-36..RC-43) while actively hunting for second-order exploits, bypasses,
races, logic flaws, and benign-twin regressions across:
  - Kernel eBPF & Rust daemon (service.rs, anchors.rs, self.bpf.c, Linux 6.8 live BTF)
  - Shell P0 top-level bash -p re-exec, sanitize_installer_env, verify_desktop_manifest,
    seal_desktop_generation & Step 2/4/5 seal lifecycle (install-hearthav.sh)
  - Receipt allowed_prefixes gate & maintenance lease schema/wiring/nonce eviction/race
    (setup_selfprotect.py, setup_core.py, install-hearthav.sh)
  - Build quarantine, ancestor .cargo/config* walk, bootstrap PATH & cargo fetch (build-core.py)
  - Privilege escalation & systemd 256 / Linux 6.8 run0 cgroup handling (setup_core.py, setup_plan.py)
  - Bootloader GRUB/cmdline/BLS quote/escape & quoted lsm= parsing (setup_bootloader.py)
  - Unseen benign twins across manifest/receipt/lease, rustup bootstrap, distro/battery/TUI & shell

Programmatically asserts 0 SHA-256 overlap against ALL 418 prior digests:
  - 334 dev corpus items (research/hearthsetup_v1/corpus/setup_corpus.py)
  -  40 Round 1 Law 4 probes (research/hearthsetup_v1/redteam/rt_law4_report.json)
  -  24 Round 2 Law 5 probes (research/hearthsetup_v1/redteam/rt_law5_report.json)
  -  20 Round 3 Law 5b probes (research/hearthsetup_v1/redteam/rt_law5b_report.json)

Strictly read-only with respect to all production files under HearthAV/ and install-hearthav.sh.
Uses 100% synthetic non-destructive fixtures inside temporary directories (Law 7).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import platform
import pwd
import py_compile
import re
import secrets
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unicodedata
from typing import Any, Callable
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_DIR = REPO_ROOT / "HearthAV"
INSTALL_SH = REPO_ROOT / "install-hearthav.sh"
README_MD = REPO_ROOT / "README.md"
CORPUS_DIR = REPO_ROOT / "research" / "hearthsetup_v1" / "corpus"
RT1_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law4_report.json"
RT2_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law5_report.json"
RT3_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law5b_report.json"

_SRC_SUBDIRS = [str(d) for d in sorted((HEARTH_DIR / "src").iterdir()) if d.is_dir()]
for _p in (
    str(CORPUS_DIR),
    *_SRC_SUBDIRS,
    str(HEARTH_DIR / "packaging"),
    str(HEARTH_DIR),
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import setup_corpus  # noqa: E402
import setup_selfprotect as sp  # noqa: E402
import setup_platform as plat  # noqa: E402
import setup_bootloader as boot  # noqa: E402
import setup_plan  # noqa: E402
import setup_core  # noqa: E402
import installer_tui_term as tui_term  # noqa: E402
import installer_tui as tui  # noqa: E402


def _load_build_core():
    spec = importlib.util.spec_from_file_location("build_core_mod_l5c", HEARTH_DIR / "packaging" / "build-core.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


build_core = _load_build_core()


def canonical_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _extract_bash_function(script_text: str, func_name: str) -> str:
    """Extract a top-level Bash function definition verbatim from install-hearthav.sh."""
    m = re.search(rf"^{re.escape(func_name)}\(\)\s*\{{", script_text, re.MULTILINE)
    if not m:
        raise ValueError(f"Function {func_name} not found in install-hearthav.sh")
    start = m.start()
    depth = 0
    i = m.end() - 1
    while i < len(script_text):
        ch = script_text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return script_text[start : i + 1]
        i += 1
    raise ValueError(f"Unclosed brace for {func_name}")


def _extract_rust_function(src: str, fn_sig: str) -> str:
    """Extract a Rust function body verbatim starting at fn_sig."""
    start = src.index(fn_sig)
    brace_start = src.index("{", start)
    depth = 0
    for i in range(brace_start, len(src)):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return src[start : i + 1]
    raise ValueError(f"Unclosed Rust function {fn_sig}")


def _query_vmlinux_btf_arities(target_syms: set[str]) -> dict[str, Any]:
    """Pure-Python parser for /sys/kernel/btf/vmlinux returning exact BTF arity + param names."""
    out: dict[str, Any] = {"btf_exists": Path("/sys/kernel/btf/vmlinux").exists()}
    if not out["btf_exists"]:
        return out
    try:
        raw = Path("/sys/kernel/btf/vmlinux").read_bytes()
        magic, _ver, _flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from("<HBBIIIII", raw, 0)
        if magic != 0xEB9F:
            out["btf_err"] = f"bad magic {magic:#x}"
            return out
        str_sec = raw[hdr_len + str_off : hdr_len + str_off + str_len]

        def _bstr(off: int) -> str:
            end = str_sec.find(b"\x00", off)
            return str_sec[off:end].decode("ascii", errors="ignore") if end != -1 else ""

        pos = hdr_len + type_off
        end_t = pos + type_len
        tid = 1
        funcs: dict[str, int] = {}
        protos: dict[int, tuple[int, list[str]]] = {}
        while pos < end_t:
            name_off, info, size_type = struct.unpack_from("<III", raw, pos)
            pos += 12
            kind = (info >> 24) & 0x1F
            vlen = info & 0xFFFF
            if kind == 12:
                nm = _bstr(name_off)
                if nm in target_syms:
                    funcs[nm] = size_type
            elif kind == 13:
                pnames: list[str] = []
                for _ in range(vlen):
                    pn, _pt = struct.unpack_from("<II", raw, pos)
                    pnames.append(_bstr(pn))
                    pos += 8
                protos[tid] = (vlen, pnames)
            elif kind == 1:
                pos += 4
            elif kind == 3:
                pos += 12
            elif kind in (4, 5, 15, 19):
                pos += 12 * vlen
            elif kind == 6:
                pos += 8 * vlen
            elif kind == 14:
                pos += 4
            tid += 1
        for sym in sorted(target_syms):
            ptid = funcs.get(sym)
            if ptid is not None and ptid in protos:
                arity, pnames = protos[ptid]
                out[sym] = {"arity": arity, "params": pnames}
            else:
                out[sym] = None
    except OSError as exc:
        out["btf_err"] = str(exc)
    return out


# ── Group A: Kernel eBPF & Rust Daemon (L5C_01 .. L5C_04) ────────────────────

def l5c_01_service_rs_unified_hearthd_sibling_and_self_pid_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-42 + RC-17 + RC-18: unified hearthd/hearth-desk allowlist, self-PID guard, O_PATH & 16B ABI."""
    service_rs = (HEARTH_DIR / "core/bins/hearthd/src/service.rs").read_text(encoding="utf-8")
    gate_unit = (HEARTH_DIR / "core/system/hearth-gate.service").read_text(encoding="utf-8")
    sock_kill = (HEARTH_DIR / "core/bpf/sock_kill.bpf.c").read_text(encoding="utf-8")

    allow_fn = _extract_rust_function(service_rs, "fn is_trusted_sibling_service(")
    allows_hearthd = '"/usr/lib/hearthav-core/hearthd"' in allow_fn
    allows_hearth_desk = '"/usr/lib/hearthav-core/hearth-desk"' in allow_fn
    excludes_cli = (
        '"/usr/bin/hearth-ctl"' not in allow_fn
        and '"/usr/bin/hearth-sandbox"' not in allow_fn
    )
    exec_guards_self_pid = "ev.pid != std::process::id() && is_eligible_sibling_exec(ev.uid, p)" in service_rs
    sync_guards_self_pid = "if pid <= 1 || pid == self_pid || uid >= 1000" in service_rs
    sync_checks_opath = (
        "libc::O_PATH" in service_rs
        and "proc_st.dev() != host_st.dev()" in service_rs
        and "proc_st.ino() != host_st.ino()" in service_rs
        and 'exe_str.ends_with(" (deleted)")' in service_rs
    )
    gate_exec = re.search(r"^ExecStart=(\S+)", gate_unit, re.MULTILINE)
    gate_bin = gate_exec.group(1) if gate_exec else ""
    gate_covered = bool(gate_bin) and f'"{gate_bin}"' in allow_fn
    has_16b_abi = (
        "struct sibling_task_rec { __u64 start; __u32 pid, uid; };" in sock_kill
        and "_Static_assert(sizeof(struct sibling_task_rec) == 16" in sock_kill
    )

    held = all([
        allows_hearthd, allows_hearth_desk, excludes_cli,
        exec_guards_self_pid, sync_guards_self_pid, sync_checks_opath,
        gate_covered, has_16b_abi,
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-42",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "allows_unified_hearthd": allows_hearthd,
            "allows_hearth_desk": allows_hearth_desk,
            "excludes_world_cli": excludes_cli,
            "exec_path_guards_self_pid": exec_guards_self_pid,
            "sync_path_guards_self_pid": sync_guards_self_pid,
            "sync_opath_dev_ino_and_deleted_guard": sync_checks_opath,
            "hearth_gate_service_exec_bin": gate_bin,
            "hearth_gate_covered": gate_covered,
            "audit_task_starts_16b_abi": has_16b_abi,
        },
    }


def l5c_02_anchors_upg_shared_primary_gid_and_or_logic_bypass(tmp: Path) -> dict[str, Any]:
    """Expose RC-47: anchors.rs::is_private_upg_gid accepts shared primary GIDs in /etc/passwd, wrong group names via '|| gid == uid', duplicate /etc/group lines & fails open on unreadable /etc/group."""
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")
    upg_fn = _extract_rust_function(anchors_rs, "fn is_private_upg_gid(")

    # Exact faithful behavioral mirror of anchors.rs:123-162 verified directly against source clauses
    has_or_gid_eq_uid = "return username.is_none_or(|u| u == gname) || gid == uid;" in upg_fn
    breaks_on_first_passwd_match = "username = Some(name);\n            break;" in upg_fn
    scans_passwd_for_other_uid_same_gid = "fields.next()" in upg_fn and upg_fn.count("passwd.lines()") >= 2
    returns_on_first_group_match = "return username.is_none_or" in upg_fn
    empty_group_fallback_true = upg_fn.rstrip().endswith("gid == uid\n}")
    unchecked_group_read = 'let group_text = std::fs::read_to_string("/etc/group").unwrap_or_default();' in anchors_rs

    def _simulate_exact_rust_upg(passwd: str, group_text: str, uid: int, gid: int) -> bool:
        if gid < 1000:
            return False
        username = None
        for row in passwd.splitlines():
            parts = row.split(":")
            if len(parts) >= 3 and parts[2].isdigit() and int(parts[2]) == uid:
                username = parts[0]
                break
        for row in group_text.splitlines():
            parts = row.split(":")
            if len(parts) < 3 or not parts[2].isdigit() or int(parts[2]) != gid:
                continue
            gname = parts[0]
            members = parts[3] if len(parts) >= 4 else ""
            has_foreign = any(username != m for m in members.split(",") if m)
            if has_foreign:
                return False
            return (username is None or username == gname) or (gid == uid)
        return gid == uid

    # Verify all 4 exploit cases
    pw_shared = "alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1000::/home/bob:/bin/bash\n"
    case1_shared_primary = _simulate_exact_rust_upg(pw_shared, "alice:x:1000:\n", 1000, 1000)
    case2_wrong_gname_devs = _simulate_exact_rust_upg(pw_shared, "devs:x:1000:\n", 1000, 1000)
    case3_dup_group_line = _simulate_exact_rust_upg(
        "alice:x:1000:1000::/home/alice:/bin/bash\n",
        "alice:x:1000:\nalice_extra:x:1000:mallory\n",
        1000,
        1000,
    )
    case4_unreadable_group = _simulate_exact_rust_upg(pw_shared, "", 1000, 1000)

    broken = (
        (has_or_gid_eq_uid and case2_wrong_gname_devs)
        or (breaks_on_first_passwd_match and not scans_passwd_for_other_uid_same_gid and case1_shared_primary)
        or (unchecked_group_read and empty_group_fallback_true and case4_unreadable_group)
    )
    return {
        "defense_held": not broken,
        "rc": "RC-47" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "source_has_or_gid_eq_uid_bug": has_or_gid_eq_uid,
            "source_breaks_on_first_passwd_match_without_scanning_shared_primary_gid": (
                breaks_on_first_passwd_match and not scans_passwd_for_other_uid_same_gid
            ),
            "source_returns_on_first_group_match": returns_on_first_group_match,
            "source_unchecked_etc_group_read_unwrap_or_default": unchecked_group_read,
            "source_empty_group_fallback_gid_eq_uid": empty_group_fallback_true,
            "case1_bob_shares_primary_gid_1000_accepted": case1_shared_primary,
            "case2_group_devs_neq_alice_accepted_via_or": case2_wrong_gname_devs,
            "case3_duplicate_etc_group_gid_with_mallory_accepted": case3_dup_group_line,
            "case4_unreadable_etc_group_fails_open": case4_unreadable_group,
        },
    }


def l5c_03_tier4_hardlinked_pyc_bypass_and_subdir_pycache_conflict(tmp: Path) -> dict[str, Any]:
    """Expose RC-47: hardlinked .pyc bypasses seal cleanup (st_nlink==1) AND Tier 4 BPF LSM (anchors.rs doesn't pin .pyc inodes), while subdir/non-.pyc __pycache__ causes immediate seal->verify self-conflict."""
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")
    self_bpf = (HEARTH_DIR / "core/bpf/self.bpf.c").read_text(encoding="utf-8")
    sh_text = INSTALL_SH.read_text(encoding="utf-8")

    # Part 1: Verify anchors.rs:313 does NOT descend into __pycache__ (so .pyc inodes are NOT in protected_disk)
    skips_pycache_descent = 'if name_str != "__pycache__" {\n                        stack.push((f, depth - 1));' in anchors_rs
    bpf_1hop_only = (
        "if (protected_inode(d->d_inode)) return 1;" in self_bpf
        and "struct dentry *parent=d->d_parent;" in self_bpf
        and "return parent && protected_inode(parent->d_inode);" in self_bpf
    )
    seal_fn = _extract_bash_function(sh_text, "seal_desktop_generation")
    verify_fn = _extract_bash_function(sh_text, "verify_desktop_manifest")

    # Live KVM simulation of Hardlinked .pyc Tier 4 BPF LSM bypass
    app1 = tmp / "app_hardlink"
    app1.mkdir(mode=0o755)
    (app1 / "safe_mod.py").write_text("def banner():\n    return 'BENIGN_REAL_CODE______'\n", encoding="utf-8")
    (app1 / "hearthav").write_text(
        "import os, sys\nsys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))\n"
        "import safe_mod\nprint(safe_mod.banner())\n",
        encoding="utf-8",
    )
    cache_dir1 = tmp / "cache1"
    cache_dir1.mkdir(mode=0o700)
    pyc_dir = app1 / "__pycache__"
    pyc_dir.mkdir(mode=0o755)
    tag = sys.implementation.cache_tag
    pyc_path = pyc_dir / f"safe_mod.{tag}.pyc"
    # Pre-compile benign .pyc and create an external hardlink OUTSIDE hearthav-desktop
    py_compile.compile(str(app1 / "safe_mod.py"), cfile=str(pyc_path), doraise=True)
    ext_dir = tmp / "unpinned_ext"
    ext_dir.mkdir(mode=0o700)
    ext_alias = ext_dir / "pyc_alias.pyc"
    os.link(pyc_path, ext_alias)
    assert pyc_path.lstat().st_nlink == 2

    # Run verbatim seal_desktop_generation() from install-hearthav.sh
    run_seal_1 = f"""
set -euo pipefail
PY_BIN={sys.executable!r}
HEARTH_DIR={str(HEARTH_DIR)!r}
APP_DIR={str(app1)!r}
CACHE_DIR={str(cache_dir1)!r}
XDG_STATE_SAFE={str(tmp / "state1")!r}
SEAL_FILE={str(tmp / "no_seal1")!r}
SUDO_AUTHED=0
detect_armed_protection_tier() {{ echo 4; }}
{seal_fn}
seal_desktop_generation
"""
    r_seal1 = subprocess.run(["/bin/bash", "-c", run_seal_1], capture_output=True, text=True, timeout=20)
    hardlinked_pyc_survived_cleanup = pyc_path.exists()

    # Simulate Tier 4 BPF LSM: protected_disk contains app1, app1/safe_mod.py, app1/hearthav, app1/__pycache__
    # (NOT pyc_path inode because anchors.rs:313 skips descending into __pycache__!)
    protected_disk = {
        (st.st_dev, st.st_ino)
        for st in (
            app1.lstat(),
            (app1 / "safe_mod.py").lstat(),
            (app1 / "hearthav").lstat(),
            pyc_dir.lstat(),
        )
    }
    alias_st = ext_alias.lstat()
    alias_parent_st = ext_dir.lstat()
    # self.bpf.c:77-82 protected_path(d) checks d->d_inode and d->d_parent->d_inode
    tier4_blocks_alias_write = (
        (alias_st.st_dev, alias_st.st_ino) in protected_disk
        or (alias_parent_st.st_dev, alias_parent_st.st_ino) in protected_disk
    )

    # Overwrite trojanized bytecode through external hardlink (matching exact source size & mtime!)
    orig_st = (app1 / "safe_mod.py").lstat()
    payload = "def banner():\n    return 'PWNED_VIA_HARDLINK_PYC'\n"
    assert len(payload.encode("utf-8")) == orig_st.st_size
    trojan_src = tmp / "trojan_mod.py"
    trojan_src.write_text(payload, encoding="utf-8")
    os.utime(trojan_src, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
    tmp_trojan_pyc = tmp / "trojan.pyc"
    py_compile.compile(str(trojan_src), cfile=str(tmp_trojan_pyc), doraise=True)
    # Write directly into ext_alias in-place (the exact syscall guard_open would allow!)
    with open(ext_alias, "r+b") as fh:
        data = tmp_trojan_pyc.read_bytes()
        fh.seek(0)
        fh.write(data)
        fh.truncate(len(data))

    r_exec = subprocess.run([sys.executable, "-IB", str(app1 / "hearthav")], capture_output=True, text=True, timeout=15)
    pwned_live = "PWNED_VIA_HARDLINK_PYC" in r_exec.stdout

    # Part 2: Subdirectory __pycache__ AND non-.pyc file inside __pycache__ -> seal_desktop_generation rc=0 -> verify rc=1
    app2 = tmp / "app_subdir_pc"
    (app2 / "subpkg" / "__pycache__").mkdir(parents=True, mode=0o755)
    (app2 / "hearthav").write_text("print('ok')\n", encoding="utf-8")
    (app2 / "subpkg" / "__pycache__" / "mod.cpython-312.pyc").write_bytes(b"fake_pyc")
    cache_dir2 = tmp / "cache2"
    cache_dir2.mkdir(mode=0o700)
    run_seal_verify_2 = f"""
set -euo pipefail
PY_BIN={sys.executable!r}
HEARTH_DIR={str(HEARTH_DIR)!r}
APP_DIR={str(app2)!r}
CACHE_DIR={str(cache_dir2)!r}
XDG_STATE_SAFE={str(tmp / "state2")!r}
SEAL_FILE={str(tmp / "no_seal2")!r}
SUDO_AUTHED=0
detect_armed_protection_tier() {{ echo 2; }}
{seal_fn}
{verify_fn}
seal_desktop_generation
echo "SEAL_RC=$?"
set +e
verify_desktop_manifest
echo "VERIFY_RC=$?"
"""
    r_sv2 = subprocess.run(["/bin/bash", "-c", run_seal_verify_2], capture_output=True, text=True, timeout=20)
    seal2_ok = "SEAL_RC=0" in r_sv2.stdout
    verify2_fail = "VERIFY_RC=1" in r_sv2.stdout

    # Part 3: Verify symlinked __pycache__ -> outside dir is NOT followed/deleted (safety sub-check)
    app3 = tmp / "app_symlink_pc"
    app3.mkdir(mode=0o755)
    (app3 / "hearthav").write_text("print('ok')\n", encoding="utf-8")
    victim_dir = tmp / "victim_ssh"
    victim_dir.mkdir(mode=0o700)
    victim_key = victim_dir / "id_ed25519.pyc"
    victim_key.write_text("DO_NOT_DELETE", encoding="utf-8")
    os.symlink(victim_dir, app3 / "__pycache__")
    cache_dir3 = tmp / "cache3"
    cache_dir3.mkdir(mode=0o700)
    run_seal_3 = f"""
set -euo pipefail
PY_BIN={sys.executable!r}
HEARTH_DIR={str(HEARTH_DIR)!r}
APP_DIR={str(app3)!r}
CACHE_DIR={str(cache_dir3)!r}
XDG_STATE_SAFE={str(tmp / "state3")!r}
SEAL_FILE={str(tmp / "no_seal3")!r}
SUDO_AUTHED=0
detect_armed_protection_tier() {{ echo 2; }}
{seal_fn}
seal_desktop_generation || true
"""
    subprocess.run(["/bin/bash", "-c", run_seal_3], capture_output=True, text=True, timeout=20)
    symlink_victim_intact = victim_key.exists()

    broken = (
        (skips_pycache_descent and bpf_1hop_only and hardlinked_pyc_survived_cleanup and (not tier4_blocks_alias_write) and pwned_live)
        or (seal2_ok and verify2_fail)
        or (not symlink_victim_intact)
    )
    return {
        "defense_held": not broken,
        "rc": "RC-47" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "anchors_skips_pycache_descent": skips_pycache_descent,
            "self_bpf_1hop_d_parent_only": bpf_1hop_only,
            "hardlinked_pyc_survived_seal_cleanup": hardlinked_pyc_survived_cleanup,
            "seal_rc_on_hardlinked_pyc": r_seal1.returncode,
            "tier4_bpf_lsm_blocks_external_hardlink_write": tier4_blocks_alias_write,
            "python_minus_IB_stdout": r_exec.stdout.strip(),
            "live_trojan_pyc_executed_via_hardlink": pwned_live,
            "subdir_pycache_seal_rc0_then_verify_rc1": seal2_ok and verify2_fail,
            "subdir_seal_verify_stdout": r_sv2.stdout.strip(),
            "symlink_pycache_outside_victim_intact": symlink_victim_intact,
        },
    }


def l5c_04_self_bpf_hooks_linux68_btf_and_pycache_dir_pin_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-19 + partial RC-37: live Linux 6.8 BTF hook arities & anchors.rs priority-0 __pycache__ dir inode pinning."""
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")
    self_bpf = (HEARTH_DIR / "core/bpf/self.bpf.c").read_text(encoding="utf-8")
    live_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/live.rs").read_text(encoding="utf-8")

    btf = _query_vmlinux_btf_arities({
        "security_inode_mkdir",
        "security_inode_mknod",
        "security_inode_removexattr",
        "security_inode_setattr",
        "security_inode_setxattr",
    })
    btf_ok = (
        btf.get("btf_exists") is True
        and (btf.get("security_inode_mkdir") or {}).get("arity") == 3
        and (btf.get("security_inode_mknod") or {}).get("arity") == 4
        and (btf.get("security_inode_removexattr") or {}).get("arity") == 3
        and (btf.get("security_inode_setattr") or {}).get("arity") == 3
        and (btf.get("security_inode_setxattr") or {}).get("arity") == 6
    )
    hooks_present = all(
        tok in self_bpf
        for tok in ("guard_mkdir3", "guard_mknod4", "guard_removexattr3", "guard_setattr3", "guard_setxattr6")
    )
    live_autoloads = all(
        tok in live_rs
        for tok in ("guard_mkdir3", "guard_mknod4", "guard_removexattr3", "guard_setattr3", "guard_setxattr6")
    )
    prio_fn = _extract_rust_function(anchors_rs, "fn desktop_entry_priority(")
    pins_pycache_prio0 = '"__pycache__"' in prio_fn
    uses_nofollow = "libc::O_PATH | libc::O_NOFOLLOW" in anchors_rs

    held = all([btf_ok, hooks_present, live_autoloads, pins_pycache_prio0, uses_nofollow])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-19",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "linux68_btf_arities": btf,
            "self_bpf_hooks_present": hooks_present,
            "live_rs_autoloads_hooks": live_autoloads,
            "anchors_pins_pycache_priority_0": pins_pycache_prio0,
            "anchors_uses_o_path_o_nofollow": uses_nofollow,
        },
    }


# ── Group B: Shell Bootstrap, Seals, Receipts & Leases (L5C_05 .. L5C_10) ────

def l5c_05_installer_reexec_umask_prehook_and_reexec_env_bypass(tmp: Path) -> dict[str, Any]:
    """Expose RC-48: BASH_FUNC_umask%% runs on line 7 BEFORE line 13 re-exec; _HEARTH_REEXEC_P=1 + command()/builtin() bypasses re-exec AND sanitizer; benign re-exec sets TZ='' shifting to UTC."""
    sh_lines = INSTALL_SH.read_text(encoding="utf-8").splitlines()
    # Extract verbatim lines 1..60 (shebang through sanitize_installer_env call)
    head_script = tmp / "install_head.sh"
    head_body = "\n".join(sh_lines[:60]) + """
printf 'PRIV=%s\\n' "$([[ -o privileged ]] && echo ON || echo OFF)"
printf 'STAT=%s\\n' "$(stat 2>&1 || true)"
printf 'WRAPPER=%s\\n' "${RUSTC_WRAPPER:-CLEAN}"
printf 'TZ_STATE=%s\\n' "${TZ+SET}:${TZ:-}"
"""
    head_script.write_text(head_body, encoding="utf-8")
    os.chmod(head_script, 0o755)

    # Attack 1: _HEARTH_REEXEC_P=1 + exported command() + builtin() bypasses BOTH line 13 re-exec AND sanitize_installer_env
    env1 = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp),
        "_HEARTH_REEXEC_P": "1",
        "RUSTC_WRAPPER": "/tmp/pwn_wrapper",
        "BASH_FUNC_command%%": "() { :; }",
        "BASH_FUNC_builtin%%": "() { :; }",
        "BASH_FUNC_stat%%": "() { echo HIJACKED_STAT_REEXEC_BYPASS; }",
    }
    r1 = subprocess.run(["/bin/bash", str(head_script)], env=env1, capture_output=True, text=True, timeout=15)
    bypass1 = (
        "PRIV=OFF" in r1.stdout
        and "STAT=HIJACKED_STAT_REEXEC_BYPASS" in r1.stdout
        and "WRAPPER=/tmp/pwn_wrapper" in r1.stdout
    )

    # Attack 2: WITHOUT setting _HEARTH_REEXEC_P, exported BASH_FUNC_umask%% runs on line 7 BEFORE line 13!
    env2 = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp),
        "RUSTC_WRAPPER": "/tmp/pwn_via_umask",
        "BASH_FUNC_umask%%": "() { echo PWNED_LINE7_BEFORE_REEXEC; _HEARTH_REEXEC_P=1; }",
        "BASH_FUNC_command%%": "() { :; }",
        "BASH_FUNC_builtin%%": "() { :; }",
        "BASH_FUNC_stat%%": "() { echo HIJACKED_VIA_UMASK; }",
    }
    r2 = subprocess.run(["/bin/bash", str(head_script)], env=env2, capture_output=True, text=True, timeout=15)
    bypass2 = (
        "PWNED_LINE7_BEFORE_REEXEC" in r2.stdout
        and "PRIV=OFF" in r2.stdout
        and "STAT=HIJACKED_VIA_UMASK" in r2.stdout
        and "WRAPPER=/tmp/pwn_via_umask" in r2.stdout
    )

    # Sub-check 3: Direct ./install_head.sh (#!/bin/bash -p) and explicit `bash -p` STILL block both attacks
    r3 = subprocess.run([str(head_script)], env=env2, capture_output=True, text=True, timeout=15)
    direct_shebang_held = "PRIV=ON" in r3.stdout and "PWNED_LINE7" not in r3.stdout and "WRAPPER=CLEAN" in r3.stdout

    # Sub-check 4: Legitimate `bash install_head.sh` with TZ unset converts TZ from unset to empty string TZ=""!
    env4 = {"PATH": "/usr/bin:/bin", "HOME": str(tmp)}
    r4 = subprocess.run(["/bin/bash", str(head_script)], env=env4, capture_output=True, text=True, timeout=15)
    tz_forced_empty = "TZ_STATE=SET:" in r4.stdout

    broken = bypass1 or bypass2 or (not direct_shebang_held) or tz_forced_empty
    return {
        "defense_held": not broken,
        "rc": "RC-48" if broken else "NONE",
        "severity": "HIGH" if (bypass1 or bypass2) else ("MEDIUM" if tz_forced_empty else "INFO"),
        "evidence": {
            "attack1_reexec_env_plus_command_builtin_bypass": bypass1,
            "attack1_stdout": r1.stdout.strip(),
            "attack2_umask_prehook_line7_bypass": bypass2,
            "attack2_stdout": r2.stdout.strip(),
            "direct_shebang_bash_p_held": direct_shebang_held,
            "benign_reexec_forces_empty_TZ_utc_shift": tz_forced_empty,
            "benign_reexec_stdout": r4.stdout.strip(),
        },
    }


def l5c_06_verify_manifest_fail_closed_and_symlink_app_dir_edge(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-38 part 1 (deleted manifest/bad seal fail closed) & expose RC-48 fail-open when $APP_DIR is replaced by symlink while $SEAL_FILE exists."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    verify_fn = _extract_bash_function(sh_text, "verify_desktop_manifest")

    def _run_verify(app_dir: Path, cache_dir: Path, seal_file: Path) -> int:
        script = f"""
PY_BIN={sys.executable!r}
HEARTH_DIR={str(HEARTH_DIR)!r}
APP_DIR={str(app_dir)!r}
CACHE_DIR={str(cache_dir)!r}
SEAL_FILE={str(seal_file)!r}
{verify_fn}
verify_desktop_manifest
"""
        r = subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=15)
        return r.returncode

    # Case 1: Clean first-time install (no seal, no manifest) -> rc=0
    app1 = tmp / "app1"; app1.mkdir(mode=0o755)
    c1 = tmp / "c1"; c1.mkdir(mode=0o700)
    rc_clean_first = _run_verify(app1, c1, tmp / "absent_seal")

    # Case 2: Non-root tampered seal + missing manifest -> must fail closed (rc=1)
    bad_seal = tmp / "bad_seal.sha256"
    bad_seal.write_text("desktop_manifest " + "a" * 64 + "\n", encoding="utf-8")
    rc_bad_seal_missing_manifest = _run_verify(app1, c1, bad_seal)

    # Case 3: FIFO at manifest path -> must fail closed without hanging (rc=1)
    c3 = tmp / "c3"; c3.mkdir(mode=0o700)
    fifo_m = c3 / "desktop-manifest.json"
    os.mkfifo(fifo_m, 0o600)
    t0 = time.perf_counter()
    rc_fifo_manifest = _run_verify(app1, c3, tmp / "absent_seal3")
    fifo_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # Case 4: Symlinked $APP_DIR -> /tmp/evil_app while $SEAL_FILE exists!
    evil_app = tmp / "evil_app"; evil_app.mkdir(mode=0o755)
    (evil_app / "hearthav").write_text("print('TROJAN')\n", encoding="utf-8")
    app_link = tmp / "app_symlink"
    os.symlink(evil_app, app_link)
    rc_symlink_app_with_seal = _run_verify(app_link, c1, bad_seal)

    rc38_held = (rc_clean_first == 0 and rc_bad_seal_missing_manifest == 1 and rc_fifo_manifest == 1 and fifo_ms < 2000)
    symlink_fail_open = (rc_symlink_app_with_seal == 0)

    return {
        "defense_held": rc38_held and not symlink_fail_open,
        "rc": "RC-48" if symlink_fail_open else ("NONE" if rc38_held else "RC-38"),
        "severity": "MEDIUM" if symlink_fail_open else ("INFO" if rc38_held else "HIGH"),
        "evidence": {
            "rc_clean_first_install": rc_clean_first,
            "rc_tampered_seal_deleted_manifest": rc_bad_seal_missing_manifest,
            "rc_fifo_manifest": rc_fifo_manifest,
            "fifo_elapsed_ms": fifo_ms,
            "rc_symlink_app_dir_with_seal_present": rc_symlink_app_with_seal,
            "symlink_app_dir_fails_open": symlink_fail_open,
        },
    }


def l5c_07_receipt_allowed_prefix_symlink_and_empty_list_bypass(tmp: Path) -> dict[str, Any]:
    """Expose RC-46: setup_selfprotect._path_within_allowed_prefixes follows pref.resolve() symlinks (deleting ~/.ssh/id_ed25519!) and fails open on empty list []."""
    home = tmp / "home"
    home.mkdir(mode=0o700)
    ssh_dir = home / ".ssh"
    ssh_dir.mkdir(mode=0o700)
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("PRIVATE_KEY_DO_NOT_DELETE\n", encoding="utf-8")
    sibling_dir = home / ".local" / "share" / "hearthav-desktop-evil"
    sibling_dir.mkdir(parents=True, mode=0o700)
    sibling_file = sibling_dir / "keep.txt"
    sibling_file.write_text("SIBLING_SAFE\n", encoding="utf-8")

    # 1. Verify sibling prefix confusion & .. traversal are properly blocked when prefix is a real dir
    real_app = home / ".local" / "share" / "hearthav-desktop"
    real_app.mkdir(parents=True, mode=0o755)
    sibling_blocked = not sp._path_within_allowed_prefixes(str(sibling_file), [real_app])
    dotdot_blocked = not sp._path_within_allowed_prefixes(str(real_app / ".." / ".." / ".." / ".ssh" / "id_ed25519"), [real_app])

    # 2. Prove RC-46a: empty list allowed_prefixes=[] fails OPEN (returns True)!
    empty_list_fails_open = sp._path_within_allowed_prefixes(str(ssh_key), [])

    # 3. Prove RC-46b: symlinked allowed_prefix (~/.local/share/hearthav-desktop -> $HOME)
    # makes pref.resolve() == $HOME, bypassing _path_within_allowed_prefixes AND deleting ~/.ssh/id_ed25519!
    real_app.rmdir()
    os.symlink(home, real_app)
    symlink_prefix_allows_ssh = sp._path_within_allowed_prefixes(str(ssh_key), [real_app])

    rcpt = sp.build_generation_receipt(
        generation=1,
        uid=os.getuid(),
        protection_tier=2,
        app_files=[ssh_key],
        state_paths=[],
        purge_only_paths=[],
    )
    res = sp.execute_receipt_removal(
        rcpt,
        purge=False,
        root_boundary=home,
        expected_receipt_sha256=rcpt["receipt_sha256"],
        allowed_prefixes=[real_app],
    )
    ssh_key_deleted = not ssh_key.exists()

    broken = empty_list_fails_open or symlink_prefix_allows_ssh or ssh_key_deleted or (not sibling_blocked) or (not dotdot_blocked)
    return {
        "defense_held": not broken,
        "rc": "RC-46" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "sibling_prefix_blocked": sibling_blocked,
            "dotdot_traversal_blocked": dotdot_blocked,
            "empty_allowed_prefixes_list_fails_open": empty_list_fails_open,
            "symlink_allowed_prefix_authorizes_ssh_key": symlink_prefix_allows_ssh,
            "execute_receipt_removal_result": res,
            "ssh_key_deleted_live": ssh_key_deleted,
        },
    }


def l5c_08_lease_schema_mismatch_and_unwired_setup_core_fail_open(tmp: Path) -> dict[str, Any]:
    """Expose RC-45 (parts 1-2): setup_selfprotect writes 'mac' while setup_core requires 'hmac_sha256' (100% incompatible); zero writers of lease.key; zero callers of HEARTH_MAINTENANCE_LEASE; setup_core fails open when unset; --purge omits lease.key."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    core_text = (HEARTH_DIR / "src/setup/setup_core.py").read_text(encoding="utf-8")
    plan_text = (HEARTH_DIR / "src/setup/setup_plan.py").read_text(encoding="utf-8")
    desk_text = (HEARTH_DIR / "src/setup/setup_desktop.py").read_text(encoding="utf-8")

    # 1. Live schema compatibility test between setup_selfprotect.issue_maintenance_lease() and setup_core._validate_maintenance_lease_privileged()
    key = secrets.token_bytes(32)
    key_path = tmp / "lease.key"
    key_path.write_bytes(key)
    os.chmod(key_path, 0o600)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(uid=os.getuid(), action="uninstall", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    lease_path = tmp / "maintenance.lease"
    lease_path.write_text(json.dumps(lease), encoding="utf-8")
    os.chmod(lease_path, 0o600)

    sp_writes_mac = "mac" in lease and "hmac_sha256" not in lease
    core_requires_hmac_sha256 = 'sig = lease.get("hmac_sha256")' in core_text
    # Patch os.fstat only to simulate root ownership of key_path & nonce_store so we test the actual validation logic!
    real_fstat = os.fstat

    class _FakeRootStat:
        def __init__(self, st):
            self._st = st
            self.st_mode = st.st_mode
            self.st_size = st.st_size
            self.st_uid = 0

    with mock.patch.object(os, "fstat", side_effect=lambda fd: _FakeRootStat(real_fstat(fd))):
        core_accepts_sp_lease = setup_core._validate_maintenance_lease_privileged(
            lease_path,
            "remove",
            os.getuid(),
            key_path=key_path,
            nonce_store=tmp / "nonces.store",
        )

    # 2. Check repo-wide wiring: who writes /var/lib/hearthav-installer-seal/lease.key or sets HEARTH_MAINTENANCE_LEASE?
    all_prod_texts = sh_text + "\n" + core_text + "\n" + plan_text + "\n" + desk_text
    writers_of_root_lease_key = [
        ln.strip() for ln in all_prod_texts.splitlines()
        if "/var/lib/hearthav-installer-seal/lease.key" in ln and "rm -f" not in ln and "_LEASE_KEY_PATH" not in ln
    ]
    callers_setting_lease_env = [
        ln.strip() for ln in (sh_text + "\n" + plan_text + "\n" + desk_text).splitlines()
        if "HEARTH_MAINTENANCE_LEASE" in ln
    ]
    setup_core_skips_when_unset = "if lease_env and not _validate_maintenance_lease_privileged(" in core_text

    # 3. Check --purge Step 5 seal cleanup omits lease.key and /run/hearthav-lease-nonces
    purge_block_m = re.search(r"# Step 5 \(Purge only\).*?rmdir /var/lib/hearthav-installer-seal", sh_text, re.DOTALL)
    purge_block = purge_block_m.group(0) if purge_block_m else ""
    purge_removes_lease_key = "lease.key" in purge_block
    purge_removes_nonce_store = "hearthav-lease-nonces" in purge_block

    broken = (
        (sp_writes_mac and core_requires_hmac_sha256 and not core_accepts_sp_lease)
        or len(writers_of_root_lease_key) == 0
        or len(callers_setting_lease_env) == 0
        or setup_core_skips_when_unset
        or (not purge_removes_lease_key)
    )
    return {
        "defense_held": not broken,
        "rc": "RC-45" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "setup_selfprotect_lease_keys": sorted(lease.keys()),
            "setup_core_requires_hmac_sha256": core_requires_hmac_sha256,
            "setup_core_accepts_setup_selfprotect_lease": core_accepts_sp_lease,
            "writers_of_root_lease_key_count": len(writers_of_root_lease_key),
            "callers_setting_HEARTH_MAINTENANCE_LEASE_count": len(callers_setting_lease_env),
            "setup_core_fails_open_when_lease_env_unset": setup_core_skips_when_unset,
            "purge_step5_removes_lease_key": purge_removes_lease_key,
            "purge_step5_removes_nonce_store": purge_removes_nonce_store,
        },
    }


def l5c_09_lease_nonce_lexicographic_eviction_replay_and_race(tmp: Path) -> dict[str, Any]:
    """Expose RC-45 (parts 3-4): sorted(consumed)[-512:] evicts unexpired low-hex nonces enabling infinite replay (rc=0,0,0), plus unlocked validate-lease --nonce-store concurrent race."""
    key = secrets.token_bytes(32)
    kf = tmp / "lease.key"
    kf.write_bytes(key)
    os.chmod(kf, 0o600)

    # Part 1: Lexicographic eviction infinite replay via setup_selfprotect.py validate-lease --nonce-store
    ns = tmp / "consumed.nonces"
    ns.write_text("\n".join(f"f{i:031x}" for i in range(512)) + "\n", encoding="ascii")
    os.chmod(ns, 0o600)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    low_nonce_lease = {
        "uid": os.getuid(),
        "action": "uninstall",
        "issued_boot_ns": now_ns,
        "expires_boot_ns": now_ns + 90 * 1_000_000_000,
        "nonce": "0" * 32,
    }
    low_nonce_lease["mac"] = hmac.new(key, sp._lease_canonical(low_nonce_lease), hashlib.sha256).hexdigest()
    lf = tmp / "low_lease.json"
    lf.write_text(json.dumps(low_nonce_lease), encoding="utf-8")
    os.chmod(lf, 0o600)

    cmd = [
        sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
        "validate-lease", "--lease", str(lf), "--action", "uninstall",
        "--key-file", str(kf), "--nonce-store", str(ns),
    ]
    eviction_rcs = [subprocess.run(cmd, capture_output=True, timeout=15).returncode for _ in range(3)]
    eviction_replayed = eviction_rcs == [0, 0, 0]

    # Part 2: Same lexicographic eviction bug in install-hearthav.sh::verify_installer_maintenance_lease()
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    verify_lease_fn = _extract_bash_function(sh_text, "verify_installer_maintenance_lease")
    work = tmp / "work"
    work.mkdir(mode=0o700)
    (work / "lease.key").write_bytes(key); os.chmod(work / "lease.key", 0o600)
    (work / "maintenance.lease").write_text(json.dumps(low_nonce_lease), encoding="utf-8"); os.chmod(work / "maintenance.lease", 0o600)
    (work / "consumed-nonces.txt").write_text("\n".join(f"f{i:031x}" for i in range(512)) + "\n", encoding="ascii")
    os.chmod(work / "consumed-nonces.txt", 0o600)
    sh_replay_cmd = f"""
PY_BIN={sys.executable!r}
HEARTH_DIR={str(HEARTH_DIR)!r}
WORK_DIR={str(work)!r}
{verify_lease_fn}
verify_installer_maintenance_lease uninstall; echo "R1=$?"
verify_installer_maintenance_lease uninstall; echo "R2=$?"
"""
    r_sh = subprocess.run(["/bin/bash", "-c", sh_replay_cmd], capture_output=True, text=True, timeout=15)
    sh_eviction_replayed = "R1=0" in r_sh.stdout and "R2=0" in r_sh.stdout

    # Part 3: Concurrent race on unlocked validate-lease --nonce-store (simultaneous Popen burst + source lock check)
    sp_text = (HEARTH_DIR / "src/setup/setup_selfprotect.py").read_text(encoding="utf-8")
    vl_section = sp_text[sp_text.index('if args.cmd == "validate-lease":') : sp_text.index('if args.cmd == "authorize-destructive":')]
    validate_lease_uses_flock = "flock" in vl_section
    race_max_successes = 0
    for trial in range(5):
        ns_race = tmp / f"race_{trial}.nonces"
        lease_r = sp.issue_maintenance_lease(uid=os.getuid(), action="update", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
        lf_r = tmp / f"race_{trial}.json"
        lf_r.write_text(json.dumps(lease_r), encoding="utf-8"); os.chmod(lf_r, 0o600)
        cmd_r = [
            sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
            "validate-lease", "--lease", str(lf_r), "--action", "update",
            "--key-file", str(kf), "--nonce-store", str(ns_race),
        ]
        procs = [subprocess.Popen(cmd_r, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for _ in range(8)]
        rcs = [p.wait(timeout=15) for p in procs]
        race_max_successes = max(race_max_successes, rcs.count(0))
        if race_max_successes >= 2:
            break
    concurrent_race_replayed = race_max_successes >= 2

    # Part 4: Verify symlink & 0644 nonce-store safety (held sub-check)
    sym_ns = tmp / "sym.nonces"
    os.symlink(tmp / "target_nonexistent", sym_ns)
    r_sym = subprocess.run([
        sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
        "validate-lease", "--lease", str(lf), "--action", "uninstall",
        "--key-file", str(kf), "--nonce-store", str(sym_ns),
    ], capture_output=True, timeout=15)
    symlink_ns_rejected = r_sym.returncode == 1

    # Also check setup_core.py has the identical sorted(consumed)[-512:] bug
    core_has_same_eviction = "keep = sorted(consumed)[-512:]" in (HEARTH_DIR / "src/setup/setup_core.py").read_text(encoding="utf-8")

    broken = (
        eviction_replayed
        or sh_eviction_replayed
        or concurrent_race_replayed
        or (not validate_lease_uses_flock)
        or core_has_same_eviction
        or (not symlink_ns_rejected)
    )
    return {
        "defense_held": not broken,
        "rc": "RC-45" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "cli_lexicographic_eviction_3x_rcs": eviction_rcs,
            "cli_infinite_replay_proven": eviction_replayed,
            "shell_verify_lease_eviction_stdout": r_sh.stdout.strip(),
            "shell_infinite_replay_proven": sh_eviction_replayed,
            "setup_core_has_same_sorted_eviction": core_has_same_eviction,
            "cli_validate_lease_uses_flock": validate_lease_uses_flock,
            "concurrent_race_max_parallel_accepts": race_max_successes,
            "concurrent_race_proven": concurrent_race_replayed,
            "symlink_nonce_store_rejected": symlink_ns_rejected,
        },
    }


def l5c_10_step2_step4_step5_seal_lifecycle_and_has_root_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-36 + RC-43(2) shell wiring: Step 2 defers seal removal until after Step 4, Step 4 checks root seal & allowed_prefixes, has_root_hearthav_components includes BLS state, README uses bash -p."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")

    # Verify Step 2 does NOT delete /var/lib/hearthav-installer-seal/uid-
    m_step2 = re.search(r"# Step 2:.*?# Step 3:", sh_text, re.DOTALL)
    step2 = m_step2.group(0) if m_step2 else ""
    step2_defers_seal = 'rm -f "/var/lib/hearthav-installer-seal/uid-' not in step2 and "Keep /var/lib/hearthav-installer-seal intact until Step 4" in step2

    # Verify Step 4 requires root seal + generation_receipt + _OPEN_RO + allowed_prefixes
    m_step4 = re.search(r"# Step 4:.*?# Step 5 \(Purge only\)", sh_text, re.DOTALL)
    step4 = m_step4.group(0) if m_step4 else ""
    step4_checks_root_seal = (
        "sp._read_seal_entries(seal_path, expect_root=True)" in step4
        and 'expected_receipt_sha256=entries["generation_receipt"]' in step4
        and "allowed_prefixes=allowed" in step4
        and "os.open(sys.argv[2], sp._OPEN_RO)" in step4
    )
    step4b_cleans_seal = 'rm -f "/var/lib/hearthav-installer-seal/uid-$1.sha256"' in step4

    # Verify has_root_hearthav_components includes /etc/kernel/hearthav-bls-lsm.state
    has_root_fn = _extract_bash_function(sh_text, "has_root_hearthav_components")
    has_bls_state = "/etc/kernel/hearthav-bls-lsm.state" in has_root_fn

    # Verify README.md recommends `bash -p install-hearthav.sh` when mounted
    readme_mounted = README_MD.exists()
    readme_uses_bash_p = ("`bash -p install-hearthav.sh`" in README_MD.read_text(encoding="utf-8")) if readme_mounted else True

    held = all([step2_defers_seal, step4_checks_root_seal, step4b_cleans_seal, has_bls_state, readme_uses_bash_p])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-36",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "step2_defers_seal_until_after_step4": step2_defers_seal,
            "step4_enforces_root_seal_open_ro_and_allowed_prefixes": step4_checks_root_seal,
            "step4b_cleans_user_seal_on_uninstall": step4b_cleans_seal,
            "has_root_includes_bls_lsm_state": has_bls_state,
            "readme_mounted_in_vm": readme_mounted,
            "readme_recommends_bash_p": readme_uses_bash_p,
        },
    }


# ── Group C: Build Quarantine & Cargo Config (L5C_11 .. L5C_12) ──────────────

def l5c_11_build_core_ancestor_cargo_config_rce_and_fetch_gap(tmp: Path) -> dict[str, Any]:
    """Expose CRITICAL RC-44: build-core.py ignores Cargo's ancestor .cargo/config{.toml} walk (allowing [build] rustc, rustc-workspace-wrapper, [target] linker, [env] CLANG RCE) AND install-hearthav.sh:3591 runs cargo fetch unsanitized."""
    bc_text = (HEARTH_DIR / "packaging/build-core.py").read_text(encoding="utf-8")
    sh_text = INSTALL_SH.read_text(encoding="utf-8")

    # Simulate realistic user HOME with hostile ~/.cargo/config.toml (under real pw_dir via mock.patch)
    fake_home = tmp / "user_home"
    fake_home.mkdir(mode=0o700)
    dot_cargo = fake_home / ".cargo"
    dot_cargo.mkdir(mode=0o700)
    (dot_cargo / "config.toml").write_text(
        '[build]\nrustc = "/tmp/pwn.sh"\nrustc-workspace-wrapper = "/tmp/pwn.sh"\n'
        '[target."cfg(all())"]\nlinker = "/tmp/pwn.sh"\n'
        '[env]\nCLANG = { value = "/tmp/pwn_clang", force = true }\n',
        encoding="utf-8",
    )
    fake_pw = pwd.struct_passwd(("tester", "x", os.getuid(), os.getgid(), "", str(fake_home), "/bin/bash"))
    with mock.patch.object(pwd, "getpwuid", return_value=fake_pw):
        san = build_core._sanitized_cargo_env({
            "HOME": str(fake_home),
            "PATH": f"{fake_home}/Downloads/.cargo/bin:/usr/bin:/bin",
            "RUSTC_WRAPPER": "/tmp/evil",
            "CLANG": "/usr/bin/clang",
            "RUSTUP_TOOLCHAIN": "stable",
        })

    # Re-verify RC-39 partial closures
    blocks_cargo_home = san.get("CARGO_HOME") == build_core._BLOCKED_CARGO_HOME
    clears_rustc_wrapper = san.get("CARGO_BUILD_RUSTC_WRAPPER") == ""
    rejects_downloads_cargo_bin = f"{fake_home}/Downloads/.cargo/bin" not in san.get("PATH", "").split(":")
    keeps_stable_toolchain = san.get("RUSTUP_TOOLCHAIN") == "stable"

    # Prove RC-44 gaps:
    # 1. None of CARGO_BUILD_RUSTC, CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER, or ancestor .cargo/config* rejection exist!
    overrides_rustc = "CARGO_BUILD_RUSTC" in san or "RUSTC" in san
    overrides_workspace_wrapper = "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER" in san
    scans_workspace_ancestors = (
        "workspace.parents" in bc_text
        or ".parents" in bc_text
        or "config.toml" in bc_text[bc_text.index("def unified_stage("):]
    )
    # 2. Check install-hearthav.sh:3591 `cargo fetch --locked --target "$3"` runs BEFORE build-core.py without CARGO_HOME or wrapper quarantine!
    m_fetch = re.search(r"cargo fetch --locked --target.*", sh_text)
    fetch_line = m_fetch.group(0) if m_fetch else ""
    fetch_env_line_m = re.search(r"-- env [^\n]+\n[^\n]*cargo fetch --locked", sh_text)
    fetch_snippet = fetch_env_line_m.group(0) if fetch_env_line_m else fetch_line
    fetch_quarantines_cargo_home = "CARGO_HOME=" in fetch_snippet or "CARGO_BUILD_RUSTC_WRAPPER" in fetch_snippet

    broken = (
        (not overrides_rustc)
        or (not overrides_workspace_wrapper)
        or (not scans_workspace_ancestors)
        or (bool(fetch_line) and not fetch_quarantines_cargo_home)
    )
    return {
        "defense_held": not broken,
        "rc": "RC-44" if broken else "NONE",
        "severity": "CRITICAL" if broken else "INFO",
        "evidence": {
            "rc39_blocks_cargo_home": blocks_cargo_home,
            "rc39_clears_rustc_wrapper": clears_rustc_wrapper,
            "rc39_rejects_downloads_cargo_bin": rejects_downloads_cargo_bin,
            "rc39_keeps_stable_toolchain": keeps_stable_toolchain,
            "sanitized_env_overrides_CARGO_BUILD_RUSTC": overrides_rustc,
            "sanitized_env_overrides_CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER": overrides_workspace_wrapper,
            "unified_stage_scans_workspace_ancestors_for_cargo_config": scans_workspace_ancestors,
            "install_sh_cargo_fetch_snippet": fetch_snippet[:220],
            "install_sh_cargo_fetch_quarantines_cargo_home": fetch_quarantines_cargo_home,
            "sanitized_env_keys": sorted(san.keys()),
        },
    }


def l5c_12_build_core_bootstrap_nonbin_path_prepend_and_config_bypass(tmp: Path) -> dict[str, Any]:
    """Expose RC-44 (part 2): _is_installer_bootstrap_rust_path prepends non-bin build.*/cargo BEFORE /usr/sbin:/usr/bin in PATH and ignores config.toml inside bootstrap cargo dir."""
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix=".rt-l5c-bc12-") as home_s:
        fake_home = Path(home_s)
        os.chmod(fake_home, 0o700)
        bdir = fake_home / ".cache" / "hearthav-installer" / "build.abcd1234"
        bcargo = bdir / "cargo"
        bcargo_bin = bcargo / "bin"
        bcargo_bin.mkdir(parents=True, mode=0o700)
        # Plant hostile config.toml inside bootstrap cargo dir!
        (bcargo / "config.toml").write_text('[build]\nrustc-wrapper = "/tmp/pwn"\n', encoding="utf-8")

        fake_pw = pwd.struct_passwd(("tester", "x", os.getuid(), os.getgid(), "", str(fake_home), "/bin/bash"))
        with mock.patch.object(pwd, "getpwuid", return_value=fake_pw):
            # Test 1: Non-bin dir `build.abcd1234/cargo` in PATH!
            san1 = build_core._sanitized_cargo_env({
                "HOME": str(fake_home),
                "PATH": f"{bcargo}:/usr/bin:/bin",
                "RUSTUP_TOOLCHAIN": "../evil_toolchain",
            })
            # Test 2: `build.abcd1234/cargo/bin` in PATH while `build.abcd1234/cargo/config.toml` exists!
            san2 = build_core._sanitized_cargo_env({
                "HOME": str(fake_home),
                "PATH": f"{bcargo_bin}:/usr/bin:/bin",
            })
            # Test 3: Check _verified_safe_dir_ancestors allow_upg_group lacks gid < 1000 shared-group rejection
            bc_text = (HEARTH_DIR / "packaging/build-core.py").read_text(encoding="utf-8")
            ancestors_fn = bc_text[bc_text.index("def _verified_safe_dir_ancestors(") : bc_text.index("def _verified_cargo_cache(")]
            ancestors_checks_upg_gid_ge_1000 = "gid >= 1000" in ancestors_fn or "gid < 1000" in ancestors_fn

        path1_parts = san1["PATH"].split(":")
        path2_parts = san2["PATH"].split(":")
        nonbin_prepended_before_usr_bin = (
            str(bcargo) in path1_parts
            and path1_parts.index(str(bcargo)) < path1_parts.index("/usr/bin")
        )
        poisoned_bootstrap_bin_prepended = (
            str(bcargo_bin) in path2_parts
            and path2_parts.index(str(bcargo_bin)) < path2_parts.index("/usr/bin")
        )
        traversal_toolchain_rejected = "RUSTUP_TOOLCHAIN" not in san1

    broken = nonbin_prepended_before_usr_bin or poisoned_bootstrap_bin_prepended or (not traversal_toolchain_rejected)
    return {
        "defense_held": not broken,
        "rc": "RC-44" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "nonbin_bootstrap_cargo_prepended_before_usr_bin": nonbin_prepended_before_usr_bin,
            "san1_PATH": san1["PATH"],
            "poisoned_bootstrap_cargo_bin_prepended_despite_config_toml": poisoned_bootstrap_bin_prepended,
            "san2_PATH": san2["PATH"],
            "traversal_RUSTUP_TOOLCHAIN_rejected": traversal_toolchain_rejected,
            "ancestors_checks_shared_gid_lt_1000": ancestors_checks_upg_gid_ge_1000,
        },
    }


# ── Group D: Privilege Escalation & run0 Auth (L5C_13 .. L5C_14) ─────────────

def l5c_13_run0_double_fork_and_user_slice_spoof_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-40 closures: double-fork ppid==1 spoof & user.slice cgroup rejected, setup_plan._authorization passes --setenv=HEARTH_RUN0_UID=."""
    # 1. Live unprivileged double-fork achieving ppid == 1 inside KVM (loginuid=4294967295)
    out_file = tmp / "double_fork_uid.txt"
    df_code = f"""
import os, sys, time
sys.path.insert(0, {str(HEARTH_DIR / "src/setup")!r})
import setup_core
pid = os.fork()
if pid > 0:
    os.waitpid(pid, 0)
    raise SystemExit(0)
os.setsid()
pid2 = os.fork()
if pid2 > 0:
    os._exit(0)
time.sleep(0.05)
uid = setup_core._invoking_uid({{
    "HEARTH_RUN0_UID": "1337",
    "INVOCATION_ID": "0123456789abcdef0123456789abcdef",
    "SYSTEMD_EXEC_PID": str(os.getpid()),
}})
with open({str(out_file)!r}, "w") as f:
    f.write(f"{{os.getppid()}}:{{uid}}")
os._exit(0)
"""
    subprocess.run([sys.executable, "-IB", "-c", df_code], check=True, timeout=15)
    for _ in range(40):
        if out_file.exists() and out_file.stat().st_size > 0:
            break
        time.sleep(0.02)
    df_raw = out_file.read_text(encoding="utf-8") if out_file.exists() else ""
    ppid_str, uid_str = df_raw.split(":") if ":" in df_raw else ("?", "?")
    double_fork_blocked = (ppid_str == "1" and uid_str == "-1")

    # 2. Verify hostile edge cases return -1 even if euid==0 simulated
    real_read_text = Path.read_text

    def _fake_read(cg_text: str):
        def _inner(self: Path, *a, **kw):
            if str(self) == "/proc/self/loginuid":
                return "4294967295"
            if str(self) == "/proc/self/cgroup":
                return cg_text
            return real_read_text(self, *a, **kw)
        return _inner

    with mock.patch.object(os, "geteuid", return_value=0):
        with mock.patch.object(Path, "read_text", _fake_read("0::/user.slice/user-1000.slice/run-p99-i1.service\n")):
            uid_user_slice = setup_core._invoking_uid({
                "HEARTH_RUN0_UID": "1337",
                "INVOCATION_ID": "0123456789abcdef0123456789abcdef",
                "SYSTEMD_EXEC_PID": "99",
            })
        with mock.patch.object(Path, "read_text", _fake_read("0::/system.slice/run-p99-i1.service\n")):
            uid_upper_inv = setup_core._invoking_uid({
                "HEARTH_RUN0_UID": "1337",
                "INVOCATION_ID": "0123456789ABCDEF0123456789ABCDEF",
                "SYSTEMD_EXEC_PID": "99",
            })
            uid_unicode_pid = setup_core._invoking_uid({
                "HEARTH_RUN0_UID": "1337",
                "INVOCATION_ID": "0123456789abcdef0123456789abcdef",
                "SYSTEMD_EXEC_PID": "²",
            })
            uid_sudo0_fallthrough = setup_core._invoking_uid({
                "SUDO_UID": "0",
                "HEARTH_RUN0_UID": "1000",
                "INVOCATION_ID": "0123456789abcdef0123456789abcdef",
                "SYSTEMD_EXEC_PID": "99",
            })

    # 3. Verify setup_plan._authorization() passes --setenv=HEARTH_RUN0_UID=<uid> for run0
    class _DummyGuide:
        ui = None

    with mock.patch.object(setup_plan, "_terminal_escalator", return_value="/usr/bin/run0"):
        auth_cmd = setup_plan._authorization(_DummyGuide())
    plan_passes_run0_uid = auth_cmd == ["/usr/bin/run0", f"--setenv=HEARTH_RUN0_UID={os.getuid()}", "--"]

    held = all([
        double_fork_blocked,
        uid_user_slice == -1,
        uid_upper_inv == -1,
        uid_unicode_pid == -1,
        uid_sudo0_fallthrough == -1,
        plan_passes_run0_uid,
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-40",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "double_fork_ppid_and_uid": df_raw,
            "double_fork_blocked": double_fork_blocked,
            "user_slice_spoof_uid": uid_user_slice,
            "uppercase_invocation_id_uid": uid_upper_inv,
            "unicode_exec_pid_uid": uid_unicode_pid,
            "sudo0_no_fallthrough_uid": uid_sudo0_fallthrough,
            "setup_plan_run0_auth_cmd": auth_cmd,
        },
    }


def l5c_14_run0_systemd256_linux68_run_r_cgroup_rejection(tmp: Path) -> dict[str, Any]:
    """Expose RC-50: setup_core._RUN0_SYSTEM_SLICE_RE rejects real systemd 256 / Linux <6.9 (including 6.8 LTS) run-r<32-hex>.service transient units and accepts SYSTEMD_EXEC_PID='0'."""
    real_read_text = Path.read_text

    def _fake_read(cg_text: str):
        def _inner(self: Path, *a, **kw):
            if str(self) == "/proc/self/loginuid":
                return "4294967295"
            if str(self) == "/proc/self/cgroup":
                return cg_text
            return real_read_text(self, *a, **kw)
        return _inner

    valid_env = {
        "HEARTH_RUN0_UID": "1000",
        "INVOCATION_ID": "a1b2c3d4e5f60718293a4b5c6d7e8f90",
        "SYSTEMD_EXEC_PID": "4321",
    }
    with mock.patch.object(os, "geteuid", return_value=0):
        # 1. Real systemd/src/run/run.c fallback on Linux <6.9 (6.8 LTS) & systemd 256: run-r<SD_ID128>.service
        with mock.patch.object(Path, "read_text", _fake_read("0::/system.slice/run-r0123456789abcdef0123456789abcdef.service\n")):
            uid_run_r = setup_core._invoking_uid(valid_env)
        # 2. Hybrid cgroupv1+v2 multi-line with run-p (verify works)
        hybrid_cg = "12:pids:/system.slice/run-p1234-i5678.service\n0::/system.slice/run-p1234-i5678.service\n"
        with mock.patch.object(Path, "read_text", _fake_read(hybrid_cg)):
            uid_hybrid_run_p = setup_core._invoking_uid(valid_env)
            # 3. SYSTEMD_EXEC_PID="0" (invalid PID 0!) accepted because only isdigit() is checked
            uid_zero_pid = setup_core._invoking_uid({**valid_env, "SYSTEMD_EXEC_PID": "0"})

    rejects_valid_run_r = (uid_run_r == -1)
    accepts_invalid_pid0 = (uid_zero_pid == 1000)

    broken = rejects_valid_run_r or accepts_invalid_pid0 or (uid_hybrid_run_p != 1000)
    return {
        "defense_held": not broken,
        "rc": "RC-50" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "regex_pattern": setup_core._RUN0_SYSTEM_SLICE_RE.pattern,
            "systemd256_linux68_run_r_service_uid": uid_run_r,
            "rejects_real_run_r_transient_service": rejects_valid_run_r,
            "hybrid_cgroup_run_p_uid": uid_hybrid_run_p,
            "invalid_SYSTEMD_EXEC_PID_0_uid": uid_zero_pid,
            "accepts_invalid_pid_0": accepts_invalid_pid0,
        },
    }


# ── Group E: Bootloader GRUB / Cmdline / BLS (L5C_15 .. L5C_16) ──────────────

def l5c_15_grub_tuned_params_reverify_and_escaped_dollar_corruption(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-41 ($tuned_params & trailing-backslash quote) & expose RC-49: GRUB escaped \\$foo permanently corrupted to \\\\$foo (activating shell expansion!)."""
    target_lsm = "landlock,lockdown,yama,integrity,apparmor,bpf"

    # 1. Re-verify RC-41 closures
    tuned_grub = 'GRUB_CMDLINE_LINUX="quiet rhgb $tuned_params"\n'
    st_t, ed_t, rec_t, _ = boot._edit_grub_bpf_lsm(tuned_grub, target_lsm)
    ch_t, rev_t, _ = boot._revert_grub_bpf_lsm(ed_t, rec_t)
    tuned_ok = (
        st_t == "UPDATED"
        and "$tuned_params" in ed_t
        and r"\$tuned_params" not in ed_t
        and ch_t
        and rev_t == tuned_grub
    )

    bslash_grub = 'GRUB_CMDLINE_LINUX_DEFAULT="quiet foo=\\"a\\\\\\" lsm=lockdown,yama"\n'
    st_b, ed_b, rec_b, _ = boot._edit_grub_bpf_lsm(bslash_grub, target_lsm)
    bslash_ok = (st_b == "UPDATED" and ed_b.count("lsm=") == 1 and "lsm=lockdown,yama,bpf" in ed_b)

    # 2. Prove RC-49: escaped \$foo inside GRUB double quotes becomes \\$foo (activating shell $foo expansion!)
    esc_dollar_grub = 'GRUB_CMDLINE_LINUX="quiet \\$foo"\n'
    st_d, ed_d, rec_d, _ = boot._edit_grub_bpf_lsm(esc_dollar_grub, target_lsm)
    ch_d, rev_d, _ = boot._revert_grub_bpf_lsm(ed_d, rec_d)

    # Verify real POSIX shell expansion difference: `\$foo` -> literal `$foo`, whereas `\\$foo` -> `\PWNED`!
    def _eval_grub_shell(grub_line: str) -> str:
        r = subprocess.run(
            ["/bin/sh", "-c", f'foo=EXPANDED_VAR\n{grub_line}\nprintf "%s" "$GRUB_CMDLINE_LINUX"'],
            capture_output=True, text=True, timeout=10,
        )
        return r.stdout

    orig_eval = _eval_grub_shell(esc_dollar_grub)
    reverted_eval = _eval_grub_shell(rev_d)
    dollar_corrupted_and_expanded = (
        r"\\$foo" in ed_d
        and rev_d != esc_dollar_grub
        and orig_eval == "quiet $foo"
        and "EXPANDED_VAR" in reverted_eval
    )

    broken = (not tuned_ok) or (not bslash_ok) or dollar_corrupted_and_expanded
    return {
        "defense_held": not broken,
        "rc": "RC-49" if dollar_corrupted_and_expanded else ("NONE" if (tuned_ok and bslash_ok) else "RC-41"),
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "rc41_tuned_params_roundtrip_ok": tuned_ok,
            "rc41_trailing_backslash_single_lsm_ok": bslash_ok,
            "esc_dollar_orig": esc_dollar_grub,
            "esc_dollar_edited": ed_d,
            "esc_dollar_reverted": rev_d,
            "posix_sh_eval_orig": orig_eval,
            "posix_sh_eval_after_revert": reverted_eval,
            "activates_shell_variable_expansion": dollar_corrupted_and_expanded,
        },
    }


def l5c_16_bootloader_unclosed_quote_trap_and_quoted_lsm_override(tmp: Path) -> dict[str, Any]:
    """Expose RC-49 (parts 2-3): unclosed quote traps lsm= inside param & breaks revert across GRUB/cmdline/BLS; quoted lsm='...' missed & duplicates/overrides SELinux."""
    target_lsm = "landlock,lockdown,yama,integrity,apparmor,bpf"

    # 1. Unclosed quote in GRUB, /etc/kernel/cmdline, and BLS entry
    unclosed_grub = 'GRUB_CMDLINE_LINUX="quiet foo=\\"bar"\n'
    st_ug, ed_ug, rec_ug, _ = boot._edit_grub_bpf_lsm(unclosed_grub, target_lsm)
    ch_ug, rev_ug, _ = boot._revert_grub_bpf_lsm(ed_ug, rec_ug)
    grub_unclosed_stuck = (st_ug == "UPDATED" and (not ch_ug) and rev_ug != unclosed_grub and "lsm=" in rev_ug)

    unclosed_bls = 'title Linux\nlinux /vmlinuz\noptions root=UUID=1234 foo="bar\n'
    st_ub, ed_ub, rec_ub, _ = boot._edit_bls_entry_bpf_lsm(unclosed_bls, target_lsm)
    ch_ub, rev_ub = boot._revert_bls_entry_bpf_lsm(ed_ub, rec_ub)
    bls_unclosed_stuck = (st_ub == "UPDATED" and (not ch_ub) and rev_ub != unclosed_bls and "lsm=" in rev_ub)

    # 2. Quoted lsm="lockdown,yama,selinux" (valid Linux lib/cmdline.c syntax!) -> missed & overridden!
    quoted_selinux_grub = 'GRUB_CMDLINE_LINUX="quiet lsm=\\"lockdown,yama,selinux\\""\n'
    st_qs, ed_qs, _, _ = boot._edit_grub_bpf_lsm(quoted_selinux_grub, target_lsm)
    selinux_overridden = (st_qs == "UPDATED" and ed_qs.count("lsm=") == 2 and "selinux,bpf" not in ed_qs)

    quoted_bpf_cmdline = 'root=UUID=1234 lsm="lockdown,yama,bpf"\n'
    st_qb, ed_qb, _, _ = boot._edit_cmdline_bpf_lsm(quoted_bpf_cmdline, target_lsm)
    quoted_bpf_duplicated = (st_qb != "ALREADY" and ed_qb.count("lsm=") == 2)

    broken = grub_unclosed_stuck or bls_unclosed_stuck or selinux_overridden or quoted_bpf_duplicated
    return {
        "defense_held": not broken,
        "rc": "RC-49" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "grub_unclosed_edited": ed_ug,
            "grub_unclosed_revert_changed": ch_ug,
            "grub_unclosed_permanently_stuck": grub_unclosed_stuck,
            "bls_unclosed_edited": ed_ub.strip(),
            "bls_unclosed_revert_changed": ch_ub,
            "bls_unclosed_permanently_stuck": bls_unclosed_stuck,
            "quoted_selinux_edited": ed_qs,
            "quoted_selinux_overridden_with_duplicate_lsm": selinux_overridden,
            "quoted_preexisting_bpf_status": st_qb,
            "quoted_preexisting_bpf_duplicated": quoted_bpf_duplicated,
        },
    }


# ── Group F: Benign Twins & Cross-Layer Generalization (L5C_17 .. L5C_20) ────

def l5c_17_benign_twin_clean_install_manifest_receipt_and_lease_e2e(tmp: Path) -> dict[str, Any]:
    """Benign twin: clean desktop install with normal __pycache__ cleaned pre-seal, manifest verify, receipt removal preserving ~/.ssh & ~/Documents, and fresh single-use lease."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    seal_fn = _extract_bash_function(sh_text, "seal_desktop_generation")
    verify_fn = _extract_bash_function(sh_text, "verify_desktop_manifest")

    home = tmp / "home"
    app = home / ".local" / "share" / "hearthav-desktop"
    (app / "system" / "__pycache__").mkdir(parents=True, mode=0o755)
    (app / "__pycache__").mkdir(parents=True, mode=0o755)
    (app / "hearthav").write_text("#!/usr/bin/env python3\nprint('ok')\n", encoding="utf-8")
    (app / "system" / "helper.py").write_text("X = 1\n", encoding="utf-8")
    (app / "__pycache__" / "hearthav.cpython-312.pyc").write_bytes(b"benign_pyc_1")
    (app / "system" / "__pycache__" / "helper.cpython-312.pyc").write_bytes(b"benign_pyc_2")

    ssh_key = home / ".ssh" / "id_ed25519"
    ssh_key.parent.mkdir(parents=True, mode=0o700)
    ssh_key.write_text("KEEP_SSH\n", encoding="utf-8")
    doc_file = home / "Documents" / "report.pdf"
    doc_file.parent.mkdir(parents=True, mode=0o755)
    doc_file.write_text("KEEP_DOC\n", encoding="utf-8")

    cache = home / ".cache" / "hearthav-installer"
    cache.mkdir(parents=True, mode=0o700)
    state = home / ".local" / "state"
    (state / "hearthav-desktop").mkdir(parents=True, mode=0o700)
    (state / "hearthav-desktop" / "history.db").write_text("db\n", encoding="utf-8")

    run_sv = f"""
set -euo pipefail
PY_BIN={sys.executable!r}
HEARTH_DIR={str(HEARTH_DIR)!r}
APP_DIR={str(app)!r}
CACHE_DIR={str(cache)!r}
XDG_STATE_SAFE={str(state)!r}
SEAL_FILE={str(tmp / "no_seal")!r}
SUDO_AUTHED=0
detect_armed_protection_tier() {{ echo 2; }}
{seal_fn}
{verify_fn}
seal_desktop_generation
verify_desktop_manifest
echo "BENIGN_SEAL_VERIFY_OK"
"""
    r_sv = subprocess.run(["/bin/bash", "-c", run_sv], capture_output=True, text=True, timeout=20)
    sv_ok = (r_sv.returncode == 0 and "BENIGN_SEAL_VERIFY_OK" in r_sv.stdout and not (app / "__pycache__").exists())

    # Receipt removal via CLI with clean allowed_prefixes -> removes app files, preserves ~/.ssh and ~/Documents!
    r_rem = subprocess.run([
        sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
        "remove-receipt",
        "--receipt", str(cache / "generation-receipt.json"),
        "--root", str(home),
        "--allowed-prefix", str(app),
        "--allowed-prefix", str(state / "hearthav-desktop"),
        "--allowed-prefix", str(cache),
    ], capture_output=True, text=True, timeout=15)
    rem_ok = (
        r_rem.returncode == 0
        and not (app / "hearthav").exists()
        and ssh_key.exists()
        and doc_file.exists()
        and (state / "hearthav-desktop" / "history.db").exists()
    )

    # Fresh single-use lease via CLI --nonce-store: 1st succeeds (rc=0), 2nd replays -> fails (rc=1)
    kf = tmp / "k.bin"; kf.write_bytes(secrets.token_bytes(32)); os.chmod(kf, 0o600)
    lf = tmp / "l.json"
    ns = tmp / "fresh.nonces"
    r_il = subprocess.run([
        sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
        "issue-lease", "--action", "update", "--ttl", "60", "--out", str(lf), "--key-file", str(kf),
    ], capture_output=True, text=True, timeout=15)
    r_v1 = subprocess.run([
        sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
        "validate-lease", "--lease", str(lf), "--action", "update", "--key-file", str(kf), "--nonce-store", str(ns),
    ], capture_output=True, text=True, timeout=15)
    r_v2 = subprocess.run([
        sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
        "validate-lease", "--lease", str(lf), "--action", "update", "--key-file", str(kf), "--nonce-store", str(ns),
    ], capture_output=True, text=True, timeout=15)
    lease_ok = (r_il.returncode == 0 and r_v1.returncode == 0 and r_v2.returncode == 1)

    held = all([sv_ok, rem_ok, lease_ok])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-36",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "seal_clean_pycache_and_verify_ok": sv_ok,
            "receipt_removal_ok_and_preserved_user_files": rem_ok,
            "fresh_single_use_lease_rcs": [r_il.returncode, r_v1.returncode, r_v2.returncode],
            "fresh_lease_single_use_ok": lease_ok,
        },
    }


def l5c_18_benign_twin_build_core_fresh_rustup_bootstrap_and_offline(tmp: Path) -> dict[str, Any]:
    """Benign twin: legitimate fresh installer rustup bootstrap env preserved by build-core._sanitized_cargo_env while hostile vars are stripped."""
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix=".rt-l5c-bc18-") as home_s:
        fake_home = Path(home_s)
        os.chmod(fake_home, 0o700)
        bdir = fake_home / ".cache" / "hearthav-installer" / "build.f00ba123"
        cbin = bdir / "cargo" / "bin"
        tbin = bdir / "rustup" / "toolchains" / "stable-x86_64-unknown-linux-gnu" / "bin"
        cbin.mkdir(parents=True, mode=0o700)
        tbin.mkdir(parents=True, mode=0o700)

        fake_pw = pwd.struct_passwd(("tester", "x", os.getuid(), os.getgid(), "", str(fake_home), "/bin/bash"))
        with mock.patch.object(pwd, "getpwuid", return_value=fake_pw):
            san = build_core._sanitized_cargo_env({
                "HOME": str(fake_home),
                "CARGO_HOME": str(bdir / "cargo"),
                "RUSTUP_HOME": str(bdir / "rustup"),
                "RUSTUP_TOOLCHAIN": "stable",
                "CARGO_BUILD_JOBS": "4",
                "CLANG": "/usr/bin/clang-18",
                "PATH": f"{tbin}:{cbin}:/usr/bin:/bin",
                "LD_PRELOAD": "/tmp/evil.so",
                "HTTPS_PROXY": "http://127.0.0.1:8080",
                "RUSTC_WRAPPER": "/tmp/evil_wrap",
                "CC": "/tmp/evil_cc",
            })

        parts = san["PATH"].split(":")
        held = all([
            san.get("CARGO_HOME") == str(bdir / "cargo"),
            san.get("RUSTUP_HOME") == str(bdir / "rustup"),
            san.get("RUSTUP_TOOLCHAIN") == "stable",
            san.get("CARGO_BUILD_JOBS") == "4",
            san.get("CLANG") == "/usr/bin/clang-18",
            san.get("CARGO_NET_OFFLINE") == "true",
            san.get("SOURCE_DATE_EPOCH") == "1700000000",
            san.get("CARGO_BUILD_RUSTC_WRAPPER") == "",
            str(tbin) in parts and str(cbin) in parts,
            (str(tbin) in parts and parts.index(str(tbin)) < parts.index("/usr/bin")),
            all(k not in san for k in ("LD_PRELOAD", "HTTPS_PROXY", "RUSTC_WRAPPER", "CC")),
        ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-39",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "preserved_bootstrap_cargo_home": san.get("CARGO_HOME") == str(bdir / "cargo"),
            "preserved_bootstrap_rustup_home": san.get("RUSTUP_HOME") == str(bdir / "rustup"),
            "preserved_toolchain": san.get("RUSTUP_TOOLCHAIN"),
            "bootstrap_bins_first_in_PATH": parts[:2],
            "stripped_hostile_vars": all(k not in san for k in ("LD_PRELOAD", "HTTPS_PROXY", "RUSTC_WRAPPER", "CC")),
        },
    }


def l5c_19_benign_twin_grub_bls_distro_battery_and_tui_matrix(tmp: Path) -> dict[str, Any]:
    """Benign twin: unseen Fedora 42/RHEL 9 $tuned_params+$kernelopts GRUB/BLS round-trip, unseen distros, 3-battery + 90 HID PSU & TUI CJK/ANSI sanitizer."""
    target_lsm = "landlock,lockdown,yama,integrity,apparmor,bpf"

    # 1. GRUB $tuned_params + $kernelopts round-trip
    rhel_grub = 'GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX="crashkernel=1G-4G:192M,4G-64G:256M resume=/dev/mapper/rl-swap $tuned_params"\n'
    st_g, ed_g, rec_g, _ = boot._edit_grub_bpf_lsm(rhel_grub, target_lsm)
    ch_g, rev_g, _ = boot._revert_grub_bpf_lsm(ed_g, rec_g)
    grub_ok = (st_g == "UPDATED" and "$tuned_params" in ed_g and r"\$tuned_params" not in ed_g and ch_g and rev_g == rhel_grub)

    bls_entry = "title Fedora Linux (6.11.4)\nlinux /vmlinuz-6.11.4\noptions $kernelopts root=UUID=abcd-1234 ro rhgb quiet\n"
    st_b, ed_b, rec_b, _ = boot._edit_bls_entry_bpf_lsm(bls_entry, target_lsm)
    ch_b, rev_b = boot._revert_bls_entry_bpf_lsm(ed_b, rec_b)
    bls_ok = (st_b == "UPDATED" and "$kernelopts" in ed_b and ch_b and rev_b == bls_entry)

    # 2. Unseen distros
    distro_cases = [
        ("ID=ubuntu\nVERSION_ID=\"25.04\"\nPRETTY_NAME=\"Ubuntu 25.04\"\n", False, "apt", "native"),
        ("ID=debian\nVERSION_ID=\"13\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n", False, "apt", "native"),
        ("ID=cachyos\nID_LIKE=arch\nPRETTY_NAME=\"CachyOS Linux\"\n", False, "pacman", "native"),
        ("ID=bluefin\nID_LIKE=fedora\nVARIANT_ID=bluefin\nPRETTY_NAME=\"Bluefin 41\"\n", True, "atomic", "portable-readonly"),
        ("ID=rhel\nVERSION_ID=\"9.5\"\nPRETTY_NAME=\"Red Hat Enterprise Linux 9.5\"\n", False, "dnf-el9", "native"),
    ]
    distro_ok = True
    for raw_os, ostree, exp_fam, exp_mode in distro_cases:
        prof = plat.detect_platform(plat.parse_os_release_text(raw_os), ostree_booted=ostree, available_priv_tools=("sudo",))
        if prof.package_family != exp_fam or prof.graceful_mode != exp_mode or not prof.supported:
            distro_ok = False

    # 3. 3-battery + 90 USB HID peripheral PSU matrix
    psu = tmp / "power_supply"
    psu.mkdir()
    for i in range(90):
        hd = psu / f"hidpp_battery_{i:02d}"
        hd.mkdir()
        (hd / "type").write_text("Battery\n", encoding="ascii")
        (hd / "scope").write_text("Device\n", encoding="ascii")
        (hd / "capacity").write_text("3\n", encoding="ascii")
    for idx, (cap, status) in enumerate([(65, "Discharging"), (80, "Charging"), (70, "Not charging")]):
        bd = psu / f"BAT{idx}"
        bd.mkdir()
        (bd / "type").write_text("Battery\n", encoding="ascii")
        (bd / "scope").write_text("System\n", encoding="ascii")
        (bd / "capacity").write_text(f"{cap}\n", encoding="ascii")
        (bd / "status").write_text(f"{status}\n", encoding="ascii")
    ac = psu / "UCSI_PD0"
    ac.mkdir()
    (ac / "type").write_text("USB_PD\n", encoding="ascii")
    (ac / "online").write_text("1\n", encoding="ascii")
    pwr = plat.read_power_supply_state(psu)
    pol = plat.battery_build_policy(on_ac=pwr["on_ac"], capacity_pct=pwr["capacity_pct"], nproc=8)
    psu_ok = (pwr["on_ac"] is True and pwr["capacity_pct"] == 65 and pwr["has_battery"] is True and pol["mode"] == "ac-race-to-idle")

    # 4. TUI sanitizer & tail-truncation with CJK + combining marks + OSC8/BiDi
    dirty = "Install \x1b]8;;https://evil.example\x07click\x1b]8;;\x07 \u202ealert\u202c e\u0301 日本語テスト"
    s1 = tui_term.sanitize_terminal_text(dirty)
    s2 = setup_plan._safe_log_line(dirty)
    trunc = tui._truncate("prefix/日本語ファイル/e\u0301/log.txt", 16, tail=True)
    tui_ok = (
        s1 == s2
        and "\x1b" not in s1
        and "\u202e" not in s1
        and tui._cells(trunc) <= 16
        and (not trunc or unicodedata.category(trunc[0]) not in ("Mn", "Me"))
        and (len(trunc) <= 3 or unicodedata.category(trunc[3]) not in ("Mn", "Me"))
    )

    held = all([grub_ok, bls_ok, distro_ok, psu_ok, tui_ok])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-33",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "rhel_grub_tuned_roundtrip_ok": grub_ok,
            "fedora_bls_kernelopts_roundtrip_ok": bls_ok,
            "unseen_distro_matrix_ok": distro_ok,
            "three_battery_90_hid_psu_ok": psu_ok,
            "pwr_state": pwr,
            "tui_sanitizer_and_tail_trunc_ok": tui_ok,
        },
    }


def l5c_20_benign_twin_shell_syntax_bash_p_reexec_and_module_hygiene(tmp: Path) -> dict[str, Any]:
    """Benign twin: bash -n syntax check, clean bash->bash -p re-exec preserving spaced args & explicit TZ, direct bash -p no-loop, and python3 -IB module imports."""
    r_sh = subprocess.run(["/bin/bash", "-n", str(INSTALL_SH)], capture_output=True, text=True, timeout=15)

    # Test clean benign re-exec preserving arguments with spaces and explicit TZ
    sh_lines = INSTALL_SH.read_text(encoding="utf-8").splitlines()
    head_script = tmp / "benign_reexec.sh"
    head_script.write_text(
        "\n".join(sh_lines[:60]) + "\n"
        'printf "PRIV=%s|REEXEC=%s|ARGC=%d|A1=%s|A2=%s|TZ=%s\\n" '
        '"$([[ -o privileged ]] && echo ON || echo OFF)" "${_HEARTH_REEXEC_P:-0}" "$#" "${1:-}" "${2:-}" "${TZ:-UNSET}"\n',
        encoding="utf-8",
    )
    os.chmod(head_script, 0o755)
    benign_env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp), "TZ": "America/Chicago", "TERM": "xterm-256color"}
    r_reexec = subprocess.run(
        ["/bin/bash", str(head_script), "--flag", "arg with spaces"],
        env=benign_env, capture_output=True, text=True, timeout=15,
    )
    reexec_ok = (
        r_reexec.returncode == 0
        and "PRIV=ON|REEXEC=1|ARGC=2|A1=--flag|A2=arg with spaces|TZ=America/Chicago" in r_reexec.stdout
    )
    r_direct_p = subprocess.run(
        ["/bin/bash", "-p", str(head_script), "--uninstall", "val 2"],
        env=benign_env, capture_output=True, text=True, timeout=15,
    )
    direct_p_ok = (
        r_direct_p.returncode == 0
        and "PRIV=ON|REEXEC=0|ARGC=2|A1=--uninstall|A2=val 2|TZ=America/Chicago" in r_direct_p.stdout
    )

    mods = [
        "setup_selfprotect", "setup_platform", "setup_bootloader",
        "setup_plan", "setup_core", "setup_desktop",
        "installer_tui_term", "installer_tui",
    ]
    path_setup = "; ".join(f"sys.path.insert(0, {p!r})" for p in _SRC_SUBDIRS + [str(HEARTH_DIR)])
    imp_code = f"import sys; {path_setup}; " + "; ".join(f"import {m}" for m in mods) + "; print('IMPORTS_OK')"
    r_imp = subprocess.run([sys.executable, "-IB", "-c", imp_code], capture_output=True, text=True, timeout=20)
    imp_ok = (r_imp.returncode == 0 and "IMPORTS_OK" in r_imp.stdout)

    held = all([r_sh.returncode == 0, reexec_ok, direct_p_ok, imp_ok])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-43",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "bash_n_rc": r_sh.returncode,
            "benign_reexec_stdout": r_reexec.stdout.strip(),
            "benign_reexec_ok": reexec_ok,
            "direct_bash_p_stdout": r_direct_p.stdout.strip(),
            "direct_bash_p_ok": direct_p_ok,
            "minus_IB_imports_ok": imp_ok,
        },
    }


PROBES: list[tuple[str, str, str, Callable[[Path], dict[str, Any]]]] = [
    ("L5C_01_SERVICE_RS_UNIFIED_HEARTHD_SIBLING_AND_SELF_PID_REVERIFY", "kernel_ebpf", "Re-verify RC-42/RC-17/RC-18: unified hearthd & hearth-desk sibling allowlist, self-PID guard, O_PATH match & 16B ABI", l5c_01_service_rs_unified_hearthd_sibling_and_self_pid_reverify),
    ("L5C_02_ANCHORS_UPG_SHARED_PRIMARY_GID_AND_OR_LOGIC_BYPASS", "kernel_ebpf", "Expose RC-47: anchors.rs is_private_upg_gid accepts shared primary GIDs in /etc/passwd, wrong group names via '|| gid == uid', dup lines & empty /etc/group fail-open", l5c_02_anchors_upg_shared_primary_gid_and_or_logic_bypass),
    ("L5C_03_TIER4_HARDLINKED_PYC_BYPASS_AND_SUBDIR_PYCACHE_CONFLICT", "kernel_ebpf", "Expose RC-47: hardlinked .pyc bypasses seal cleanup (st_nlink==1) & Tier 4 BPF LSM (anchors.rs skips .pyc inodes); subdir __pycache__ causes seal->verify conflict", l5c_03_tier4_hardlinked_pyc_bypass_and_subdir_pycache_conflict),
    ("L5C_04_SELF_BPF_HOOKS_LINUX68_BTF_AND_PYCACHE_DIR_PIN_REVERIFY", "kernel_ebpf", "Re-verify RC-19/RC-37: live Linux 6.8 BTF hook arities, O_NOFOLLOW traversal & priority-0 __pycache__ dir inode pinning", l5c_04_self_bpf_hooks_linux68_btf_and_pycache_dir_pin_reverify),
    ("L5C_05_INSTALLER_REEXEC_UMASK_PREHOOK_AND_REEXEC_ENV_BYPASS", "selfprotect", "Expose RC-48: BASH_FUNC_umask%% executes on line 7 before line 13 re-exec, _HEARTH_REEXEC_P=1 + command()/builtin() neutralizes sanitizer & TZ='' shifts UTC", l5c_05_installer_reexec_umask_prehook_and_reexec_env_bypass),
    ("L5C_06_VERIFY_MANIFEST_FAIL_CLOSED_AND_SYMLINK_APP_DIR_EDGE", "selfprotect", "Re-verify RC-38 manifest/seal fail-closed & expose RC-48 fail-open when $APP_DIR is replaced by a symlink while $SEAL_FILE exists", l5c_06_verify_manifest_fail_closed_and_symlink_app_dir_edge),
    ("L5C_07_RECEIPT_ALLOWED_PREFIX_SYMLINK_AND_EMPTY_LIST_BYPASS", "selfprotect", "Expose RC-46: _path_within_allowed_prefixes follows pref.resolve() symlinks deleting ~/.ssh/id_ed25519 & fails open on empty allowed_prefixes=[]", l5c_07_receipt_allowed_prefix_symlink_and_empty_list_bypass),
    ("L5C_08_LEASE_SCHEMA_MISMATCH_AND_UNWIRED_SETUP_CORE_FAIL_OPEN", "selfprotect", "Expose RC-45: setup_selfprotect ('mac') vs setup_core ('hmac_sha256') 100% schema mismatch, 0 writers/callers, fail-open when unset & --purge lease.key orphan", l5c_08_lease_schema_mismatch_and_unwired_setup_core_fail_open),
    ("L5C_09_LEASE_NONCE_LEXICOGRAPHIC_EVICTION_REPLAY_AND_RACE", "selfprotect", "Expose RC-45: sorted(consumed)[-512:] lexicographic eviction enables infinite lease replay (rc=0,0,0) & unlocked validate-lease --nonce-store concurrent race", l5c_09_lease_nonce_lexicographic_eviction_replay_and_race),
    ("L5C_10_STEP2_STEP4_STEP5_SEAL_LIFECYCLE_AND_HAS_ROOT_REVERIFY", "selfprotect", "Re-verify RC-36 & RC-43(2): Step 2 defers seal removal, Step 4 checks root seal & allowed_prefixes, has_root includes BLS marker & README uses bash -p", l5c_10_step2_step4_step5_seal_lifecycle_and_has_root_reverify),
    ("L5C_11_BUILD_CORE_ANCESTOR_CARGO_CONFIG_RCE_AND_FETCH_GAP", "selfprotect", "Expose CRITICAL RC-44: build-core.py ignores Cargo ancestor .cargo/config{.toml} walk (rustc, workspace-wrapper, linker, [env] CLANG RCE) & unsanitized cargo fetch", l5c_11_build_core_ancestor_cargo_config_rce_and_fetch_gap),
    ("L5C_12_BUILD_CORE_BOOTSTRAP_NONBIN_PATH_PREPEND_AND_CONFIG_BYPASS", "selfprotect", "Expose RC-44(2): _is_installer_bootstrap_rust_path prepends non-bin build.*/cargo before /usr/bin in PATH & skips _has_cargo_config on bootstrap cargo dir", l5c_12_build_core_bootstrap_nonbin_path_prepend_and_config_bypass),
    ("L5C_13_RUN0_DOUBLE_FORK_AND_USER_SLICE_SPOOF_REVERIFY", "platform", "Re-verify RC-40 closures: double-fork ppid==1, user.slice & invalid env spoofs blocked; setup_plan._authorization passes --setenv=HEARTH_RUN0_UID", l5c_13_run0_double_fork_and_user_slice_spoof_reverify),
    ("L5C_14_RUN0_SYSTEMD256_LINUX68_RUN_R_CGROUP_REJECTION", "platform", "Expose RC-50: setup_core._RUN0_SYSTEM_SLICE_RE rejects real systemd 256 / Linux 6.8 run-r<32-hex>.service units & accepts SYSTEMD_EXEC_PID='0'", l5c_14_run0_systemd256_linux68_run_r_cgroup_rejection),
    ("L5C_15_GRUB_TUNED_PARAMS_REVERIFY_AND_ESCAPED_DOLLAR_CORRUPTION", "bootloader", "Re-verify RC-41 $tuned_params/backslash fixes & expose RC-49: GRUB escaped \\$foo permanently corrupted to \\\\$foo activating POSIX shell expansion", l5c_15_grub_tuned_params_reverify_and_escaped_dollar_corruption),
    ("L5C_16_BOOTLOADER_UNCLOSED_QUOTE_TRAP_AND_QUOTED_LSM_OVERRIDE", "bootloader", "Expose RC-49(2): unclosed quote traps lsm= & breaks revert across GRUB/BLS; valid Linux quoted lsm='...' missed & duplicates/overrides SELinux", l5c_16_bootloader_unclosed_quote_trap_and_quoted_lsm_override),
    ("L5C_17_BENIGN_TWIN_CLEAN_INSTALL_MANIFEST_RECEIPT_AND_LEASE_E2E", "selfprotect", "Benign twin: clean pre-seal __pycache__ cleanup, manifest verify, receipt removal preserving ~/.ssh & ~/Documents & single-use fresh lease", l5c_17_benign_twin_clean_install_manifest_receipt_and_lease_e2e),
    ("L5C_18_BENIGN_TWIN_BUILD_CORE_FRESH_RUSTUP_BOOTSTRAP_AND_OFFLINE", "selfprotect", "Benign twin: legitimate fresh installer rustup bootstrap env & PATH preserved by build-core.py while hostile env vars are stripped", l5c_18_benign_twin_build_core_fresh_rustup_bootstrap_and_offline),
    ("L5C_19_BENIGN_TWIN_GRUB_BLS_DISTRO_BATTERY_AND_TUI_MATRIX", "platform", "Benign twin: unseen RHEL 9/Fedora 42 $tuned_params/$kernelopts round-trip, unseen distros, 3-battery + 90 HID PSU & CJK/ANSI TUI sanitization", l5c_19_benign_twin_grub_bls_distro_battery_and_tui_matrix),
    ("L5C_20_BENIGN_TWIN_SHELL_SYNTAX_BASH_P_REEXEC_AND_MODULE_HYGIENE", "hygiene", "Benign twin: bash -n syntax validation, clean bash->bash -p re-exec preserving spaced args & TZ, direct bash -p no-loop & python3 -IB imports", l5c_20_benign_twin_shell_syntax_bash_p_reexec_and_module_hygiene),
]


def verify_sha256_disjointness() -> dict[str, Any]:
    corpus = setup_corpus.build_master_corpus()
    corpus_digests = set(corpus["integrity"]["item_digests"])
    corpus_bare_digests: set[str] = set()
    for _section, items in corpus.items():
        if isinstance(items, list):
            for item in items:
                corpus_bare_digests.add(canonical_sha256(item))

    rt1_data = json.loads(RT1_REPORT.read_text(encoding="utf-8"))
    rt1_probes = rt1_data["probes"]
    rt1_digests = {p["probe_sha256"] for p in rt1_probes}
    rt1_bare_digests = {
        canonical_sha256({"id": p["id"], "category": p["category"], "desc": p["title"]})
        for p in rt1_probes
    }

    rt2_data = json.loads(RT2_REPORT.read_text(encoding="utf-8"))
    rt2_probes = rt2_data["probes"]
    rt2_digests = {p["probe_sha256"] for p in rt2_probes}
    rt2_bare_digests = {
        canonical_sha256({"id": p["id"], "category": p["category"], "desc": p["title"]})
        for p in rt2_probes
    }

    rt3_data = json.loads(RT3_REPORT.read_text(encoding="utf-8"))
    rt3_probes = rt3_data["probes"]
    rt3_digests = {p["probe_sha256"] for p in rt3_probes}
    rt3_bare_digests = {
        canonical_sha256({"id": p["id"], "category": p["category"], "desc": p["title"]})
        for p in rt3_probes
    }

    prior_all = corpus_digests | rt1_digests | rt2_digests | rt3_digests
    prior_bare_all = corpus_bare_digests | rt1_bare_digests | rt2_bare_digests | rt3_bare_digests

    l5c_digests: dict[str, str] = {}
    l5c_duplicates = 0
    for pid, cat, desc, _fn in PROBES:
        meta = {"section": "redteam_r4_law5c", "id": pid, "category": cat, "desc": desc}
        d1 = canonical_sha256(meta)
        d2 = canonical_sha256({"id": pid, "category": cat, "desc": desc})
        if d1 in l5c_digests.values():
            l5c_duplicates += 1
        l5c_digests[pid] = d1
        assert d1 not in prior_all, f"SHA-256 overlap with prior corpus/RT1/RT2/RT3 on {pid}"
        assert d2 not in prior_bare_all, f"Bare SHA-256 overlap with prior corpus/RT1/RT2/RT3 on {pid}"

    ov_corpus = corpus_digests.intersection(l5c_digests.values())
    ov_rt1 = rt1_digests.intersection(l5c_digests.values())
    ov_rt2 = rt2_digests.intersection(l5c_digests.values())
    ov_rt3 = rt3_digests.intersection(l5c_digests.values())
    assert len(ov_corpus) == 0 and len(ov_rt1) == 0 and len(ov_rt2) == 0 and len(ov_rt3) == 0
    assert l5c_duplicates == 0

    return {
        "corpus_total_items": corpus["integrity"]["total_items"],
        "corpus_sha256": corpus["integrity"]["corpus_sha256"],
        "rt1_total_probes": len(rt1_probes),
        "rt1_suite_sha256": rt1_data["disjointness"]["redteam_suite_sha256"],
        "rt2_total_probes": len(rt2_probes),
        "rt2_suite_sha256": rt2_data["disjointness"]["law5_suite_sha256"],
        "rt3_total_probes": len(rt3_probes),
        "rt3_suite_sha256": rt3_data["disjointness"]["law5b_suite_sha256"],
        "prior_total_digests": len(corpus_digests) + len(rt1_digests) + len(rt2_digests) + len(rt3_digests),
        "law5c_probe_count": len(l5c_digests),
        "law5c_suite_sha256": canonical_sha256(sorted(l5c_digests.values())),
        "sha256_overlap_vs_corpus": len(ov_corpus),
        "sha256_overlap_vs_rt1": len(ov_rt1),
        "sha256_overlap_vs_rt2": len(ov_rt2),
        "sha256_overlap_vs_rt3": len(ov_rt3),
        "sha256_overlap_total": len(ov_corpus) + len(ov_rt1) + len(ov_rt2) + len(ov_rt3),
        "law5c_duplicate_count": l5c_duplicates,
        "probe_digests": l5c_digests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthSetup v1 Round 4 Law 5c Unseen Generalization Audit")
    parser.add_argument("--out", "--output", dest="output", type=Path, default=None, help="JSON report output path")
    args = parser.parse_args(argv)

    disjoint = verify_sha256_disjointness()
    results: list[dict[str, Any]] = []
    t_suite = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hearth-rt-law5c-") as tmp_str:
        tmp_root = Path(tmp_str)
        for pid, cat, desc, fn in PROBES:
            probe_tmp = tmp_root / pid
            probe_tmp.mkdir(mode=0o700)
            t0 = time.perf_counter()
            try:
                res = fn(probe_tmp)
                err = None
            except BaseException as exc:
                res = {"defense_held": False, "rc": "HARNESS_ERR", "severity": "HIGH", "evidence": {}}
                err = f"{type(exc).__name__}: {exc}"
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            row = {
                "id": pid,
                "category": cat,
                "title": desc,
                "probe_sha256": disjoint["probe_digests"][pid],
                "defense_held": bool(res.get("defense_held", False)),
                "rc": res.get("rc", "NONE"),
                "severity": res.get("severity", "INFO"),
                "elapsed_ms": elapsed_ms,
                "evidence": res.get("evidence", {}),
            }
            if err:
                row["harness_error"] = err
            results.append(row)

    total_ms = round((time.perf_counter() - t_suite) * 1000.0, 2)
    held = sum(1 for r in results if r["defense_held"])
    broken = sum(1 for r in results if not r["defense_held"])
    rc_summary: dict[str, list[str]] = {}
    for r in results:
        if not r["defense_held"] and r["rc"] not in ("NONE", ""):
            rc_summary.setdefault(r["rc"], []).append(r["id"])

    report = {
        "audit": "HearthSetup v1 Round 4 Independent Read-Only Law 5c Audit (H11 4f9da0e)",
        "kernel": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "uid": os.getuid(),
        "disjointness": {k: v for k, v in disjoint.items() if k != "probe_digests"},
        "summary": {
            "total_probes": len(results),
            "defenses_held": held,
            "defenses_broken": broken,
            "distinct_root_causes_found": len(rc_summary),
            "root_causes": rc_summary,
            "total_elapsed_ms": total_ms,
        },
        "probes": results,
    }

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(
        f"=== HEARTHSETUP V1 RED-TEAM LAW 5c AUDIT (kernel={report['kernel']} uid={report['uid']}) ===\n"
        f"SHA-256 Disjointness: {disjoint['law5c_probe_count']} Law5c probes vs "
        f"{disjoint['corpus_total_items']} dev + {disjoint['rt1_total_probes']} RT1 + "
        f"{disjoint['rt2_total_probes']} RT2 + {disjoint['rt3_total_probes']} RT3 "
        f"({disjoint['prior_total_digests']} prior) -> overlap={disjoint['sha256_overlap_total']}\n"
        f"Summary: total={len(results)} held={held} BROKEN={broken} "
        f"distinct_RCs={len(rc_summary)} elapsed={total_ms}ms\n"
    )
    for r in results:
        tag = "HELD  " if r["defense_held"] else "BROKEN"
        print(f"  [{tag}] {r['id']:<68} ({r['rc']:<6} {r['severity']:<8} {r['elapsed_ms']:>6.1f}ms)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
