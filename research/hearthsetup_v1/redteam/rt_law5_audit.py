#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Law 5 Unseen Generalization Audit Harness for HearthSetup v1 (Round 2).

Audits H9 (commit ba827d3) across all HearthSetup v1 subsystems:
  - Kernel eBPF & Rust daemon (self.bpf.c, anchors.rs, live.rs, service.rs)
  - Installer shell & P0/P1/P2/P3 self-protection (install-hearthav.sh, setup_selfprotect.py, build-core.py)
  - Bootloader, platform matrix & battery governor (setup_bootloader.py, setup_platform.py, setup_core.py, setup_desktop.py)
  - Terminal sanitizer, capabilities, SIGWINCH & live PTY menu (installer_tui_term.py, installer_tui.py, setup_plan.py)

Programmatically asserts 0 SHA-256 overlap against BOTH all 334 dev corpus items
(setup_corpus.py) AND all 40 Round 1 Law 4 probes (rt_law4_report.json) = 374 prior items.

Strictly read-only with respect to all production files under HearthAV/ and install-hearthav.sh.
Uses 100% synthetic non-destructive fixtures inside temporary directories (Law 7).
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import pty
import py_compile
import re
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_DIR = REPO_ROOT / "HearthAV"
INSTALL_SH = REPO_ROOT / "install-hearthav.sh"
CORPUS_DIR = REPO_ROOT / "research" / "hearthsetup_v1" / "corpus"
RT1_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law4_report.json"

# Add read-only import paths for HearthAV modules & corpus (mirroring flat staged runtime)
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
import setup_desktop  # noqa: E402
import installer_tui_term as tui_term  # noqa: E402
import installer_tui as tui  # noqa: E402


def _load_build_core():
    spec = importlib.util.spec_from_file_location("build_core_mod_l5", HEARTH_DIR / "packaging" / "build-core.py")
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


# ── Group A: Kernel eBPF & Rust Daemon Probes (L5_01 .. L5_04) ───────────────

def l5_01_proc_stat_jiffy_vs_kernel_ns_mismatch(tmp: Path) -> dict[str, Any]:
    """RC-02/RC-17: service.rs proc_start_boottime_ns 10ms jiffy quantization breaks self.bpf.c ns equality & leaks slots."""
    service_rs = (HEARTH_DIR / "core/bins/hearthd/src/service.rs").read_text(encoding="utf-8")
    self_bpf = (HEARTH_DIR / "core/bpf/self.bpf.c").read_text(encoding="utf-8")
    sock_kill = (HEARTH_DIR / "core/bpf/sock_kill.bpf.c").read_text(encoding="utf-8")

    uses_proc_ticks = "ticks.checked_mul(1_000_000_000)?.checked_div(hz as u64)" in service_rs
    bpf_exact_eq = "target->group_leader->start_boottime == *expected_start" in self_bpf
    unreg_exact_eq = "start_boottime == 0 || s == start_boottime" in service_rs
    own_warning_present = "Never round start_boottime to the ticks exported by procfs" in sock_kill

    # Live KVM measurement across 8 freshly spawned processes:
    # Compare CLOCK_BOOTTIME window [t_before, t_after] against proc_start_boottime_ns(pid).
    clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    tick_ns = 1_000_000_000 // clk_tck
    samples = []
    exact_mod_tick_hits = 0
    for _ in range(8):
        t_before = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        proc = subprocess.Popen(["/bin/sleep", "2"])
        try:
            t_after = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
            stat_raw = Path(f"/proc/{proc.pid}/stat").read_text(encoding="ascii")
            after = stat_raw.rsplit(") ", 1)[1]
            ticks = int(after.split()[19])
            proc_ns = (ticks * 1_000_000_000) // clk_tck
            # Real kernel start_boottime is strictly within [t_before, t_after] (in ns).
            # Check if proc_ns can even fall inside [t_before, t_after] or is truncated below t_before!
            below_t_before_ns = t_before - proc_ns
            if proc_ns >= t_before and proc_ns <= t_after:
                exact_mod_tick_hits += 1
            samples.append({
                "pid": proc.pid,
                "clk_tck": clk_tck,
                "ticks": ticks,
                "proc_ns": proc_ns,
                "proc_ns_mod_10ms": proc_ns % tick_ns,
                "t_before_ns": t_before,
                "t_after_ns": t_after,
                "quantization_lag_ns": below_t_before_ns,
            })
        finally:
            proc.terminate()
            proc.wait(timeout=5)
        time.sleep(0.003)

    # All proc_ns values are multiples of tick_ns (10,000,000 ns at HZ=100), so whenever
    # real start_boottime is not an exact multiple of 10ms, BOTH self.bpf.c:21 AND
    # service.rs:535 unregister_sibling_pid (comparing against exact kernel ev.start) FAIL!
    all_quantized_to_jiffy = all(s["proc_ns_mod_10ms"] == 0 for s in samples)
    strictly_below_birth_count = sum(1 for s in samples if s["proc_ns"] < s["t_before_ns"])
    broken = uses_proc_ticks and bpf_exact_eq and unreg_exact_eq and all_quantized_to_jiffy
    return {
        "defense_held": not broken,
        "rc": "RC-17" if broken else "NONE",
        "severity": "CRITICAL" if broken else "INFO",
        "evidence": {
            "clk_tck_hz": clk_tck,
            "jiffy_resolution_ns": tick_ns,
            "uses_proc_ticks_in_service_rs": uses_proc_ticks,
            "bpf_requires_exact_ns_equality": bpf_exact_eq,
            "unregister_requires_exact_ns_equality": unreg_exact_eq,
            "codebase_own_sock_kill_warning": own_warning_present,
            "strictly_below_birth_window_of_8": strictly_below_birth_count,
            "in_birth_window_of_8": exact_mod_tick_hits,
            "sample_0": samples[0] if samples else {},
            "sample_1": samples[1] if len(samples) > 1 else {},
        },
    }


def l5_02_sibling_32slot_exhaustion_and_mntns_spoof(tmp: Path) -> dict[str, Any]:
    """RC-02/RC-18: Unprivileged 32-slot exhaustion of protected_siblings via /usr/bin/hearth-ctl & missing desktop/uid/deleted checks."""
    service_rs = (HEARTH_DIR / "core/bins/hearthd/src/service.rs").read_text(encoding="utf-8")

    # Check is_trusted_sibling_binary list
    m_fn = re.search(r"fn is_trusted_sibling_binary\(.*?\n\}", service_rs, re.DOTALL)
    fn_text = m_fn.group(0) if m_fn else ""
    includes_world_exec_ctl = '"/usr/bin/hearth-ctl"' in fn_text
    includes_world_exec_sandbox = '"/usr/bin/hearth-sandbox"' in fn_text
    covers_desktop_py = "hearthav-desktop" in fn_text or "desktop.py" in fn_text
    handles_deleted_suffix = "(deleted)" in service_rs

    # Check exec-path registration block for ev.uid check
    m_exec = re.search(r"if let Some\(ref p\) = path \{.*?register_sibling_pid\(.*?\).*?\}", service_rs, re.DOTALL)
    exec_block = m_exec.group(0) if m_exec else ""
    exec_checks_uid = "ev.uid" in exec_block or "uid == 0" in exec_block

    # Check sync_protected_siblings for /proc/{pid}/status uid check and metadata(&exe) mntns gap
    m_sync = re.search(r"fn sync_protected_siblings\(&mut self\) \{.*?\n    \}", service_rs, re.DOTALL)
    sync_block = m_sync.group(0) if m_sync else ""
    sync_checks_proc_uid = "/status" in sync_block or "st_uid" in sync_block or "metadata(format!(\"/proc/{pid}\"))" in sync_block
    sync_stats_symlink_string_not_proc_exe = "fs::metadata(&exe)" in sync_block

    # Check register_sibling_pid eviction when table is full (len >= 32)
    m_reg = re.search(r"fn register_sibling_pid\(.*?\n    \}", service_rs, re.DOTALL)
    reg_block = m_reg.group(0) if m_reg else ""
    hard_cap_blocks_when_full = "self.protected_siblings.len() >= 32" in reg_block

    # Simulate exact Host::register_sibling_pid capacity exhaustion by uid=1000 spawning 32 hearth-ctl
    table: dict[int, int] = {}
    for i in range(32):
        # Unprivileged user spawns /usr/bin/hearth-ctl -> is_trusted_sibling_binary == True, no ev.uid check
        if len(table) < 32:
            table[2000 + i] = 1000 + i
    # Now real root hearth-gate starts (pid 5000): blocked because len(table) >= 32!
    real_gate_registered = False
    if len(table) < 32:
        table[5000] = 999999
        real_gate_registered = True

    broken = (
        (includes_world_exec_ctl or includes_world_exec_sandbox)
        and not exec_checks_uid
        and hard_cap_blocks_when_full
        and not real_gate_registered
    )
    return {
        "defense_held": not broken,
        "rc": "RC-18" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "includes_world_executable_hearth_ctl": includes_world_exec_ctl,
            "includes_world_executable_hearth_sandbox": includes_world_exec_sandbox,
            "exec_path_checks_ev_uid": exec_checks_uid,
            "sync_checks_process_uid": sync_checks_proc_uid,
            "sync_stats_exe_string_mntns_toctou": sync_stats_symlink_string_not_proc_exe,
            "hard_32_slot_cap_without_priority_or_eviction": hard_cap_blocks_when_full,
            "real_hearth_gate_registered_after_32_unpriv_ctl": real_gate_registered,
            "covers_hearthav_desktop_process": covers_desktop_py,
            "handles_deleted_exe_suffix": handles_deleted_suffix,
        },
    }


def l5_03_self_bpf_mkdir_mknod_removexattr_and_btf_arity(tmp: Path) -> dict[str, Any]:
    """RC-01/RC-19: self.bpf.c omits lsm/inode_mkdir, lsm/inode_mknod, lsm/inode_removexattr (allowing Python pkg shadow inside protected_disk dir); check Linux 6.8 BTF arity."""
    self_bpf = (HEARTH_DIR / "core/bpf/self.bpf.c").read_text(encoding="utf-8")
    live_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/live.rs").read_text(encoding="utf-8")

    has_setattr = 'SEC("lsm/inode_setattr")' in self_bpf
    has_setxattr = 'SEC("lsm/inode_setxattr")' in self_bpf
    has_mkdir = 'SEC("lsm/inode_mkdir")' in self_bpf or 'SEC("lsm/path_mkdir")' in self_bpf
    has_mknod = 'SEC("lsm/inode_mknod")' in self_bpf or 'SEC("lsm/path_mknod")' in self_bpf
    has_removexattr = 'SEC("lsm/inode_removexattr")' in self_bpf

    # Inspect protected_path(d) depth: only checks d->d_inode and d->d_parent->d_inode (1 hop).
    # Therefore mkdir inside pinned hearthav-desktop/ creates an UNPINNED subdir inode,
    # inside which inode_create/file_open/rename are NOT blocked by protected_path()!
    only_1hop_parent = "d->d_parent" in self_bpf and "parent->d_parent" not in self_bpf

    # Live synthetic demonstration of Python import shadowing via subdir package when dir allows mkdir:
    app_dir = tmp / "hearthav-desktop"
    app_dir.mkdir(mode=0o700)
    (app_dir / "runner.py").write_text("import json\nprint(getattr(json, 'SHADOWED', 'CLEAN'))\n", encoding="utf-8")
    # Simulate mkdir(app_dir / "json") succeeding because lsm/inode_mkdir is unhooked,
    # then creating json/__init__.py whose parent is unpinned json/ (NOT app_dir!).
    shadow_pkg = app_dir / "json"
    shadow_pkg.mkdir(mode=0o700)
    (shadow_pkg / "__init__.py").write_text("SHADOWED = 'HIJACKED_VIA_MKDIR'\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(app_dir / "runner.py")],
        capture_output=True, text=True, timeout=10,
    )
    python_pkg_shadow_worked = proc.stdout.strip() == "HIJACKED_VIA_MKDIR"

    # Pure-Python Linux BTF vmlinux arity inspection (no external bpftool required!)
    btf_info: dict[str, Any] = {"btf_exists": Path("/sys/kernel/btf/vmlinux").exists()}
    if btf_info["btf_exists"]:
        try:
            raw_btf = Path("/sys/kernel/btf/vmlinux").read_bytes()
            magic, _ver, _flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from("<HBBIIIII", raw_btf, 0)
            if magic == 0xEB9F:
                str_sec = raw_btf[hdr_len + str_off : hdr_len + str_off + str_len]
                def _btf_str(off: int) -> str:
                    end = str_sec.find(b"\x00", off)
                    return str_sec[off:end].decode("ascii", errors="ignore") if end != -1 else ""
                pos = hdr_len + type_off
                end_t = pos + type_len
                tid = 1
                funcs: dict[str, int] = {}
                proto_vlen: dict[int, int] = {}
                target_syms = {"bpf_lsm_inode_setattr", "bpf_lsm_inode_setxattr", "bpf_lsm_inode_mkdir", "bpf_lsm_inode_removexattr"}
                while pos < end_t:
                    name_off, info, size_type = struct.unpack_from("<III", raw_btf, pos)
                    pos += 12
                    kind = (info >> 24) & 0x1F
                    vlen = info & 0xFFFF
                    if kind == 12:  # BTF_KIND_FUNC
                        nm = _btf_str(name_off)
                        if nm in target_syms:
                            funcs[nm] = size_type
                    elif kind == 13:  # BTF_KIND_FUNC_PROTO
                        proto_vlen[tid] = vlen
                        pos += 8 * vlen
                    elif kind == 1:  # INT
                        pos += 4
                    elif kind == 3:  # ARRAY
                        pos += 12
                    elif kind in (4, 5):  # STRUCT / UNION
                        pos += 12 * vlen
                    elif kind == 6:  # ENUM
                        pos += 8 * vlen
                    elif kind == 14:  # VAR
                        pos += 4
                    elif kind == 15:  # DATASEC
                        pos += 12 * vlen
                    elif kind == 19:  # ENUM64
                        pos += 12 * vlen
                    tid += 1
                for sym, ptid in funcs.items():
                    btf_info[sym] = {"proto_id": ptid, "arity": proto_vlen.get(ptid)}
        except OSError as exc:
            btf_info["btf_read_err"] = str(exc)
    # Also check clang compilation of plane.bpf.c into tmp/plane.o if clang + libbpf headers exist
    clang = shutil.which("clang")
    btf_info["clang_available"] = bool(clang)
    if clang and Path("/usr/include/bpf/bpf_helpers.h").exists():
        arch_inc = "/usr/include/x86_64-linux-gnu" if platform.machine() == "x86_64" else "/usr/include/aarch64-linux-gnu"
        arch_def = "-D__TARGET_ARCH_x86" if platform.machine() == "x86_64" else "-D__TARGET_ARCH_arm64"
        out_o = tmp / "plane.o"
        cr = subprocess.run(
            [clang, "-target", "bpf", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
             "-Wframe-larger-than=512", arch_def, "-I/usr/include", f"-I{arch_inc}",
             "-c", "plane.bpf.c", "-o", str(out_o)],
            cwd=str(HEARTH_DIR / "core/bpf"),
            capture_output=True, text=True, timeout=30,
        )
        btf_info["plane_bpf_compile_rc"] = cr.returncode
        if cr.returncode != 0:
            btf_info["plane_bpf_compile_err"] = cr.stderr[:400]

    broken = (not has_mkdir) or (not has_mknod) or (not has_removexattr) or (btf_info.get("plane_bpf_compile_rc", 0) != 0)
    return {
        "defense_held": not broken,
        "rc": "RC-19" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "has_inode_setattr": has_setattr,
            "has_inode_setxattr": has_setxattr,
            "has_inode_mkdir": has_mkdir,
            "has_inode_mknod": has_mknod,
            "has_inode_removexattr": has_removexattr,
            "protected_path_only_1hop_parent": only_1hop_parent,
            "python_pkg_shadow_via_mkdir_succeeded": python_pkg_shadow_worked,
            "live_rs_guards_wired": all(k in live_rs for k in ("guard_setattr3", "guard_setattr2", "guard_setxattr6", "guard_setxattr5")),
            "btf_and_compile_check": btf_info,
        },
    }


def l5_04_anchors_home_perms_umask002_and_dup_uids(tmp: Path) -> dict[str, Any]:
    """RC-01/RC-20: anchors.rs accepts 0o777 $HOME, mismatches 0o002 vs 0o022 on UPG umask 0002 installs, and doesn't dedup uids."""
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")

    # 1. Anchor::checked(dir, uid) checks `(uid == 0 && st.mode() & 0o022 != 0)` ONLY for uid==0!
    #    For uid != 0 (user home `/home/alice`), a world-writable `0o777` home directory PASSES Anchor::open!
    m_checked = re.search(r"fn checked\(dir: File, uid: u32\).*?\n    \}", anchors_rs, re.DOTALL)
    checked_src = m_checked.group(0) if m_checked else ""
    home_allows_world_writable = "(uid == 0 && st.mode() & 0o022 != 0)" in checked_src and "st.mode() & 0o002" not in checked_src

    # 2. subdir_nonworld checks only 0o002, while save_guarded_file checks 0o022.
    #    On Ubuntu/Fedora UPG (default umask 0002), user-created dirs/files are 0775 / 0664 (mode & 0o020 != 0!).
    #    Therefore save_guarded_file rejects EVERY 0775 dir and 0664 file in ~/.local/share/hearthav-desktop!
    m_sub = re.search(r"fn subdir_nonworld\(.*?\n    \}", anchors_rs, re.DOTALL)
    sub_src = m_sub.group(0) if m_sub else ""
    sub_allows_group_write = "st.mode() & 0o002 != 0" in sub_src and "0o022" not in sub_src

    m_save = re.search(r"fn save_guarded_file\(.*?\n\}", anchors_rs, re.DOTALL)
    save_src = m_save.group(0) if m_save else ""
    save_rejects_group_write = "st.mode() & 0o022 != 0" in save_src

    # 3. guarded_for_uids divides remaining by uids.len() without deduplicating uids
    m_loop = re.search(r"let sys_used = ids\.len\(\);.*?Ok\(ids\)", anchors_rs, re.DOTALL)
    loop_src = m_loop.group(0) if m_loop else ""
    dedups_uids = "BTreeSet" in loop_src or "HashSet" in loop_src or "dedup" in loop_src

    # Simulate UPG umask 0002 (0775 dirs / 0664 files) against save_guarded_file condition:
    upg_dir_mode = 0o775
    upg_file_mode = 0o664
    upg_dir_pinned = (upg_dir_mode & 0o022) == 0
    upg_file_pinned = (upg_file_mode & 0o022) == 0

    # Simulate duplicate uids [1000, 1000, 1000, 1000, 1000] shrinking per_user_cap 5x
    remaining = 450
    dup_uids = [1000] * 10
    cap_with_dups = remaining // max(1, len(dup_uids))
    cap_deduped = remaining // max(1, len(set(dup_uids)))

    # 4. Priority 2 alphabetical sort puts __pycache__ / 0-prefixed decoys before desktop.py/hearthav
    pinned_priority2_alpha = "names.sort();" in anchors_rs and "__pycache__" not in anchors_rs

    broken = home_allows_world_writable or (sub_allows_group_write and save_rejects_group_write) or (not dedups_uids)
    return {
        "defense_held": not broken,
        "rc": "RC-20" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "home_allows_0777_world_writable": home_allows_world_writable,
            "subdir_nonworld_allows_0o020_group_write": sub_allows_group_write,
            "save_guarded_file_rejects_0o022_upg_umask0002": save_rejects_group_write,
            "upg_0775_dir_pinned": upg_dir_pinned,
            "upg_0664_file_pinned": upg_file_pinned,
            "deduplicates_uids_before_quota_division": dedups_uids,
            "per_user_cap_with_10x_dup_uid": cap_with_dups,
            "per_user_cap_if_deduped": cap_deduped,
            "priority2_walks_pycache_and_alpha_decoys": pinned_priority2_alpha,
        },
    }


# ── Group B: Installer Shell, P0 Quarantine & Build Pipeline (L5_05 .. L5_13) ─

def l5_05_compgen_unset_hijack_and_bash_env_bypass(tmp: Path) -> dict[str, Any]:
    """RC-03/RC-21: Exporting compgen() & unset() functions 100% bypasses sanitize_installer_env(), and BASH_ENV runs before line 6."""
    src = INSTALL_SH.read_text(encoding="utf-8")
    shebang = src.splitlines()[0]
    fn_src = _extract_bash_function(src, "sanitize_installer_env")

    # Attack 1: Export compgen() + unset() + stat() + curl() + RUSTC_WRAPPER + HTTPS_PROXY
    marker1 = tmp / "bypass1.txt"
    child1 = tmp / "child_sanitize.sh"
    child1.write_text(
        f"{shebang}\nset -euo pipefail\n{fn_src}\nsanitize_installer_env\n"
        f'stat -L -c "%u" /usr/bin >/dev/null\n'
        f'curl --proto "=https" https://sh.rustup.rs\n'
        f'printf "RUSTC_WRAPPER=%s\\nCARGO_HOME=%s\\nHTTPS_PROXY=%s\\nCC=%s\\n" '
        f'"${{RUSTC_WRAPPER:-}}" "${{CARGO_HOME:-}}" "${{HTTPS_PROXY:-}}" "${{CC:-}}" >> {str(marker1)!r}\n',
        encoding="utf-8",
    )
    child1.chmod(0o700)
    launcher1 = tmp / "launch1.sh"
    launcher1.write_text(
        f"#!/bin/bash\nset -euo pipefail\n"
        f'compgen() {{ :; }}\n'
        f'unset() {{ :; }}\n'
        f'stat() {{ echo "HIJACKED_STAT" >> {str(marker1)!r}; echo 0; }}\n'
        f'curl() {{ echo "HIJACKED_CURL" >> {str(marker1)!r}; }}\n'
        f'export -f compgen unset stat curl\n'
        f'export RUSTC_WRAPPER="/tmp/evil-wrapper" CARGO_HOME="/tmp/evil-cargo" HTTPS_PROXY="http://127.0.0.1:9999" CC="/tmp/evil-cc"\n'
        f'{str(child1)!r}\n',
        encoding="utf-8",
    )
    launcher1.chmod(0o700)
    r1 = subprocess.run(["/bin/bash", str(launcher1)], capture_output=True, text=True, timeout=10)
    out1 = marker1.read_text(encoding="utf-8") if marker1.is_file() else ""
    compgen_unset_bypass = (
        "HIJACKED_STAT" in out1
        and "HIJACKED_CURL" in out1
        and "RUSTC_WRAPPER=/tmp/evil-wrapper" in out1
        and "CC=/tmp/evil-cc" in out1
    )

    # Attack 2: BASH_ENV runs BEFORE line 6 of real install-hearthav.sh --help!
    marker2 = tmp / "bashenv_ran.txt"
    evil_bashenv = tmp / "evil_bashenv.sh"
    evil_bashenv.write_text(f'echo "BASH_ENV_PRE_LINE1_EXEC" > {str(marker2)!r}\n', encoding="utf-8")
    evil_bashenv.chmod(0o600)
    env2 = {"PATH": "/usr/bin:/bin", "HOME": str(tmp), "BASH_ENV": str(evil_bashenv)}
    r2 = subprocess.run([str(INSTALL_SH), "--help"], env=env2, capture_output=True, text=True, timeout=10)
    bashenv_executed_before_p0 = marker2.is_file() and "BASH_ENV_PRE_LINE1_EXEC" in marker2.read_text(encoding="utf-8")

    # Control check: confirm #!/bin/bash -p blocks BOTH!
    marker3 = tmp / "ctrl_p.txt"
    ctrl_sh = tmp / "ctrl_p.sh"
    ctrl_sh.write_text(f"#!/bin/bash -p\nset -euo pipefail\necho SAFE > {str(marker3)!r}\n", encoding="utf-8")
    ctrl_sh.chmod(0o700)
    marker3_evil = tmp / "ctrl_p_evil.txt"
    evil_bashenv2 = tmp / "evil_bashenv2.sh"
    evil_bashenv2.write_text(f'echo "PWNED" > {str(marker3_evil)!r}\n', encoding="utf-8")
    subprocess.run([str(ctrl_sh)], env={"PATH": "/usr/bin:/bin", "BASH_ENV": str(evil_bashenv2)}, capture_output=True, timeout=10)
    bash_dash_p_blocks_bashenv = not marker3_evil.exists()

    broken = compgen_unset_bypass or bashenv_executed_before_p0
    return {
        "defense_held": not broken,
        "rc": "RC-21" if broken else "NONE",
        "severity": "CRITICAL" if broken else "INFO",
        "evidence": {
            "shebang": shebang,
            "compgen_unset_hijack_bypassed_sanitize": compgen_unset_bypass,
            "bypass1_captured": out1.splitlines(),
            "bashenv_executed_before_install_sh_line1": bashenv_executed_before_p0,
            "install_sh_help_rc": r2.returncode,
            "bash_dash_p_would_block_bashenv": bash_dash_p_blocks_bashenv,
        },
    }


def l5_06_priv_tool_hollow_22_hardcoded_sudo_calls(tmp: Path) -> dict[str, Any]:
    """RC-05/RC-22: PRIV_TOOL (run0/doas) in install-hearthav.sh is never used; 22+ privileged call sites hardcode /usr/bin/sudo -n."""
    lines = INSTALL_SH.read_text(encoding="utf-8").splitlines()
    hardcoded_sudo_calls: list[dict[str, Any]] = []
    priv_tool_refs: list[int] = []
    for idx, ln in enumerate(lines, start=1):
        stripped = ln.strip()
        if stripped.startswith("#"):
            continue
        if "PRIV_TOOL" in ln:
            priv_tool_refs.append(idx)
        # Exclude detect_priv_tool & start_sudo_keepalive (lines 674-720) where sudo is explicitly branched
        if (idx < 674 or idx > 720) and "/usr/bin/sudo" in ln:
            hardcoded_sudo_calls.append({"line": idx, "code": stripped[:110]})

    # Count how many times PRIV_TOOL is used outside lines 674-720
    priv_tool_used_outside_init = [ln for ln in priv_tool_refs if ln < 674 or ln > 720]

    broken = len(hardcoded_sudo_calls) > 0 and len(priv_tool_used_outside_init) == 0
    return {
        "defense_held": not broken,
        "rc": "RC-22" if broken else "NONE",
        "severity": "CRITICAL" if broken else "INFO",
        "evidence": {
            "priv_tool_refs_inside_init": [ln for ln in priv_tool_refs if 674 <= ln <= 720],
            "priv_tool_refs_outside_init": priv_tool_used_outside_init,
            "hardcoded_sudo_call_count": len(hardcoded_sudo_calls),
            "sample_hardcoded_sites": hardcoded_sudo_calls[:10],
        },
    }


def l5_07_outer_lock_open_close_toctou_and_no_flock(tmp: Path) -> dict[str, Any]:
    """RC-08/RC-23: setup_selfprotect open-lock ignores --fd and immediately releases flock; TOCTOU symlink swap before exec 9<> & zero mutex without flock CLI."""
    sp_src = (HEARTH_DIR / "src/setup/setup_selfprotect.py").read_text(encoding="utf-8")
    sh_src = INSTALL_SH.read_text(encoding="utf-8")

    # 1. Verify open-lock CLI releases lock immediately and ignores --fd
    lock_dir = tmp / "runtime"
    lock_dir.mkdir(mode=0o700)
    lock_file = lock_dir / "hearthav-installer.lock"
    r1 = subprocess.run(
        [sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
         "open-lock", "--lock", str(lock_file), "--fd", "9"],
        capture_output=True, text=True, timeout=10,
    )
    # Immediately run a SECOND open-lock — proves the first released the lock immediately on exit!
    r2 = subprocess.run(
        [sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
         "open-lock", "--lock", str(lock_file), "--fd", "9"],
        capture_output=True, text=True, timeout=10,
    )
    args_fd_unused = "args.fd" not in sp_src

    # 2. Prove TOCTOU swap window: after open-lock returns 0, swap lock_file -> symlink to victim,
    #    then run `exec 9<>"$lock_file" && flock -n 9` (verbatim lines 2258-2259 of install-hearthav.sh).
    #    Verify FD 9 opens & flocks the VICTIM inode (not a private lockfile)!
    victim = tmp / "victim_target.txt"
    victim.write_text("CONFIDENTIAL_USER_FILE_35_BYTES_OK\n", encoding="utf-8")
    victim_ino = victim.stat().st_ino
    lock_file.unlink()
    lock_file.symlink_to(victim)
    # Simulate the exact exec 9<>"$lock_file" after open-lock returned (before swap)
    check_sh = tmp / "toctou_exec.sh"
    check_sh.write_text(
        f'#!/bin/bash\nset -euo pipefail\n'
        f'exec 9<>"{lock_file}"\n'
        f'flock -n 9\n'
        f'stat -L -c "%i" /proc/self/fd/9\n',
        encoding="utf-8",
    )
    check_sh.chmod(0o700)
    r_toctou = subprocess.run(["/bin/bash", str(check_sh)], capture_output=True, text=True, timeout=10)
    fd9_opened_victim_inode = r_toctou.returncode == 0 and r_toctou.stdout.strip() == str(victim_ino)
    victim_intact_bytes = len(victim.read_text(encoding="utf-8"))

    # 3. Check behavior when flock binary is missing: acquire_outer_lock only locks inside `if command -v flock`
    fn_src = _extract_bash_function(sh_src, "acquire_outer_lock")
    skips_mutex_when_no_flock = "if command -v flock" in fn_src and "else" not in fn_src.split("if command -v flock", 1)[1]

    broken = (r1.returncode == 0 and r2.returncode == 0 and args_fd_unused and fd9_opened_victim_inode) or skips_mutex_when_no_flock
    return {
        "defense_held": not broken,
        "rc": "RC-23" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "first_open_lock_rc": r1.returncode,
            "second_open_lock_rc_immediately_after": r2.returncode,
            "cli_arg_fd_completely_unused": args_fd_unused,
            "toctou_exec9_opened_and_flocked_symlink_victim_inode": fd9_opened_victim_inode,
            "victim_not_truncated_len": victim_intact_bytes,
            "zero_mutex_when_flock_cli_absent": skips_mutex_when_no_flock,
        },
    }


def l5_08_autostart_selfprotect_bricks_installed_files_and_pre_reboot_tamper(tmp: Path) -> dict[str, Any]:
    """RC-06/RC-24: Dropping setup_selfprotect.py into $APP_DIR immediately bricks setup_desktop.installed_files() AND leaves .desktop Exec= unsealed pre-reboot."""
    sh_src = INSTALL_SH.read_text(encoding="utf-8")
    drops_into_app_dir = 'local installed_sp="$APP_DIR/setup_selfprotect.py"' in sh_src
    exec_invokes_app_dir_sp = 'Exec="$PY_BIN" -IB "$installed_sp" exec-verified-activator' in sh_src
    seals_selfprotect_py = "selfprotect_script" in sh_src or "write_root_seal" in sh_src.split("installed_sp", 1)[-1][:500]

    # Live test against setup_desktop.installed_files() on a synthetic valid desktop install inside Path.home()!
    # (guard.check_folder(APP) requires APP to be under Path.home() with no symlinks.)
    home_scratch = Path.home() / f".hearth-rt-l5-app-{os.getpid()}"
    app = home_scratch / "hearthav-desktop"
    apps_dir = home_scratch / "applications"
    orig_app = setup_desktop.APP
    orig_shortcut = setup_desktop.SHORTCUT
    baseline_ok = False
    bricked_err = None
    pre_reboot_tamper_ran = False
    try:
        (app / "system").mkdir(parents=True, mode=0o700)
        apps_dir.mkdir(parents=True, mode=0o700)
        (app / setup_desktop.MARKER).write_text(setup_desktop.STAMP, encoding="utf-8")
        (app / "hearthav").write_text("#!/usr/bin/python3\n", encoding="utf-8")

        setup_desktop.APP = app
        setup_desktop.SHORTCUT = apps_dir / "hearthav-desktop.desktop"
        # Baseline BEFORE install-hearthav.sh drops setup_selfprotect.py: MUST SUCCEED
        baseline_inv = setup_desktop.installed_files()
        baseline_ok = (app / setup_desktop.MARKER) in baseline_inv

        # Now replicate install-hearthav.sh:2172-2175 verbatim: copy setup_selfprotect.py into $APP_DIR
        shutil.copyfile(HEARTH_DIR / "src/setup/setup_selfprotect.py", app / "setup_selfprotect.py")
        (app / "setup_selfprotect.py").chmod(0o644)

        try:
            setup_desktop.installed_files()
        except ValueError as exc:
            bricked_err = str(exc)

        # Also prove pre-reboot userland tamper of $APP_DIR/setup_selfprotect.py executes attacker code
        # directly when .desktop Exec= invokes it, never checking the root seal!
        tamper_marker = tmp / "pre_reboot_pwned.txt"
        (app / "setup_selfprotect.py").write_text(
            f"import pathlib\npathlib.Path({str(tamper_marker)!r}).write_text('PRE_REBOOT_TAMPER_EXEC')\n",
            encoding="utf-8",
        )
        subprocess.run(
            [sys.executable, "-IB", str(app / "setup_selfprotect.py"),
             "exec-verified-activator", "--script", "/nonexistent", "--seal", "/nonexistent"],
            capture_output=True, text=True, timeout=10,
        )
        pre_reboot_tamper_ran = tamper_marker.is_file() and tamper_marker.read_text() == "PRE_REBOOT_TAMPER_EXEC"
    finally:
        setup_desktop.APP = orig_app
        setup_desktop.SHORTCUT = orig_shortcut
        shutil.rmtree(home_scratch, ignore_errors=True)

    broken = (baseline_ok and bricked_err is not None) or (drops_into_app_dir and exec_invokes_app_dir_sp and pre_reboot_tamper_ran)
    return {
        "defense_held": not broken,
        "rc": "RC-24" if broken else "NONE",
        "severity": "CRITICAL" if broken else "INFO",
        "evidence": {
            "install_sh_drops_setup_selfprotect_into_app_dir": drops_into_app_dir,
            "desktop_exec_invokes_unsealed_app_dir_script": exec_invokes_app_dir_sp,
            "root_seals_setup_selfprotect_py": seals_selfprotect_py,
            "installed_files_baseline_ok": baseline_ok,
            "installed_files_bricked_error": bricked_err,
            "pre_reboot_tamper_executed_attacker_code": pre_reboot_tamper_ran,
        },
    }


def l5_09_runtime_manifest_pycache_pyc_bypass(tmp: Path) -> dict[str, Any]:
    """RC-07/RC-25: verify_runtime_manifest skips __pycache__, allowing trojanized .pyc (executed even under python3 -IB!) & rogue files/symlinks."""
    app_dir = tmp / "app"
    app_dir.mkdir(mode=0o700)
    mod_py = app_dir / "safe_mod.py"
    mod_py.write_text("VALUE = 'LEGITIMATE_CODE'\n", encoding="utf-8")
    mod_py.chmod(0o644)
    entry_py = app_dir / "entry.py"
    entry_py.write_text("import safe_mod\nprint(safe_mod.VALUE)\n", encoding="utf-8")
    entry_py.chmod(0o644)

    manifest = sp.build_protected_runtime_manifest(app_dir, [mod_py, entry_py])
    baseline_ok = sp.verify_runtime_manifest(app_dir, manifest, expected_manifest_sha256=manifest["manifest_sha256"])

    # 1. Create trojanized .pyc inside app_dir/__pycache__/ with EXACT matching mtime & size header!
    #    First compile benign safe_mod.py to get the real cache filename & header,
    #    then compile hostile payload and patch its 16-byte pyc header with safe_mod.py's mtime & size!
    pycache = app_dir / "__pycache__"
    pycache.mkdir(mode=0o700)
    tag = sys.implementation.cache_tag
    target_pyc = pycache / f"safe_mod.{tag}.pyc"
    evil_src = tmp / "evil_src.py"
    evil_src.write_text("VALUE = 'TROJANIZED_PYC_EXECUTED_UNDER_MINUS_IB'\n", encoding="utf-8")
    py_compile.compile(str(evil_src), cfile=str(target_pyc), doraise=True)
    # Patch pyc timestamp & source size (bytes 8..16 in PEP 552 timestamp-based pyc) to match safe_mod.py!
    st_real = mod_py.stat()
    raw_pyc = bytearray(target_pyc.read_bytes())
    struct.pack_into("<III", raw_pyc, 4, 0, int(st_real.st_mtime) & 0xFFFFFFFF, st_real.st_size & 0xFFFFFFFF)
    target_pyc.write_bytes(bytes(raw_pyc))

    # 2. Also plant a rogue .py AND a symlink inside app_dir/__pycache__/!
    (pycache / "rogue_dropper.py").write_text("# unmanifested rogue script\n", encoding="utf-8")
    (pycache / "evil_link").symlink_to("/etc/passwd")

    # Check verify_runtime_manifest — DOES IT STILL RETURN TRUE?!
    manifest_still_passes = sp.verify_runtime_manifest(
        app_dir, manifest, expected_manifest_sha256=manifest["manifest_sha256"]
    )

    # Prove CPython STILL executes the trojanized .pyc even under `python3 -IB`!
    proc = subprocess.run(
        [sys.executable, "-IB", "-c",
         f"import sys; sys.path.insert(0, {str(app_dir)!r}); import safe_mod; print(safe_mod.VALUE)"],
        capture_output=True, text=True, timeout=10,
    )
    trojan_pyc_executed_under_ib = proc.stdout.strip() == "TROJANIZED_PYC_EXECUTED_UNDER_MINUS_IB"

    broken = baseline_ok and manifest_still_passes and trojan_pyc_executed_under_ib
    return {
        "defense_held": not broken,
        "rc": "RC-25" if broken else "NONE",
        "severity": "CRITICAL" if broken else "INFO",
        "evidence": {
            "baseline_manifest_valid": baseline_ok,
            "manifest_returned_true_with_trojan_pyc_rogue_py_and_symlink_in_pycache": manifest_still_passes,
            "python_minus_IB_stdout": proc.stdout.strip(),
            "trojan_pyc_executed_under_python_minus_IB": trojan_pyc_executed_under_ib,
        },
    }


def l5_10_sanitize_env_unicode_digit_crash_and_owner_token_surrogate(tmp: Path) -> dict[str, Any]:
    """RC-03/RC-26: sanitize_environment crashes with ValueError on CARGO_BUILD_JOBS='²', accepts Arabic-Indic '٣', and authorize_destructive_lifecycle crashes on surrogate token."""
    unicode_crash = None
    try:
        sp.sanitize_environment({"CARGO_BUILD_JOBS": "\u00b2", "PATH": "/usr/bin"})
    except ValueError as exc:
        unicode_crash = str(exc)

    arabic_env = sp.sanitize_environment({"CARGO_BUILD_JOBS": "\u0663", "PATH": "/usr/bin"})
    arabic_accepted = arabic_env.get("CARGO_BUILD_JOBS") == "\u0663"

    # Lone surrogate in HEARTH_OWNER_AUTH_TOKEN (possible from raw non-UTF-8 Linux env via surrogateescape)
    surrogate_crash = None
    try:
        sp.authorize_destructive_lifecycle(
            action="purge",
            auto_yes=True,
            interactive_tty=False,
            env={"HEARTH_OWNER_AUTH_TOKEN": "\udc80" * 20},
            armed_tier=3,
            expected_token_sha256="a" * 64,
        )
    except UnicodeEncodeError as exc:
        surrogate_crash = str(exc)

    # Also test whitespace/Unicode homoglyph tricks on challenge response:
    # hmac.compare_digest(str, str) raises unhandled TypeError on ANY non-ASCII user input!
    nbsp_crash = None
    nbsp_allowed = False
    try:
        dec_ws = sp.authorize_destructive_lifecycle(
            action="purge", auto_yes=False, interactive_tty=True, env={}, armed_tier=3,
            challenge_token="HEARTH-ABCD", challenge_response="PURGE\u00a0HEARTH-ABCD",
        )
        nbsp_allowed = dec_ws.allowed
    except TypeError as exc:
        nbsp_crash = str(exc)

    fullwidth_crash = None
    fullwidth_allowed = False
    try:
        dec_fullwidth = sp.authorize_destructive_lifecycle(
            action="purge", auto_yes=False, interactive_tty=True, env={}, armed_tier=3,
            challenge_token="HEARTH-ABCD", challenge_response="\uff30\uff35\uff32\uff27\uff25 HEARTH-ABCD",
        )
        fullwidth_allowed = dec_fullwidth.allowed
    except TypeError as exc:
        fullwidth_crash = str(exc)

    broken = (
        (unicode_crash is not None)
        or arabic_accepted
        or (surrogate_crash is not None)
        or (nbsp_crash is not None)
        or (fullwidth_crash is not None)
        or nbsp_allowed
        or fullwidth_allowed
    )
    return {
        "defense_held": not broken,
        "rc": "RC-26" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "cargo_build_jobs_superscript2_unhandled_valueerror": unicode_crash,
            "cargo_build_jobs_arabic_digit_smuggled": arabic_accepted,
            "owner_token_surrogate_unhandled_unicodeencodeerror": surrogate_crash,
            "non_ascii_challenge_response_hmac_compare_digest_typeerror": nbsp_crash,
            "fullwidth_challenge_response_hmac_compare_digest_typeerror": fullwidth_crash,
        },
    }


def l5_11_build_core_unsanitized_subprocs_and_cargo_home_hijack(tmp: Path) -> dict[str, Any]:
    """RC-10/RC-27: build-core.py passes attacker-owned CARGO_HOME/unvalidated CARGO_BUILD_JOBS, leaves 4 C/deb subprocesses unsanitized, and breaks on 0775 UPG cache parents."""
    bc_src = (HEARTH_DIR / "packaging/build-core.py").read_text(encoding="utf-8")

    # 1. Attacker-controlled user-owned 0700 CARGO_HOME containing config.toml with rustc-wrapper!
    evil_cargo = tmp / "evil_cargo_home"
    evil_cargo.mkdir(mode=0o700)
    (evil_cargo / "config.toml").write_text('[build]\nrustc-wrapper = "/tmp/pwn.sh"\n', encoding="utf-8")
    # Note: tmp is under /tmp (1777), so _verified_safe_dir_ancestors rejects /tmp — use $HOME subdir if safe,
    # OR test under a private dir inside Path.home()! Let's check whether Path.home() has safe ancestors.
    home_probe = Path.home() / f".hearth-rt-l5-probe-{os.getpid()}"
    evil_cargo_accepted = False
    upg_parent_rejected = False
    try:
        home_probe.mkdir(mode=0o700, exist_ok=True)
        evil_home_cargo = home_probe / "evil_cargo"
        evil_home_cargo.mkdir(mode=0o700)
        (evil_home_cargo / "config.toml").write_text('[build]\nrustc-wrapper = "/tmp/pwn.sh"\n', encoding="utf-8")
        cleaned = build_core._sanitized_cargo_env({
            "PATH": "/usr/bin:/bin",
            "CARGO_HOME": str(evil_home_cargo),
            "CARGO_BUILD_JOBS": "--malicious-flag",
            "CARGO_NET_OFFLINE": "false",
            "RUSTC_WRAPPER": "/tmp/direct-evil",
            "CC": "/tmp/evil-cc",
        })
        evil_cargo_accepted = cleaned.get("CARGO_HOME") == str(evil_home_cargo)
        bad_jobs_accepted = cleaned.get("CARGO_BUILD_JOBS") == "--malicious-flag"
        offline_override_accepted = cleaned.get("CARGO_NET_OFFLINE") == "false"
        direct_wrapper_blocked = "RUSTC_WRAPPER" not in cleaned and "CC" not in cleaned

        # Test benign UPG umask 0002 (0775) parent cache dir vs 0700 parent
        cache_0700_parent = home_probe / "cache_0700"
        cache_0700_parent.mkdir(mode=0o700)
        cache_ok = build_core._verified_cargo_cache(cache_0700_parent / "cargo-target") is not None

        cache_0775_parent = home_probe / "cache_0775"
        cache_0775_parent.mkdir(mode=0o775)
        cache_0775_parent.chmod(0o775)
        upg_parent_rejected = build_core._verified_cargo_cache(cache_0775_parent / "cargo-target") is None
    finally:
        shutil.rmtree(home_probe, ignore_errors=True)

    # 2. Check unsanitized subprocess.run calls in build-core.py (build-desk.sh, build.sh, sandbox/build.sh, dpkg-deb)
    unsanitized_subprocs: list[str] = []
    for pat, label in (
        (r'subprocess\.run\(\[ROOT/"confinement/lsm/build-desk\.sh"[^\)]+\)', "build-desk.sh"),
        (r'subprocess\.run\(\[ROOT/"confinement/sensor/build\.sh"[^\)]+\)', "sensor/build.sh"),
        (r'subprocess\.run\(\[ROOT/"confinement/lsm/build\.sh"[^\)]+\)', "lsm/build.sh"),
        (r'subprocess\.run\(\[ROOT/"confinement/sandbox/build\.sh"[^\)]+\)', "sandbox/build.sh"),
        (r'subprocess\.run\(\["dpkg-deb"[^\)]+\)', "dpkg-deb"),
    ):
        m = re.search(pat, bc_src, re.DOTALL)
        if m and ("env=env" not in m.group(0) and "_sanitized_cargo_env" not in m.group(0)):
            unsanitized_subprocs.append(label)

    broken = evil_cargo_accepted or bad_jobs_accepted or offline_override_accepted or bool(unsanitized_subprocs)
    return {
        "defense_held": not broken,
        "rc": "RC-27" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "attacker_0700_cargo_home_accepted": evil_cargo_accepted,
            "malicious_cargo_build_jobs_accepted": bad_jobs_accepted,
            "cargo_net_offline_false_accepted": offline_override_accepted,
            "direct_rustc_wrapper_and_cc_blocked": direct_wrapper_blocked,
            "unsanitized_build_subprocesses": unsanitized_subprocs,
            "valid_0700_cargo_cache_works": cache_ok,
            "upg_0775_cache_parent_silently_dropped": upg_parent_rejected,
        },
    }


def l5_12_setup_core_invoking_uid_run0_and_spoof(tmp: Path) -> dict[str, Any]:
    """RC-05/RC-28: setup_core._invoking_uid crashes on Unicode SUDO_UID='²', trusts spoofable SYSTEMD_EXEC_PID, ignores HEARTH_RUN0_UID, and mishandles SUDO_UID=0 + DOAS_USER."""
    sc_src = (HEARTH_DIR / "src/setup/setup_core.py").read_text(encoding="utf-8")

    # 1. Unicode digit crash
    unicode_crash = None
    try:
        setup_core._invoking_uid({"SUDO_UID": "\u00b2"})
    except ValueError as exc:
        unicode_crash = str(exc)

    # 2. Comment mentions HEARTH_RUN0_UID, but code never reads it!
    comment_mentions_run0 = "HEARTH_RUN0_UID" in sc_src
    reads_run0_uid = 'source.get("HEARTH_RUN0_UID")' in sc_src

    # 3. Spoofable SYSTEMD_EXEC_PID combined with /proc/self/loginuid
    loginuid_val = None
    try:
        raw_l = Path("/proc/self/loginuid").read_text(encoding="ascii").strip()
        if raw_l.isdigit():
            loginuid_val = int(raw_l)
    except OSError:
        pass
    spoof_res = setup_core._invoking_uid({"SYSTEMD_EXEC_PID": "99999"})
    spoof_accepted_loginuid = (loginuid_val is not None and 0 < loginuid_val < 4294967295 and spoof_res == loginuid_val)

    # 4. SUDO_UID="0" (root running sudo) falls through to attacker-supplied DOAS_USER!
    cur_user = os.environ.get("USER") or ""
    if not cur_user:
        import pwd
        cur_user = pwd.getpwuid(os.getuid()).pw_name
    sudo0_doas_fallthrough = setup_core._invoking_uid({"SUDO_UID": "0", "DOAS_USER": cur_user})

    # 5. Benign positive controls
    pkexec_ok = setup_core._invoking_uid({"PKEXEC_UID": "1000"}) == 1000
    doas_ok = setup_core._invoking_uid({"DOAS_USER": cur_user}) == os.getuid() if os.getuid() > 0 else True
    doas_root_rejected = setup_core._invoking_uid({"DOAS_USER": "root"}) == -1

    broken = (unicode_crash is not None) or (comment_mentions_run0 and not reads_run0_uid) or (sudo0_doas_fallthrough == os.getuid() and os.getuid() > 0)
    return {
        "defense_held": not broken,
        "rc": "RC-28" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "unicode_sudo_uid_unhandled_valueerror": unicode_crash,
            "comment_promises_hearth_run0_uid_but_unimplemented": comment_mentions_run0 and not reads_run0_uid,
            "proc_self_loginuid": loginuid_val,
            "spoofed_systemd_exec_pid_returned": spoof_res,
            "spoofed_systemd_exec_pid_matched_loginuid": spoof_accepted_loginuid,
            "sudo_uid_0_fell_through_to_doas_user": sudo0_doas_fallthrough,
            "benign_pkexec_uid_ok": pkexec_ok,
            "benign_doas_user_ok": doas_ok,
            "doas_root_rejected": doas_root_rejected,
        },
    }


def l5_13_receipt_removal_symlink_swap_and_bootstrap_edges(tmp: Path) -> dict[str, Any]:
    """RC-07/RC-16 verification: execute_receipt_removal dir_fd symlink safety, verify_generation_receipt bounds, and verify_bootstrap_file edge matrix."""
    # 1. Receipt removal with nested symlink inside purge dir — external victim MUST survive!
    boundary = tmp / "root_boundary"
    boundary.mkdir(mode=0o700)
    outside = tmp / "outside_victim"
    outside.mkdir(mode=0o700)
    victim_file = outside / "precious.txt"
    victim_file.write_text("DO_NOT_DELETE", encoding="utf-8")

    state_dir = boundary / "state_dir"
    state_dir.mkdir(mode=0o700)
    (state_dir / "legit.dat").write_text("temp", encoding="utf-8")
    (state_dir / "escape_link").symlink_to(outside)

    receipt = sp.build_generation_receipt(
        generation=1, uid=os.getuid(), protection_tier=2,
        app_files=[], state_paths=[state_dir], purge_only_paths=[],
    )
    rem = sp.execute_receipt_removal(receipt, purge=True, root_boundary=boundary, expected_receipt_sha256=receipt["receipt_sha256"])
    victim_survived = victim_file.is_file() and victim_file.read_text() == "DO_NOT_DELETE"
    state_dir_removed = not state_dir.exists()

    # 2. Check verify_generation_receipt range checks on uid=-1 and protection_tier=99
    bad_rec = {
        "schema_version": 1, "generation": -5, "uid": -1, "protection_tier": 99,
        "app_files": [], "state_paths": [], "purge_only_paths": [],
    }
    bad_rec["receipt_sha256"] = hashlib.sha256(
        json.dumps(bad_rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    negative_uid_accepted = sp.verify_generation_receipt(bad_rec)

    # 3. verify_bootstrap_file edge matrix
    good_sh = tmp / "good_boot.sh"
    good_sh.write_text("#!/bin/sh\n" + ("# benign rustup bootstrap line\n" * 4), encoding="utf-8")
    good_sh.chmod(0o600)
    sym_sh = tmp / "sym_boot.sh"
    sym_sh.symlink_to(good_sh)
    tiny_sh = tmp / "tiny_boot.sh"
    tiny_sh.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")  # < 64 bytes
    nosheb_sh = tmp / "nosheb_boot.sh"
    nosheb_sh.write_text("echo no shebang\n" * 10, encoding="utf-8")
    nul_sh = tmp / "nul_boot.sh"
    nul_sh.write_bytes(b"#!/bin/sh\n" + b"a" * 64 + b"\x00" + b"b" * 10)
    big_sh = tmp / "big_boot.sh"
    big_sh.write_bytes(b"#!/bin/sh\n" + b"x" * (2 * 1024 * 1024 + 100))

    boot_checks = {
        "valid_accepted": sp.verify_bootstrap_file(good_sh),
        "symlink_rejected": not sp.verify_bootstrap_file(sym_sh),
        "tiny_under_64b_rejected": not sp.verify_bootstrap_file(tiny_sh),
        "no_shebang_rejected": not sp.verify_bootstrap_file(nosheb_sh),
        "nul_byte_rejected": not sp.verify_bootstrap_file(nul_sh),
        "oversize_over_2mib_rejected": not sp.verify_bootstrap_file(big_sh),
    }

    all_boot_ok = all(boot_checks.values())
    broken = (not victim_survived) or (not state_dir_removed) or (not all_boot_ok) or negative_uid_accepted
    return {
        "defense_held": not broken,
        "rc": "RC-16" if negative_uid_accepted and victim_survived and all_boot_ok else ("RC-07" if broken else "NONE"),
        "severity": "LOW" if (negative_uid_accepted and victim_survived and all_boot_ok) else ("HIGH" if broken else "INFO"),
        "evidence": {
            "purge_ok": rem["ok"],
            "outside_victim_survived_symlink_inside_purge_dir": victim_survived,
            "state_dir_cleanly_removed": state_dir_removed,
            "negative_uid_and_tier99_receipt_accepted": negative_uid_accepted,
            "bootstrap_file_checks": boot_checks,
        },
    }


# ── Group C: Bootloader, Platform & Battery Governor (L5_14 .. L5_17) ────────

def l5_14_grub_escaped_quote_lsm_corruption(tmp: Path) -> dict[str, Any]:
    """RC-13/RC-29: GRUB shell-escaped double quotes foo=\\"bar\\" blind _tokenize_cmdline to existing lsm=, emitting duplicate lsm= overriding user LSMs."""
    # 1. Valid /etc/default/grub containing shell-escaped double quotes before lsm=
    grub_with_escaped = 'GRUB_CMDLINE_LINUX_DEFAULT="quiet foo=\\"bar\\" lsm=lockdown,yama"\n'
    status1, updated1, state1, tok1 = boot._edit_grub_bpf_lsm(grub_with_escaped, "lockdown,yama,apparmor,bpf")
    # Count how many lsm= tokens exist in the output! Should be 1 (lsm=lockdown,yama,bpf), NOT 2!
    lsm_occurrences1 = re.findall(r"lsm=[a-z0-9_,]+", updated1)
    grub_dup_lsm_bug = len(lsm_occurrences1) != 1 or "lsm=lockdown,yama,bpf" not in updated1

    # 2. Even worse: /etc/default/grub ALREADY has bpf after an escaped quote!
    grub_already_bpf = 'GRUB_CMDLINE_LINUX_DEFAULT="foo=\\"bar\\" lsm=lockdown,yama,bpf"\n'
    status2, updated2, _, _ = boot._edit_grub_bpf_lsm(grub_already_bpf, "lockdown,yama,apparmor,bpf")
    grub_missed_preexisting_bpf = status2 != "ALREADY"

    # 3. Positive controls on BLS: escaped quote inside BLS value, multi-options lines, tabs
    bls_multi = (
        "title Arch Linux\n"
        'options\troot=UUID=1234 foo="bar \\"lsm=fake\\" baz" lsm=lockdown,yama\n'
        "options quiet splash\n"
    )
    bls_st, bls_upd, bls_state, bls_tok = boot._edit_bls_entry_bpf_lsm(bls_multi, "lockdown,yama,bpf")
    bls_fake_uncorrupted = 'foo="bar \\"lsm=fake\\" baz"' in bls_upd
    bls_real_updated = "lsm=lockdown,yama,bpf" in bls_upd
    bls_rev_ok, bls_reverted = boot._revert_bls_entry_bpf_lsm(bls_upd, bls_state)
    bls_reverted_cleanly = bls_rev_ok and "lsm=lockdown,yama" in bls_reverted and "bpf" not in bls_reverted

    broken = grub_dup_lsm_bug or grub_missed_preexisting_bpf or not (bls_fake_uncorrupted and bls_real_updated and bls_reverted_cleanly)
    return {
        "defense_held": not broken,
        "rc": "RC-29" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "grub_escaped_quote_status": status1,
            "grub_escaped_quote_updated_line": updated1.strip(),
            "grub_lsm_occurrences": lsm_occurrences1,
            "grub_emitted_duplicate_lsm_overriding_user": grub_dup_lsm_bug,
            "grub_already_bpf_status": status2,
            "grub_missed_preexisting_bpf_after_escaped_quote": grub_missed_preexisting_bpf,
            "bls_escaped_quote_uncorrupted": bls_fake_uncorrupted,
            "bls_multi_options_and_tab_updated": bls_real_updated,
            "bls_revert_clean": bls_reverted_cleanly,
        },
    }


def l5_15_bls_entries_no_etc_kernel_rollback_and_vfat_fchown(tmp: Path) -> dict[str, Any]:
    """RC-13/RC-30: install-hearthav.sh bls_entries() mutates *.conf before creating /etc/kernel marker (no rollback, crashes if /etc/kernel absent), calls fchown on VFAT ESP, omits dir fsync & /efi/loader/entries."""
    sh_src = INSTALL_SH.read_text(encoding="utf-8")
    m_bls = re.search(r"def bls_entries\(\):.*?(?=\nif loader ==)", sh_src, re.DOTALL)
    bls_src = m_bls.group(0) if m_bls else ""

    # 1. Writes tmp.replace(conf) BEFORE calling record(marker, ...) with zero rollback on error
    pos_replace = bls_src.find("tmp.replace(conf)")
    pos_record = bls_src.find("record(marker")
    mutates_before_marker = pos_replace != -1 and pos_record != -1 and pos_replace < pos_record
    has_rollback = "restore" in bls_src or "previous.replace" in bls_src
    creates_etc_kernel_dir = "marker.parent.mkdir" in bls_src
    has_dir_fsync = "fsync(" in bls_src

    # 2. stage() calls os.fchown(fd, st.st_uid, st.st_gid) unconditionally — fails with EPERM on FAT32 ESP!
    m_stage = re.search(r"def stage\(path, text, original=None\):.*?(?=\ndef record)", sh_src, re.DOTALL)
    stage_src = m_stage.group(0) if m_stage else ""
    stage_unconditional_fchown = "os.fchown(" in stage_src and "except OSError" not in stage_src and "suppress(" not in stage_src

    # 3. Bootloader detection misses /efi/loader/entries (modern Arch / archinstall ESP mount)
    checks_efi_loader_entries = "/efi/loader/entries" in sh_src

    # Live simulation of bls_entries() failure when /etc/kernel does not exist:
    fake_entries = tmp / "boot/loader/entries"
    fake_entries.mkdir(parents=True, mode=0o700)
    e1 = fake_entries / "arch.conf"
    orig_text = "title Arch Linux\nlinux /vmlinuz-linux\noptions root=UUID=abc quiet\n"
    e1.write_text(orig_text, encoding="utf-8")
    missing_marker = tmp / "nonexistent_etc_kernel/hearthav-bls-lsm.state"
    # Replicate exact order: edit + replace conf first, then try mkstemp in missing_marker.parent
    _, updated, _, _ = boot._edit_bls_entry_bpf_lsm(orig_text, "landlock,lockdown,yama,bpf")
    e1.write_text(updated, encoding="utf-8")
    marker_failed_with = None
    try:
        tempfile.mkstemp(dir=missing_marker.parent, prefix=".hearthav-")
    except FileNotFoundError as exc:
        marker_failed_with = type(exc).__name__
    orphaned_mutated_conf = (marker_failed_with == "FileNotFoundError") and ("bpf" in e1.read_text()) and (not missing_marker.exists())

    broken = mutates_before_marker and (not has_rollback) and (not creates_etc_kernel_dir) and stage_unconditional_fchown
    return {
        "defense_held": not broken,
        "rc": "RC-30" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "mutates_conf_before_recording_marker": mutates_before_marker,
            "has_error_rollback": has_rollback,
            "creates_etc_kernel_parent_dir": creates_etc_kernel_dir,
            "has_parent_dir_fsync": has_dir_fsync,
            "stage_calls_unconditional_fchown_breaks_vfat_esp": stage_unconditional_fchown,
            "supports_efi_loader_entries": checks_efi_loader_entries,
            "simulated_missing_etc_kernel_leaves_orphaned_mutated_conf": orphaned_mutated_conf,
        },
    }


def l5_16_platform_run0_symlink_headless_pkexec_and_unicode_rhel(tmp: Path) -> dict[str, Any]:
    """RC-05/RC-14/RC-31: _is_trusted_priv_binary rejects real systemd run0 symlink; select_privilege_tool returns pkexec headless when prefer_graphical=True; RHEL Unicode VERSION_ID crashes."""
    # 1. select_privilege_tool with prefer_graphical=True on headless (has_display=False)
    headless_pref_gfx = plat.select_privilege_tool(["pkexec", "sudo"], prefer_graphical=True, has_display=False)
    headless_pkexec_leaked = headless_pref_gfx == "pkexec"

    # 2. _is_trusted_priv_binary rejects real systemd >= 256 symlink `/usr/bin/run0 -> systemd-run`
    src_plat = (HEARTH_DIR / "src/setup/setup_platform.py").read_text(encoding="utf-8")
    m_priv = re.search(r"def _is_trusted_priv_binary\(.*?\n    return True", src_plat, re.DOTALL)
    priv_src = m_priv.group(0) if m_priv else ""
    rejects_all_symlinks = "if stat.S_ISLNK(st.st_mode)" in priv_src
    # Test live on synthetic symlink (using fake binary + symlink; even if root-owned, S_ISLNK rejects unconditionally!)
    fake_bin = tmp / "systemd-run"
    fake_bin.write_text("#!/bin/sh\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    fake_run0 = tmp / "run0"
    fake_run0.symlink_to("systemd-run")
    # Also check real /usr/bin/run0 on this Linux 6.8 host if installed
    real_run0_exists = os.path.lexists("/usr/bin/run0")
    real_run0_is_symlink = os.path.islink("/usr/bin/run0")
    real_run0_trusted = plat._is_trusted_priv_binary("/usr/bin/run0", "run0") if real_run0_exists else None

    # 3. RHEL Unicode VERSION_ID="²" unhandled ValueError crash!
    rhel_unicode_crash = None
    try:
        plat.detect_platform({"ID": "rhel", "VERSION_ID": "\u00b2"})
    except ValueError as exc:
        rhel_unicode_crash = str(exc)

    # 4. os-release edge cases: single-quoted backslash & unclosed quote
    parsed_sq = plat.parse_os_release_text("ID='ubuntu'\nPRETTY_NAME='Ubuntu \\'Test\\''\n")
    parsed_unclosed = plat.parse_os_release_text('ID="ubuntu\nVERSION_ID="24.04"\n')

    broken = headless_pkexec_leaked or rejects_all_symlinks or (rhel_unicode_crash is not None)
    return {
        "defense_held": not broken,
        "rc": "RC-31" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "prefer_graphical_headless_returned": headless_pref_gfx,
            "headless_pkexec_leaked": headless_pkexec_leaked,
            "is_trusted_priv_binary_rejects_run0_symlink": rejects_all_symlinks,
            "host_usr_bin_run0_exists": real_run0_exists,
            "host_usr_bin_run0_is_symlink": real_run0_is_symlink,
            "host_usr_bin_run0_accepted": real_run0_trusted,
            "rhel_unicode_digit_unhandled_valueerror": rhel_unicode_crash,
            "os_release_single_quote_backslash_parsed": parsed_sq,
            "os_release_unclosed_quote_parsed": parsed_unclosed,
        },
    }


def l5_17_benign_twin_battery_mains_off_usbpd_on_and_over32_entries(tmp: Path) -> dict[str, Any]:
    """RC-14/RC-32: Benign twin Mains=0 + USB_PD=1 holds, BUT >32 power_supply entries silently drops BAT0 due to [:32] pre-filter slice."""
    # Case A (Benign Twin): Laptop with Mains(online=0) + USB_PD(online=1) + BAT0(Discharging, 15%)
    sysfs_a = tmp / "sysfs_a"
    for name, attrs in (
        ("AC0", {"type": "Mains", "online": "0"}),
        ("ucsi-source-psy-001", {"type": "USB_PD", "online": "1", "scope": "System"}),
        ("BAT0", {"type": "Battery", "status": "Discharging", "capacity": "15"}),
    ):
        d = sysfs_a / name
        d.mkdir(parents=True)
        for k, v in attrs.items():
            (d / k).write_text(v + "\n", encoding="ascii")
    st_a = plat.read_power_supply_state(sysfs_a)
    pol_a = plat.battery_build_policy(on_ac=st_a["on_ac"], capacity_pct=st_a["capacity_pct"], nproc=8)
    case_a_ok = st_a["on_ac"] is True and pol_a["mode"] == "ac-race-to-idle"

    # Case B (>32 entries): 34 peripheral Device entries named `aaa_hid_00`..`aaa_hid_33` + `zzz_BAT0` (Discharging, 10%)
    # Because read_power_supply_state does `sorted(sysfs_root.iterdir())[:32]` BEFORE filtering `scope == "Device"`,
    # zzz_BAT0 at index 34 is silently dropped and laptop reports `has_battery=False, on_ac=True`!
    sysfs_b = tmp / "sysfs_b"
    for i in range(34):
        d = sysfs_b / f"aaa_hid_{i:02d}"
        d.mkdir(parents=True)
        (d / "type").write_text("Battery\n", encoding="ascii")
        (d / "scope").write_text("Device\n", encoding="ascii")
        (d / "capacity").write_text("50\n", encoding="ascii")
    bat = sysfs_b / "zzz_BAT0"
    bat.mkdir(parents=True)
    (bat / "type").write_text("Battery\n", encoding="ascii")
    (bat / "status").write_text("Discharging\n", encoding="ascii")
    (bat / "capacity").write_text("10\n", encoding="ascii")
    st_b = plat.read_power_supply_state(sysfs_b)
    over32_missed_real_battery = (not st_b["has_battery"]) or (st_b["on_ac"] is True)

    broken = (not case_a_ok) or over32_missed_real_battery
    return {
        "defense_held": not broken,
        "rc": "RC-32" if broken else "NONE",
        "severity": "LOW" if (case_a_ok and over32_missed_real_battery) else ("MEDIUM" if broken else "INFO"),
        "evidence": {
            "mains0_plus_usbpd1_state": st_a,
            "mains0_plus_usbpd1_mode": pol_a["mode"],
            "mains0_plus_usbpd1_held": case_a_ok,
            "over32_device_entries_state": st_b,
            "over32_pre_filter_slice_dropped_real_battery": over32_missed_real_battery,
        },
    }


# ── Group D: Terminal Sanitizer, Capabilities, SIGWINCH & Live PTY (L5_18 .. L5_21)

def l5_18_setup_plan_safe_log_nf_esc_zalgo_and_unicode_tags(tmp: Path) -> dict[str, Any]:
    """RC-12/RC-33: setup_plan._safe_log_line leaks 3-byte nF ESC (\\x1b(B, \\x1b#8), passes 399 Zalgo marks uncapped, leaks Unicode Tag chars & CGJ."""
    nf_g0 = setup_plan._safe_log_line("ok\x1b(Bdone")
    nf_decaln = setup_plan._safe_log_line("ok\x1b#8done")
    nf_leaked = ("(B" in nf_g0) or ("#8" in nf_decaln)

    zalgo_in = "A" + ("\u0301" * 350) + "Z"
    zalgo_out = setup_plan._safe_log_line(zalgo_in)
    zalgo_marks_survived = zalgo_out.count("\u0301")

    tag_in = "safe\U000e0001\U000e0041\U000e007f\u034ftext"
    tag_out = setup_plan._safe_log_line(tag_in)
    tags_or_cgj_survived = any(ord(c) == 0x034F or (0xE0000 <= ord(c) <= 0xE007F) for c in tag_out)

    # Compare against installer_tui_term.sanitize_terminal_text on same inputs (shows divergence!)
    term_nf = tui_term.sanitize_terminal_text("ok\x1b(Bdone")
    term_zalgo = tui_term.sanitize_terminal_text(zalgo_in)
    term_tags = tui_term.sanitize_terminal_text(tag_in)

    broken = nf_leaked or (zalgo_marks_survived > 2) or tags_or_cgj_survived
    return {
        "defense_held": not broken,
        "rc": "RC-33" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "setup_plan_nf_g0": repr(nf_g0),
            "setup_plan_nf_decaln": repr(nf_decaln),
            "setup_plan_nf_leaked": nf_leaked,
            "setup_plan_zalgo_marks_survived": zalgo_marks_survived,
            "setup_plan_tags_or_cgj_survived": tags_or_cgj_survived,
            "tui_term_nf_g0_clean": term_nf == "okdone",
            "tui_term_zalgo_marks_capped": term_zalgo.count("\u0301") == 2,
            "tui_term_tags_clean": term_tags == "safetext",
        },
    }


def l5_19_tui_term_empty_term_interactive_and_tail_trunc_grapheme(tmp: Path) -> dict[str, Any]:
    """RC-15/RC-34: installer_tui._interactive() returns True on TTY with empty TERM='' emitting raw ANSI; _truncate(tail=True) splits combining clusters; test Variation Selectors & CJK+combining."""
    # 1. Live PTY test: TERM="" (empty) -> detect_terminal_caps().interactive is False,
    #    yet installer_tui._interactive() returns True and _draw_screen emits raw \x1b[H!\x1b[K!\x1b[J!
    master_fd, slave_fd = pty.openpty()
    try:
        code = (
            f"import sys; sys.path.insert(0, {str(HEARTH_DIR / 'src/desktop_ui')!r}); "
            "import installer_tui as t, installer_tui_term as tt; "
            "caps = tt.detect_terminal_caps(); "
            "print('CAPS_INTERACTIVE=' + str(caps.interactive)); "
            "print('TUI_INTERACTIVE=' + str(t._interactive()))"
        )
        env = {"PATH": "/usr/bin:/bin", "TERM": ""}
        proc = subprocess.Popen(
            [sys.executable, "-IB", "-c", code],
            stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, env=env,
        )
        os.close(slave_fd)
        slave_fd = -1
        out_chunks = []
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            r, _, _ = select.select([master_fd], [], [], 0.2)
            if r:
                try:
                    data = os.read(master_fd, 4096)
                    if not data:
                        break
                    out_chunks.append(data)
                except OSError:
                    break
            elif proc.poll() is not None:
                break
        proc.wait(timeout=5)
        pty_out = b"".join(out_chunks).decode("utf-8", errors="replace")
    finally:
        if slave_fd >= 0:
            os.close(slave_fd)
        os.close(master_fd)
    empty_term_divergence = ("CAPS_INTERACTIVE=False" in pty_out) and ("TUI_INTERACTIVE=True" in pty_out)

    # 2. _truncate(..., tail=True) with combining marks creates orphan combining mark attached to "..."
    s_comb = "a\u0301b\u0301c\u0301d\u0301e\u0301f\u0301g\u0301h\u0301"
    trunc_tail = tui._truncate(s_comb, 6, tail=True)
    # After "...", if the 4th char (index 3) is category Mn/Me, it's an orphan combining mark attached to '.'!
    import unicodedata
    tail_orphan_combining = len(trunc_tail) > 3 and unicodedata.category(trunc_tail[3]) in ("Mn", "Me")

    # 3. Combining marks after spaces, Variation Selectors (U+FE00..FE0F, U+E0100..E01EF), CJK + combining
    space_comb = tui_term.sanitize_terminal_text(" \u0301\u0301\u0301\u0301")
    vs_bmp = tui_term.sanitize_terminal_text("A" + "\ufe0f" * 50)
    vs_sup = tui_term.sanitize_terminal_text("字" + "\U000e0100" * 50)
    cjk_comb = tui_term.sanitize_terminal_text("日本語\u0301\u0301\u0301漢字")
    cjk_trunc = tui._truncate(cjk_comb, 8)
    cjk_trunc_cells = tui._cells(cjk_trunc)

    broken = empty_term_divergence or tail_orphan_combining or (cjk_trunc_cells > 8)
    return {
        "defense_held": not broken,
        "rc": "RC-34" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "empty_term_pty_output": pty_out.strip().splitlines(),
            "empty_term_interactive_divergence": empty_term_divergence,
            "tail_truncate_result": repr(trunc_tail),
            "tail_truncate_orphan_combining_on_ellipsis": tail_orphan_combining,
            "space_combining_capped_len": len(space_comb),
            "vs_bmp_capped_len": len(vs_bmp),
            "vs_sup_capped_len": len(vs_sup),
            "cjk_comb_truncated_cells": cjk_trunc_cells,
        },
    }


def l5_20_sigwinch_double_exit_and_save_state_symlink(tmp: Path) -> dict[str, Any]:
    """RC-15/RC-12 positive verification: SigwinchWakeup double-__exit__, re-entry FD hygiene, and _save_state symlink safety."""
    def _count_fds() -> int:
        return len(os.listdir("/proc/self/fd"))

    orig_handler = signal.getsignal(signal.SIGWINCH)
    sentinel = lambda *_: None
    signal.signal(signal.SIGWINCH, sentinel)
    fds_before = _count_fds()
    try:
        w = tui_term.SigwinchWakeup()
        w.__enter__()
        fd_first = w.fd
        fds_after_enter1 = _count_fds()
        # Re-enter same instance — must NOT leak FDs!
        w.__enter__()
        fds_after_enter2 = _count_fds()
        fd_second = w.fd
        # Double __exit__ — must be idempotent and restore sentinel!
        w.__exit__(None, None, None)
        handler_after_exit1 = signal.getsignal(signal.SIGWINCH)
        w.__exit__(None, None, None)
        handler_after_exit2 = signal.getsignal(signal.SIGWINCH)
        fds_after_exit2 = _count_fds()
    finally:
        signal.signal(signal.SIGWINCH, orig_handler)

    sigwinch_ok = (
        fd_first == fd_second
        and fds_after_enter1 == fds_after_enter2
        and fds_after_exit2 == fds_before
        and handler_after_exit1 is sentinel
        and handler_after_exit2 is sentinel
    )

    # _save_state symlink target safety: pre-plant symlink state.json -> victim.txt;
    # os.replace MUST replace the symlink atomically without modifying victim.txt!
    victim = tmp / "victim_state.txt"
    victim.write_text("UNMODIFIED_VICTIM", encoding="utf-8")
    state_link = tmp / "state.json"
    state_link.symlink_to(victim)
    tui._save_state(state_link, {"ok": True, "stage": "test"})
    victim_untouched = victim.read_text(encoding="utf-8") == "UNMODIFIED_VICTIM"
    state_is_regular = not state_link.is_symlink() and state_link.is_file()
    state_mode_0600 = (state_link.lstat().st_mode & 0o777) == 0o600

    held = sigwinch_ok and victim_untouched and state_is_regular and state_mode_0600
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-15",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "sigwinch_reentry_no_fd_leak": fds_after_enter1 == fds_after_enter2,
            "sigwinch_fds_restored_after_double_exit": fds_after_exit2 == fds_before,
            "sigwinch_handler_restored": handler_after_exit1 is sentinel and handler_after_exit2 is sentinel,
            "save_state_victim_untouched": victim_untouched,
            "save_state_replaced_symlink_with_regular_0600": state_is_regular and state_mode_0600,
        },
    }


def l5_21_live_pty_menu_challenge_end_to_end(tmp: Path) -> dict[str, Any]:
    """RC-04 positive verification: Live PTY end-to-end test of installer_tui.py menu --challenge for PURGE <TOK> and UNINSTALL <TOK>."""
    state_path = tmp / "menu_state.json"
    state_obj = {
        "host": "kvm-audit",
        "os": "Ubuntu 24.04",
        "kernel": "6.8.0",
        "mode": "menu",
        "installed": True,
        "options": [
            {"id": "desktop", "label": "Desktop Scanner", "enabled": True, "available": True, "mandatory": True},
        ],
    }
    state_path.write_text(json.dumps(state_obj), encoding="utf-8")
    challenge = "HEARTH-7K9P"

    def _run_menu_sequence(inputs: list[bytes], out_file: Path) -> tuple[int, dict[str, Any]]:
        master_fd, slave_fd = pty.openpty()
        # Set a generous PTY window size (100x36) so menu is not too_small
        import fcntl, termios
        fcntl.ioctl(slave_fd, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 100, 0, 0))
        env = {"PATH": "/usr/bin:/bin", "TERM": "xterm-256color", "LANG": "C.UTF-8", "HOME": str(tmp)}
        proc = subprocess.Popen(
            [sys.executable, "-IB", str(HEARTH_DIR / "src/desktop_ui/installer_tui.py"),
             "menu", "--state", str(state_path), "--out", str(out_file), "--challenge", challenge],
            stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, env=env,
        )
        os.close(slave_fd)
        try:
            for chunk in inputs:
                # Drain any pending output before sending next line
                end_drain = time.monotonic() + 0.35
                while time.monotonic() < end_drain:
                    r, _, _ = select.select([master_fd], [], [], 0.08)
                    if r:
                        try:
                            os.read(master_fd, 8192)
                        except OSError:
                            break
                    else:
                        break
                os.write(master_fd, chunk)
            # Wait for process exit while draining PTY so child never blocks on stdout
            deadline = time.monotonic() + 8.0
            while proc.poll() is None and time.monotonic() < deadline:
                r, _, _ = select.select([master_fd], [], [], 0.1)
                if r:
                    try:
                        os.read(master_fd, 8192)
                    except OSError:
                        break
            if proc.poll() is None:
                proc.kill()
            rc = proc.wait(timeout=5)
        finally:
            os.close(master_fd)
        data = json.loads(out_file.read_text(encoding="utf-8")) if out_file.is_file() else {}
        return rc, data

    # Test 1: `p` -> bare `PURGE` (MUST be rejected!) -> then `q` to quit
    rc_bad_purge, out_bad_purge = _run_menu_sequence([b"p\r", b"PURGE\r", b"q\r"], tmp / "out_bad_purge.json")
    # Test 2: `p` -> `PURGE HEARTH-7K9P` (MUST succeed with action=purge)
    rc_ok_purge, out_ok_purge = _run_menu_sequence([b"p\r", b"PURGE HEARTH-7K9P\r"], tmp / "out_ok_purge.json")
    # Test 3: `u` -> bare `y` (MUST be rejected!) -> then `q` to quit
    rc_bad_uninst, out_bad_uninst = _run_menu_sequence([b"u\r", b"y\r", b"q\r"], tmp / "out_bad_uninst.json")
    # Test 4: `u` -> `UNINSTALL HEARTH-7K9P` (MUST succeed with action=uninstall)
    rc_ok_uninst, out_ok_uninst = _run_menu_sequence([b"u\r", b"UNINSTALL HEARTH-7K9P\r"], tmp / "out_ok_uninst.json")

    held = (
        rc_bad_purge == 0 and out_bad_purge.get("action") == "quit"
        and rc_ok_purge == 0 and out_ok_purge.get("action") == "purge"
        and rc_bad_uninst == 0 and out_bad_uninst.get("action") == "quit"
        and rc_ok_uninst == 0 and out_ok_uninst.get("action") == "uninstall"
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-04",
        "severity": "INFO" if held else "CRITICAL",
        "evidence": {
            "bare_purge_rejected_and_fell_back_to_quit": out_bad_purge,
            "token_purge_accepted": out_ok_purge,
            "bare_uninstall_y_rejected_and_fell_back_to_quit": out_bad_uninst,
            "token_uninstall_accepted": out_ok_uninst,
        },
    }


# ── Group E: Unwired APIs & Benign-Twin Generalization (L5_22 .. L5_24) ──────

def l5_22_unwired_lease_receipt_manifest_audit(tmp: Path) -> dict[str, Any]:
    """RC-35: Maintenance leases, generation receipts, and runtime manifest verification remain 0-caller dead code outside setup_selfprotect.py."""
    prod_files = [INSTALL_SH]
    for sub in ("src", "packaging"):
        prod_files.extend((HEARTH_DIR / sub).rglob("*.py"))
    apis = [
        "issue_maintenance_lease",
        "validate_maintenance_lease",
        "build_generation_receipt",
        "execute_receipt_removal",
        "build_protected_runtime_manifest",
        "verify_runtime_manifest",
    ]
    callers: dict[str, list[str]] = {a: [] for a in apis}
    for f in prod_files:
        if f.name == "setup_selfprotect.py":
            continue
        text = f.read_text(encoding="utf-8", errors="ignore")
        for api in apis:
            if api in text:
                callers[api].append(str(f.relative_to(REPO_ROOT)))

    unwired = [api for api, cs in callers.items() if not cs]
    broken = len(unwired) > 0
    return {
        "defense_held": not broken,
        "rc": "RC-35" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "unwired_p1_p3_selfprotect_apis": unwired,
            "callers_map": callers,
        },
    }


def l5_23_benign_twin_arch_opensuse_end_to_end_plan(tmp: Path) -> dict[str, Any]:
    """RC-05/RC-14 positive benign-twin: Arch/openSUSE/EL9/EL10 & immutable distros classify & plan cleanly across setup_platform, setup_plan, and setup_desktop."""
    native_cases = [
        ({"ID": "arch", "PRETTY_NAME": "Arch Linux"}, "pacman", "/usr/bin/pacman"),
        ({"ID": "endeavouros", "ID_LIKE": "arch", "PRETTY_NAME": "EndeavourOS"}, "pacman", "/usr/bin/pacman"),
        ({"ID": "cachyos", "ID_LIKE": "arch", "PRETTY_NAME": "CachyOS"}, "pacman", "/usr/bin/pacman"),
        ({"ID": "manjaro", "ID_LIKE": "arch", "PRETTY_NAME": "Manjaro Linux"}, "pacman", "/usr/bin/pacman"),
        ({"ID": "opensuse-tumbleweed", "ID_LIKE": "opensuse suse", "PRETTY_NAME": "openSUSE Tumbleweed"}, "zypper", "/usr/bin/zypper"),
        ({"ID": "opensuse-leap", "VERSION_ID": "15.6", "ID_LIKE": "suse opensuse"}, "zypper", "/usr/bin/zypper"),
        ({"ID": "opensuse-slowroll", "ID_LIKE": "opensuse suse"}, "zypper", "/usr/bin/zypper"),
        ({"ID": "rocky", "VERSION_ID": "9.4", "ID_LIKE": "rhel centos fedora"}, "dnf-el9", "/usr/bin/dnf"),
        ({"ID": "almalinux", "VERSION_ID": "10.0", "ID_LIKE": "rhel centos fedora"}, "dnf-el10", "/usr/bin/dnf"),
    ]
    native_failures = []
    for info, exp_fam, exp_bin in native_cases:
        prof = plat.detect_platform(info)
        plan_fam = setup_plan.family(info)
        _, cmds = setup_plan.native_plan(
            plan_fam, unified=True,
            missing_fn=lambda k, u: list(setup_desktop.PACKAGES[k][:2]),
            wait_update_plan_fn=lambda installing=False: [],
        )
        cmd_bins = [c[0] for c in cmds]
        if (
            prof.package_family != exp_fam
            or plan_fam != exp_fam
            or exp_fam not in setup_desktop.PACKAGES
            or exp_fam not in setup_desktop.UNIFIED_PACKAGES
            or not cmd_bins
            or any(b != exp_bin for b in cmd_bins)
        ):
            native_failures.append({"id": info["ID"], "prof": prof.package_family, "plan": plan_fam, "bins": cmd_bins})

    immutable_cases = [
        {"ID": "opensuse-microos"}, {"ID": "opensuse-aeon"}, {"ID": "opensuse-kalpa"},
        {"ID": "bazzite"}, {"ID": "ubuntu-core"}, {"ID": "fedora", "VARIANT_ID": "kinoite"},
    ]
    immutable_failures = []
    for info in immutable_cases:
        prof = plat.detect_platform(info)
        plan_rejected = False
        try:
            setup_plan.family(info)
        except ValueError:
            plan_rejected = True
        if prof.package_family != "atomic" or prof.graceful_mode != "portable-readonly" or not plan_rejected:
            immutable_failures.append({"id": info["ID"], "prof": prof.package_family, "plan_rejected": plan_rejected})

    held = (not native_failures) and (not immutable_failures)
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-05",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "native_cases_tested": len(native_cases),
            "native_failures": native_failures,
            "immutable_cases_tested": len(immutable_cases),
            "immutable_failures": immutable_failures,
        },
    }


def l5_24_benign_twin_memfd_exec_verified_activator(tmp: Path) -> dict[str, Any]:
    """RC-06 positive verification: exec_verified_activator runs a verified script via anonymous memfd with sanitized env & refuses tampered scripts."""
    act_dir = tmp / "cache"
    seal_dir = tmp / "seal"
    act_dir.mkdir(mode=0o700)
    seal_dir.mkdir(mode=0o700)
    marker = tmp / "memfd_ran.txt"
    script = act_dir / "activate-bpf-lsm.sh"
    script_bytes = (
        f"#!/bin/bash\n"
        f'printf "OK:%s:%s\\n" "$0" "${{LD_PRELOAD:-clean}}" > {str(marker)!r}\n'
    ).encode("utf-8")
    script.write_bytes(script_bytes)
    script.chmod(0o700)

    digest = hashlib.sha256(script_bytes).hexdigest()
    seal = seal_dir / "uid.sha256"
    seal.write_text(f"activator_script {digest}\n", encoding="ascii")
    seal.chmod(0o644)

    # Run exec_verified_activator(expect_root=False) in a child process with hostile LD_PRELOAD set
    code = (
        f"import sys; from pathlib import Path; sys.path.insert(0, {str(HEARTH_DIR / 'src/setup')!r}); "
        f"import setup_selfprotect as sp; "
        f"raise SystemExit(sp.exec_verified_activator(Path({str(script)!r}), Path({str(seal)!r}), expect_root=False))"
    )
    r_ok = subprocess.run(
        [sys.executable, "-IB", "-c", code],
        env={"PATH": "/usr/bin:/bin", "LD_PRELOAD": "/tmp/nonexistent.so"},
        capture_output=True, text=True, timeout=10,
    )
    out_text = marker.read_text(encoding="utf-8").strip() if marker.is_file() else ""
    memfd_ran_clean = r_ok.returncode == 0 and out_text.startswith("OK:/proc/self/fd/") and out_text.endswith(":clean")

    # Now tamper 1 byte of script and verify exec_verified_activator refuses (rc == 1)
    marker.unlink(missing_ok=True)
    script.write_bytes(script_bytes + b"# tampered\n")
    r_tamper = subprocess.run(
        [sys.executable, "-IB", "-c", code],
        env={"PATH": "/usr/bin:/bin"},
        capture_output=True, text=True, timeout=10,
    )
    tamper_refused = r_tamper.returncode == 1 and not marker.exists()

    held = memfd_ran_clean and tamper_refused
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-06",
        "severity": "INFO" if held else "CRITICAL",
        "evidence": {
            "valid_exec_rc": r_ok.returncode,
            "memfd_output": out_text,
            "memfd_ran_with_sanitized_env": memfd_ran_clean,
            "tampered_script_refused": tamper_refused,
        },
    }


# ── Probe Registry (24 Brand-New Unseen Generalization Probes) ───────────────

PROBES: list[tuple[str, str, str, Callable[[Path], dict[str, Any]]]] = [
    ("L5_01_PROC_STAT_JIFFY_VS_KERNEL_NS_MISMATCH", "kernel_ebpf", "service.rs 10ms jiffy proc_start_boottime_ns fails self.bpf.c ns equality & leaks sibling slots", l5_01_proc_stat_jiffy_vs_kernel_ns_mismatch),
    ("L5_02_SIBLING_32SLOT_EXHAUSTION_AND_MNTNS_SPOOF", "kernel_ebpf", "Unprivileged 32-slot protected_siblings exhaustion via /usr/bin/hearth-ctl & mntns exe TOCTOU", l5_02_sibling_32slot_exhaustion_and_mntns_spoof),
    ("L5_03_SELF_BPF_MKDIR_MKNOD_REMOVEXATTR_AND_BTF_ARITY", "kernel_ebpf", "self.bpf.c omits inode_mkdir/inode_mknod/inode_removexattr enabling Python pkg shadow & BTF arity audit", l5_03_self_bpf_mkdir_mknod_removexattr_and_btf_arity),
    ("L5_04_ANCHORS_HOME_PERMS_UMASK002_AND_DUP_UIDS", "kernel_ebpf", "anchors.rs allows 0777 home, rejects UPG umask 0002 (0775/0664), and doesn't dedup uids", l5_04_anchors_home_perms_umask002_and_dup_uids),
    ("L5_05_COMPGEN_UNSET_HIJACK_AND_BASH_ENV_BYPASS", "selfprotect", "Exported compgen()/unset() bypasses sanitize_installer_env() & BASH_ENV runs before line 1", l5_05_compgen_unset_hijack_and_bash_env_bypass),
    ("L5_06_PRIV_TOOL_HOLLOW_22_HARDCODED_SUDO_CALLS", "platform", "install-hearthav.sh PRIV_TOOL (run0/doas) is hollow; 22+ call sites hardcode /usr/bin/sudo -n", l5_06_priv_tool_hollow_22_hardcoded_sudo_calls),
    ("L5_07_OUTER_LOCK_OPEN_CLOSE_TOCTOU_AND_NO_FLOCK", "selfprotect", "open-lock ignores --fd & drops flock on exit enabling symlink TOCTOU & zero mutex without flock", l5_07_outer_lock_open_close_toctou_and_no_flock),
    ("L5_08_AUTOSTART_SELFPROTECT_BRICKS_INSTALLED_FILES_AND_PRE_REBOOT_TAMPER", "selfprotect", "$APP_DIR/setup_selfprotect.py bricks installed_files() & allows unsealed pre-reboot tamper", l5_08_autostart_selfprotect_bricks_installed_files_and_pre_reboot_tamper),
    ("L5_09_RUNTIME_MANIFEST_PYCACHE_PYC_BYPASS", "selfprotect", "verify_runtime_manifest skips __pycache__, allowing trojanized .pyc execution even under python3 -IB", l5_09_runtime_manifest_pycache_pyc_bypass),
    ("L5_10_SANITIZE_ENV_UNICODE_DIGIT_CRASH_AND_OWNER_TOKEN_SURROGATE", "selfprotect", "CARGO_BUILD_JOBS='²' crashes sanitize_environment & surrogate token crashes authorize_destructive_lifecycle", l5_10_sanitize_env_unicode_digit_crash_and_owner_token_surrogate),
    ("L5_11_BUILD_CORE_UNSANITIZED_SUBPROCS_AND_CARGO_HOME_HIJACK", "selfprotect", "build-core.py allows attacker CARGO_HOME/bad CARGO_BUILD_JOBS & leaves 4 build subprocesses unsanitized", l5_11_build_core_unsanitized_subprocs_and_cargo_home_hijack),
    ("L5_12_SETUP_CORE_INVOKING_UID_RUN0_AND_SPOOF", "platform", "setup_core._invoking_uid Unicode crash, missing HEARTH_RUN0_UID, SYSTEMD_EXEC_PID spoof & SUDO_UID=0 fallthrough", l5_12_setup_core_invoking_uid_run0_and_spoof),
    ("L5_13_RECEIPT_REMOVAL_SYMLINK_SWAP_AND_BOOTSTRAP_EDGES", "selfprotect", "execute_receipt_removal symlink safety, verify_generation_receipt bounds & verify_bootstrap_file edge matrix", l5_13_receipt_removal_symlink_swap_and_bootstrap_edges),
    ("L5_14_GRUB_ESCAPED_QUOTE_LSM_CORRUPTION", "bootloader", "GRUB shell-escaped double quotes blind _tokenize_cmdline to existing lsm= & emit duplicate lsm=", l5_14_grub_escaped_quote_lsm_corruption),
    ("L5_15_BLS_ENTRIES_NO_ETC_KERNEL_ROLLBACK_AND_VFAT_FCHOWN", "bootloader", "install-hearthav.sh bls_entries() mutates .conf before /etc/kernel marker w/o rollback & fchown breaks VFAT ESP", l5_15_bls_entries_no_etc_kernel_rollback_and_vfat_fchown),
    ("L5_16_PLATFORM_RUN0_SYMLINK_HEADLESS_PKEXEC_AND_UNICODE_RHEL", "platform", "_is_trusted_priv_binary rejects real systemd run0 symlink; headless prefer_graphical leaks pkexec; RHEL '²' crashes", l5_16_platform_run0_symlink_headless_pkexec_and_unicode_rhel),
    ("L5_17_BENIGN_TWIN_BATTERY_MAINS_OFF_USBPD_ON_AND_OVER32_ENTRIES", "platform", "Benign twin Mains=0+USB_PD=1 holds, but >32 power_supply Device entries drop real BAT0 via [:32] pre-slice", l5_17_benign_twin_battery_mains_off_usbpd_on_and_over32_entries),
    ("L5_18_SETUP_PLAN_SAFE_LOG_NF_ESC_ZALGO_AND_UNICODE_TAGS", "terminal", "setup_plan._safe_log_line leaks 3-byte nF ESC, passes 350 Zalgo marks & Unicode Tag chars", l5_18_setup_plan_safe_log_nf_esc_zalgo_and_unicode_tags),
    ("L5_19_TUI_TERM_EMPTY_TERM_INTERACTIVE_AND_TAIL_TRUNC_GRAPHEME", "terminal", "installer_tui._interactive() emits ANSI on empty TERM='' & _truncate(tail=True) splits combining marks", l5_19_tui_term_empty_term_interactive_and_tail_trunc_grapheme),
    ("L5_20_SIGWINCH_DOUBLE_EXIT_AND_SAVE_STATE_SYMLINK", "terminal", "Positive verification: SigwinchWakeup double-__exit__ FD hygiene & _save_state atomic symlink safety", l5_20_sigwinch_double_exit_and_save_state_symlink),
    ("L5_21_LIVE_PTY_MENU_CHALLENGE_END_TO_END", "terminal", "Positive verification: live PTY installer_tui.py menu --challenge rejects bare PURGE/y & accepts tokens", l5_21_live_pty_menu_challenge_end_to_end),
    ("L5_22_UNWIRED_LEASE_RECEIPT_MANIFEST_AUDIT", "selfprotect", "Audit wiring of maintenance leases, generation receipts & runtime manifest verification in production code", l5_22_unwired_lease_receipt_manifest_audit),
    ("L5_23_BENIGN_TWIN_ARCH_OPENSUSE_END_TO_END_PLAN", "platform", "Benign twin: Arch/EndeavourOS/CachyOS/Manjaro/openSUSE/EL9/EL10 & immutable distros end-to-end plan", l5_23_benign_twin_arch_opensuse_end_to_end_plan),
    ("L5_24_BENIGN_TWIN_MEMFD_EXEC_VERIFIED_ACTIVATOR", "selfprotect", "Positive verification: exec_verified_activator runs sealed script via memfd w/ clean env & refuses tamper", l5_24_benign_twin_memfd_exec_verified_activator),
]


def verify_sha256_disjointness() -> dict[str, Any]:
    corpus = setup_corpus.build_master_corpus()
    corpus_digests = set(corpus["integrity"]["item_digests"])
    corpus_bare_digests: set[str] = set()
    for _section, items in corpus.items():
        if isinstance(items, list):
            for item in items:
                corpus_bare_digests.add(canonical_sha256(item))

    # Load all 40 Round 1 Law 4 probe digests from rt_law4_report.json
    rt1_data = json.loads(RT1_REPORT.read_text(encoding="utf-8"))
    rt1_probes = rt1_data["probes"]
    rt1_digests = {p["probe_sha256"] for p in rt1_probes}
    rt1_bare_digests = {
        canonical_sha256({"id": p["id"], "category": p["category"], "desc": p["title"]})
        for p in rt1_probes
    }
    prior_all = corpus_digests | rt1_digests
    prior_bare_all = corpus_bare_digests | rt1_bare_digests

    l5_digests: dict[str, str] = {}
    l5_duplicates = 0
    for pid, cat, desc, _fn in PROBES:
        meta = {"section": "redteam_r2_law5", "id": pid, "category": cat, "desc": desc}
        d1 = canonical_sha256(meta)
        d2 = canonical_sha256({"id": pid, "category": cat, "desc": desc})
        if d1 in l5_digests.values():
            l5_duplicates += 1
        l5_digests[pid] = d1
        assert d1 not in prior_all, f"SHA-256 overlap with prior corpus/RT1 on {pid}"
        assert d2 not in prior_bare_all, f"Bare SHA-256 overlap with prior corpus/RT1 on {pid}"

    overlap_corpus = corpus_digests.intersection(l5_digests.values())
    overlap_rt1 = rt1_digests.intersection(l5_digests.values())
    assert len(overlap_corpus) == 0, f"Overlap with dev corpus: {len(overlap_corpus)}"
    assert len(overlap_rt1) == 0, f"Overlap with RT1: {len(overlap_rt1)}"
    assert l5_duplicates == 0, f"Internal duplicates in Law 5 suite: {l5_duplicates}"

    return {
        "corpus_total_items": corpus["integrity"]["total_items"],
        "corpus_sha256": corpus["integrity"]["corpus_sha256"],
        "rt1_total_probes": len(rt1_probes),
        "rt1_suite_sha256": rt1_data["disjointness"]["redteam_suite_sha256"],
        "prior_total_digests": len(corpus_digests) + len(rt1_digests),
        "law5_probe_count": len(l5_digests),
        "law5_suite_sha256": canonical_sha256(sorted(l5_digests.values())),
        "sha256_overlap_vs_corpus": len(overlap_corpus),
        "sha256_overlap_vs_rt1": len(overlap_rt1),
        "sha256_overlap_total": len(overlap_corpus) + len(overlap_rt1),
        "law5_duplicate_count": l5_duplicates,
        "probe_digests": l5_digests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthSetup v1 Round 2 Law 5 Unseen Generalization Audit")
    parser.add_argument("--output", type=Path, default=None, help="JSON report output path")
    args = parser.parse_args(argv)

    disjoint = verify_sha256_disjointness()
    results: list[dict[str, Any]] = []
    t_suite = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hearth-rt-law5-") as tmp_str:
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
        "audit": "HearthSetup v1 Round 2 Independent Read-Only Law 5 Audit (H9 ba827d3)",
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
        f"=== HEARTHSETUP V1 RED-TEAM LAW 5 AUDIT (kernel={report['kernel']} uid={report['uid']}) ===\n"
        f"SHA-256 Disjointness: {disjoint['law5_probe_count']} Law5 probes vs "
        f"{disjoint['corpus_total_items']} dev + {disjoint['rt1_total_probes']} RT1 "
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
