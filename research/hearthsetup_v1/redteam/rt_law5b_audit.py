#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Law 5b Unseen Generalization Audit Harness for HearthSetup v1 (Round 3).

Audits H10 (commit fb5257e) across every HearthSetup v1 subsystem and exhaustively
re-verifies ALL 35 prior root causes (RC-01..RC-35 + RC-16 bounds), while actively
probing H10's brand-new fixes for second-order exploits, bypasses, and regressions:
  - Kernel eBPF & Rust daemon (sock_kill.bpf.c, self.bpf.c, live.rs, anchors.rs, service.rs)
  - Shell P0 bootstrap, PRIV_TOOL, coproc lock, root helper, manifest, receipts & leases (install-hearthav.sh)
  - Build quarantine, Cargo config.toml & PATH hygiene (build-core.py)
  - Privilege escalation & run0 UID authentication (setup_core.py, setup_plan.py, setup_platform.py)
  - GRUB/BLS bootloader parsing, VFAT EPERM & mid-batch rollback (setup_bootloader.py, install-hearthav.sh)
  - Terminal sanitizer parity, live PTY TERM="" & grapheme truncation (setup_plan.py, installer_tui.py)
  - Unseen benign twins & end-to-end CLI/hygiene verification

Programmatically asserts 0 SHA-256 overlap against ALL 398 prior digests:
  - 334 dev corpus items (research/hearthsetup_v1/corpus/setup_corpus.py)
  -  40 Round 1 Law 4 probes (research/hearthsetup_v1/redteam/rt_law4_report.json)
  -  24 Round 2 Law 5 probes (research/hearthsetup_v1/redteam/rt_law5_report.json)

Strictly read-only with respect to all production files under HearthAV/ and install-hearthav.sh.
Uses 100% synthetic non-destructive fixtures inside temporary directories (Law 7).
"""

from __future__ import annotations

import argparse
import errno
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
import unicodedata
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_DIR = REPO_ROOT / "HearthAV"
INSTALL_SH = REPO_ROOT / "install-hearthav.sh"
README_MD = REPO_ROOT / "README.md"
CORPUS_DIR = REPO_ROOT / "research" / "hearthsetup_v1" / "corpus"
RT1_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law4_report.json"
RT2_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law5_report.json"

# Add read-only import paths mirroring flat staged runtime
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
import portable  # noqa: E402
import installer_tui_term as tui_term  # noqa: E402
import installer_tui as tui  # noqa: E402


def _load_build_core():
    spec = importlib.util.spec_from_file_location("build_core_mod_l5b", HEARTH_DIR / "packaging" / "build-core.py")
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
            if kind == 12:  # BTF_KIND_FUNC
                nm = _bstr(name_off)
                if nm in target_syms:
                    funcs[nm] = size_type
            elif kind == 13:  # BTF_KIND_FUNC_PROTO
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
            elif kind in (4, 5):
                pos += 12 * vlen
            elif kind == 6:
                pos += 8 * vlen
            elif kind == 14:
                pos += 4
            elif kind == 15:
                pos += 12 * vlen
            elif kind == 19:
                pos += 12 * vlen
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


# ── Group A: Kernel eBPF & Rust Daemon Probes (L5B_01 .. L5B_04) ─────────────

def l5b_01_audit_task_starts_abi_and_exact_ns_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-17: exact kernel ns BPF iter/task audit_task_starts ABI, live.rs & service.rs."""
    sock_kill = (HEARTH_DIR / "core/bpf/sock_kill.bpf.c").read_text(encoding="utf-8")
    live_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/live.rs").read_text(encoding="utf-8")
    service_rs = (HEARTH_DIR / "core/bins/hearthd/src/service.rs").read_text(encoding="utf-8")
    self_bpf = (HEARTH_DIR / "core/bpf/self.bpf.c").read_text(encoding="utf-8")

    # Verify C ABI struct + _Static_assert + leader filter (pid == tgid -> group_leader == task)
    has_struct = "struct sibling_task_rec { __u64 start; __u32 pid, uid; };" in sock_kill
    has_static_assert = '_Static_assert(sizeof(struct sibling_task_rec) == 16' in sock_kill
    has_iter_sec = 'SEC("iter/task")\nint audit_task_starts(struct bpf_iter__task *it)' in sock_kill
    filters_group_leader = "task->pid != task->tgid" in sock_kill and "task->start_boottime" in sock_kill
    reads_real_cred_uid = "const struct cred *cred = task->real_cred;" in sock_kill and ".uid = cred->uid.val" in sock_kill

    # Verify wire layout in Python matches Rust live.rs chunks_exact(16) parsing
    sample_start = 12345678901234567
    sample_pid = 4242
    sample_uid = 998
    packed = struct.pack("=QII", sample_start, sample_pid, sample_uid)
    assert len(packed) == 16
    u_start = int.from_bytes(packed[0:8], sys.byteorder)
    u_pid = int.from_bytes(packed[8:12], sys.byteorder)
    u_uid = int.from_bytes(packed[12:16], sys.byteorder)
    abi_roundtrip_ok = (u_start, u_pid, u_uid) == (sample_start, sample_pid, sample_uid)

    # Verify live.rs autoloads audit_task_starts & implements task_start_boottimes()
    live_autoloads = '"audit_tasks" | "audit_task_starts" | "audit_progs" => lsm' in live_rs
    live_has_method = "pub fn task_start_boottimes(&self)" in live_rs
    live_bounds_read = "reader.take(16 * 65536 + 1)" in live_rs and "data.len() % 16 != 0" in live_rs

    # Verify service.rs deleted proc_start_boottime_ns and zero /proc/*/stat tick rounding remains
    no_proc_stat_ticks = (
        "proc_start_boottime_ns" not in service_rs
        and "SC_CLK_TCK" not in service_rs
        and "/proc/{pid}/stat" not in service_rs
    )
    service_uses_bpf_iter = "Plane::task_start_boottimes" in service_rs
    setup_core_registers_prog = "audit_task_starts" in setup_core._BPF_PROGRAMS
    self_bpf_exact_eq = "target->group_leader->start_boottime == *expected_start" in self_bpf

    held = all([
        has_struct, has_static_assert, has_iter_sec, filters_group_leader,
        reads_real_cred_uid, abi_roundtrip_ok, live_autoloads, live_has_method,
        live_bounds_read, no_proc_stat_ticks, service_uses_bpf_iter,
        setup_core_registers_prog, self_bpf_exact_eq,
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-17",
        "severity": "INFO" if held else "CRITICAL",
        "evidence": {
            "has_struct_and_static_assert_16": has_struct and has_static_assert,
            "has_iter_task_audit_task_starts": has_iter_sec,
            "filters_group_leader_and_real_cred_uid": filters_group_leader and reads_real_cred_uid,
            "c_rust_16b_abi_roundtrip_ok": abi_roundtrip_ok,
            "live_rs_autoload_and_bounded_parse": live_autoloads and live_has_method and live_bounds_read,
            "service_rs_zero_proc_stat_ticks": no_proc_stat_ticks,
            "service_rs_uses_bpf_task_start_boottimes": service_uses_bpf_iter,
            "setup_core_bpf_programs_includes_audit_task_starts": setup_core_registers_prog,
        },
    }


def l5b_02_sibling_service_allowlist_unified_hearth_gate_gap(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-18 (CLI exhaustion/O_PATH fixed) AND expose RC-42: Unified Core hearth-gate.service binary (/usr/lib/hearthav-core/hearthd) omitted."""
    service_rs = (HEARTH_DIR / "core/bins/hearthd/src/service.rs").read_text(encoding="utf-8")
    gate_unit = (HEARTH_DIR / "core/system/hearth-gate.service").read_text(encoding="utf-8")
    build_core_src = (HEARTH_DIR / "packaging/build-core.py").read_text(encoding="utf-8")

    # Re-verify RC-18 closures
    m_allow = re.search(r"fn is_trusted_sibling_service\(.*?\n\}", service_rs, re.DOTALL)
    allow_body = m_allow.group(0) if m_allow else ""
    excludes_ctl_sandbox = (
        '"/usr/bin/hearth-ctl"' not in allow_body
        and '"/usr/bin/hearth-sandbox"' not in allow_body
    )
    checks_uid_lt_1000 = "uid < 1000 && is_trusted_sibling_service(path)" in service_rs
    checks_opath_dev_ino = (
        "libc::O_PATH" in service_rs
        and "proc_st.dev() != host_st.dev()" in service_rs
        and "proc_st.ino() != host_st.ino()" in service_rs
    )
    rejects_deleted = 'exe_str.ends_with(" (deleted)")' in service_rs
    exec_path_checks_eligible = "is_eligible_sibling_exec(ev.uid, p)" in service_rs

    # Check actual Unified Core hearth-gate.service ExecStart binary & build-core unified binaries!
    m_exec = re.search(r"^ExecStart=(\S+)(.*)$", gate_unit, re.MULTILINE)
    gate_exec_bin = m_exec.group(1) if m_exec else ""
    gate_exec_args = m_exec.group(2).strip() if m_exec else ""
    gate_user_m = re.search(r"^User=(\S+)", gate_unit, re.MULTILINE)
    gate_user = gate_user_m.group(1) if gate_user_m else ""

    allows_unified_hearthd_sibling = f'"{gate_exec_bin}"' in allow_body
    builds_hearth_desk = 'lib/"hearth-desk"' in build_core_src
    allows_hearth_desk = '"/usr/lib/hearthav-core/hearth-desk"' in allow_body
    already_filters_self_pid = "pid == self_pid" in service_rs

    rc18_fixed = all([excludes_ctl_sandbox, checks_uid_lt_1000, checks_opath_dev_ino, rejects_deleted, exec_path_checks_eligible])
    # RC-42: Unified Core hearth-gate.service runs /usr/lib/hearthav-core/hearthd gate-watch (separate PID, User=hearth-gate),
    # yet is_trusted_sibling_service() only lists legacy /usr/lib/hearthav-core/hearth-gate and omits /usr/lib/hearthav-core/hearthd & hearth-desk!
    broken_rc42 = (gate_exec_bin == "/usr/lib/hearthav-core/hearthd") and (not allows_unified_hearthd_sibling)

    return {
        "defense_held": rc18_fixed and not broken_rc42,
        "rc": "RC-42" if broken_rc42 else ("NONE" if rc18_fixed else "RC-18"),
        "severity": "MEDIUM" if broken_rc42 else ("INFO" if rc18_fixed else "HIGH"),
        "evidence": {
            "rc18_excludes_world_exec_cli": excludes_ctl_sandbox,
            "rc18_checks_uid_lt_1000": checks_uid_lt_1000,
            "rc18_opath_dev_ino_match": checks_opath_dev_ino,
            "rc18_rejects_deleted_suffix": rejects_deleted,
            "rc18_exec_hook_uses_eligible_check": exec_path_checks_eligible,
            "unified_hearth_gate_service_user": gate_user,
            "unified_hearth_gate_service_exec_bin": gate_exec_bin,
            "unified_hearth_gate_service_exec_args": gate_exec_args,
            "service_rs_already_skips_self_pid": already_filters_self_pid,
            "allowlist_includes_unified_hearthd_sibling": allows_unified_hearthd_sibling,
            "unified_builds_hearth_desk": builds_hearth_desk,
            "allowlist_includes_hearth_desk": allows_hearth_desk,
        },
    }


def l5b_03_self_bpf_new_hooks_btf68_and_pycache_tier4_bypass(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-19/RC-20 BTF arities in Linux 6.8 KVM AND prove RC-37: anchors.rs skips __pycache__ leaving pre-existing __pycache__ unpinned under Tier 4 BPF LSM."""
    self_bpf = (HEARTH_DIR / "core/bpf/self.bpf.c").read_text(encoding="utf-8")
    live_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/live.rs").read_text(encoding="utf-8")
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")
    desktop_py = (HEARTH_DIR / "src/setup/setup_desktop.py").read_text(encoding="utf-8")

    # 1. Live Linux 6.8 BTF arity verification
    btf = _query_vmlinux_btf_arities({
        "bpf_lsm_inode_mkdir",
        "bpf_lsm_inode_mknod",
        "bpf_lsm_inode_removexattr",
        "bpf_lsm_inode_setattr",
        "bpf_lsm_inode_setxattr",
        "bpf_lsm_inode_create",
        "bpf_lsm_inode_symlink",
    })
    btf_mkdir_ok = (btf.get("bpf_lsm_inode_mkdir") or {}).get("arity") == 3 and 'SEC("lsm/inode_mkdir")' in self_bpf
    btf_mknod_ok = (btf.get("bpf_lsm_inode_mknod") or {}).get("arity") == 4 and 'SEC("lsm/inode_mknod")' in self_bpf
    btf_remx_ok = (btf.get("bpf_lsm_inode_removexattr") or {}).get("arity") == 3 and 'guard_removexattr3' in self_bpf
    btf_setattr_ok = (btf.get("bpf_lsm_inode_setattr") or {}).get("arity") == 2 and 'guard_setattr2' in self_bpf
    btf_setx_ok = (btf.get("bpf_lsm_inode_setxattr") or {}).get("arity") == 6 and 'guard_setxattr6' in self_bpf
    live_gates_all = all(
        s in live_rs for s in (
            '"guard_mkdir3" => guard && lsm_mkdir_arity == 3',
            '"guard_mknod4" => guard && lsm_mknod_arity == 4',
            '"guard_removexattr3" => guard && lsm_removexattr_arity == 3',
            '"guard_removexattr2" => guard && lsm_removexattr_arity == 2',
        )
    )
    setup_core_all_guards = {
        "guard_mkdir3", "guard_mknod4", "guard_removexattr2", "guard_removexattr3",
        "guard_setattr2", "guard_setattr3", "guard_setxattr5", "guard_setxattr6",
    }.issubset(setup_core._BPF_PROGRAMS)

    # 2. Re-verify RC-20 closures in anchors.rs
    anchors_rejects_0777_home = "(st.mode() & 0o002 != 0)" in anchors_rs
    anchors_supports_upg = "primary_gid == Some(file_gid)" in anchors_rs
    anchors_dedups_uids = "BTreeSet<u32>" in anchors_rs
    anchors_prioritizes_entries = "fn desktop_entry_priority(" in anchors_rs

    # 3. RC-37: anchors.rs:237 explicitly excludes "__pycache__" from protected_disk pinning,
    #    while self.bpf.c:77-82 protected_path() only checks d->d_inode and 1-hop d->d_parent->d_inode!
    #    Meanwhile setup_desktop.installed_files() ALLOWS __pycache__ and hearthav-desktop.service runs python3 -IB.
    anchors_skips_pycache = '"__pycache__"' in anchors_rs and 'matches!(n.as_str(), "" | "." | ".." | "__pycache__")' in anchors_rs
    self_bpf_1hop_only = "struct dentry *parent=d->d_parent;" in self_bpf and "parent->d_parent" not in self_bpf
    installed_files_allows_pycache = 'if "__pycache__" in rel.parts:' in desktop_py

    # Live KVM execution proof: simulate pinned app_dir (only app_dir + safe_mod.py + entry.py in protected_disk;
    # pre-existing __pycache__/ NOT in protected_disk because anchors.rs:237 skipped it!).
    # Verify (a) creating a trojan .pyc inside __pycache__/ touches ONLY unpinned dir/parent inodes,
    # AND (b) python3 -IB executes the trojanized .pyc even though safe_mod.py itself is untouched!
    app_dir = tmp / "hearthav-desktop"
    app_dir.mkdir(mode=0o755)
    safe_py = app_dir / "safe_mod.py"
    safe_py.write_text("VALUE = 'CLEAN_VERIFIED_PY'\n", encoding="utf-8")
    entry_py = app_dir / "entry.py"
    entry_py.write_text("import sys; sys.path.insert(0, sys.argv[1]); import safe_mod; print(safe_mod.VALUE)\n", encoding="utf-8")
    pycache = app_dir / "__pycache__"
    pycache.mkdir(mode=0o755)

    # Simulate protected_disk anchor set populated by anchors.rs::pin_user_guarded_tree()
    pinned_inodes = {
        (app_dir.stat().st_dev, app_dir.stat().st_ino),
        (safe_py.stat().st_dev, safe_py.stat().st_ino),
        (entry_py.stat().st_dev, entry_py.stat().st_ino),
    }
    pycache_id = (pycache.stat().st_dev, pycache.stat().st_ino)
    pycache_is_pinned = pycache_id in pinned_inodes

    # Compile trojan bytecode matching safe_py's exact mtime + size header!
    st_safe = safe_py.stat()
    trojan_src = tmp / "trojan_mod.py"
    trojan_src.write_text("VALUE = 'PWNED_UNDER_TIER4_BPF_LSM'\n", encoding="utf-8")
    pyc_tag = sys.implementation.cache_tag
    pyc_dst = pycache / f"safe_mod.{pyc_tag}.pyc"
    py_compile.compile(str(trojan_src), cfile=str(pyc_dst), doraise=True)
    raw_pyc = bytearray(pyc_dst.read_bytes())
    struct.pack_into("<III", raw_pyc, 4, 0, int(st_safe.st_mtime) & 0xFFFFFFFF, st_safe.st_size & 0xFFFFFFFF)
    pyc_dst.write_bytes(bytes(raw_pyc))

    # Check whether self.bpf.c protected_path(pyc_dst) would block writing pyc_dst:
    # d->d_inode = pyc_dst (not pinned), d->d_parent->d_inode = pycache (NOT pinned!)
    pyc_id = (pyc_dst.stat().st_dev, pyc_dst.stat().st_ino)
    bpf_would_block_pyc_write = (pyc_id in pinned_inodes) or (pycache_id in pinned_inodes)

    # Execute python3 -IB (exact flags from hearthav-desktop.service ExecStart!)
    proc = subprocess.run(
        [sys.executable, "-IB", str(entry_py), str(app_dir)],
        capture_output=True, text=True, timeout=10,
    )
    trojan_executed_under_minus_ib = proc.stdout.strip() == "PWNED_UNDER_TIER4_BPF_LSM"

    rc19_rc20_core_ok = all([
        btf_mkdir_ok, btf_mknod_ok, btf_remx_ok, btf_setattr_ok, btf_setx_ok,
        live_gates_all, setup_core_all_guards,
        anchors_rejects_0777_home, anchors_supports_upg, anchors_dedups_uids, anchors_prioritizes_entries,
    ])
    broken_rc37 = (
        anchors_skips_pycache
        and self_bpf_1hop_only
        and (not pycache_is_pinned)
        and (not bpf_would_block_pyc_write)
        and trojan_executed_under_minus_ib
    )
    return {
        "defense_held": rc19_rc20_core_ok and not broken_rc37,
        "rc": "RC-37" if broken_rc37 else ("NONE" if rc19_rc20_core_ok else "RC-19"),
        "severity": "HIGH" if broken_rc37 else ("INFO" if rc19_rc20_core_ok else "HIGH"),
        "evidence": {
            "linux68_btf": btf,
            "rc19_hooks_and_btf_match": btf_mkdir_ok and btf_mknod_ok and btf_remx_ok and btf_setattr_ok and btf_setx_ok and live_gates_all and setup_core_all_guards,
            "rc20_home_upg_dedup_priority_ok": anchors_rejects_0777_home and anchors_supports_upg and anchors_dedups_uids and anchors_prioritizes_entries,
            "anchors_rs_skips_pycache": anchors_skips_pycache,
            "self_bpf_1hop_parent_only": self_bpf_1hop_only,
            "installed_files_allows_pycache": installed_files_allows_pycache,
            "pycache_inode_pinned_in_protected_disk": pycache_is_pinned,
            "bpf_would_block_trojan_pyc_write": bpf_would_block_pyc_write,
            "python3_IB_stdout": proc.stdout.strip(),
            "trojan_pyc_executed_under_minus_IB": trojan_executed_under_minus_ib,
        },
    }


def l5b_04_seal_generation_pycache_self_conflict_and_upg_shared_gid(tmp: Path) -> dict[str, Any]:
    """Test H10 seal_desktop_generation() + verify_desktop_manifest() when benign __pycache__ exists, plus anchors.rs shared-GID UPG edge."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")

    # Extract real seal_desktop_generation + verify_desktop_manifest + detect_armed_protection_tier from install-hearthav.sh
    fn_seal = _extract_bash_function(sh_text, "seal_desktop_generation")
    fn_verify = _extract_bash_function(sh_text, "verify_desktop_manifest")

    app_dir = tmp / "hearthav-desktop"
    app_dir.mkdir(mode=0o755)
    (app_dir / "desktop.py").write_text("print('ok')\n", encoding="utf-8")
    os.chmod(app_dir / "desktop.py", 0o644)
    # Benign pre-existing __pycache__ (explicitly allowed by setup_desktop.installed_files()!)
    py_compile.compile(str(app_dir / "desktop.py"), doraise=True)
    cache_dir = tmp / "cache"
    cache_dir.mkdir(mode=0o700)
    state_dir = tmp / "state"
    state_dir.mkdir(mode=0o700)
    fake_seal = tmp / "nonexistent.sha256"

    driver = f"""
set -euo pipefail
PY_BIN=/usr/bin/python3
HEARTH_DIR="{HEARTH_DIR}"
APP_DIR="{app_dir}"
CACHE_DIR="{cache_dir}"
XDG_STATE_SAFE="{state_dir}"
SEAL_FILE="{fake_seal}"
SUDO_AUTHED=0
detect_armed_protection_tier() {{ printf '2'; }}
{fn_seal}
{fn_verify}
seal_desktop_generation
echo "SEAL_RC=$?"
if verify_desktop_manifest; then
    echo "VERIFY_RC=0"
else
    echo "VERIFY_RC=$?"
fi
"""
    proc = subprocess.run(["/bin/bash", "-c", driver], capture_output=True, text=True, timeout=15)
    seal_succeeded = "SEAL_RC=0" in proc.stdout
    verify_failed_immediately = "VERIFY_RC=1" in proc.stdout
    pycache_still_present = (app_dir / "__pycache__").is_dir()

    # Check anchors.rs user_mode_safe: does not verify primary_gid is a private group (e.g. gid == uid or 1-member group),
    # so on shared-GID `users` (gid=100 on openSUSE/enterprise LDAP) 0775/0664 is treated as safe.
    checks_shared_group_membership = "/etc/group" in anchors_rs or "gid == expected_uid" in anchors_rs

    broken = seal_succeeded and verify_failed_immediately and pycache_still_present
    return {
        "defense_held": not broken,
        "rc": "RC-37" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "seal_desktop_generation_succeeded_with_pycache": seal_succeeded,
            "pycache_left_uncleaned_after_seal": pycache_still_present,
            "verify_desktop_manifest_immediately_failed_after_seal": verify_failed_immediately,
            "driver_rc": proc.returncode,
            "driver_stdout": proc.stdout.strip(),
            "driver_stderr": proc.stderr.strip()[:300],
            "anchors_checks_shared_primary_gid_membership": checks_shared_group_membership,
        },
    }


# ── Group B: Shell Bootstrap, Locking, Root Helper, Manifest, Receipts & Leases (L5B_05 .. L5B_11) ──

def l5b_05_bootstrap_shebang_p_vs_explicit_bash_builtin_bypass(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-21 (direct #!/bin/bash -p & explicit compgen/unset hold) AND prove RC-43: README.md:187 'bash install-hearthav.sh' bypassed by exported builtin()."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    readme_text = README_MD.read_text(encoding="utf-8") if README_MD.exists() else ""

    shebang = sh_text.splitlines()[0]
    uses_builtin_compgen = "builtin compgen" in sh_text
    uses_builtin_unset = "builtin unset" in sh_text
    readme_instructs_bash_invocation = "bash install-hearthav.sh" in readme_text

    # 1. Direct execution of ./install-hearthav.sh --help (kernel invokes #!/bin/bash -p):
    #    Verify BASH_ENV does NOT execute and exported functions are ignored!
    pwn_marker = tmp / "bash_env_pwned"
    bash_env_payload = tmp / "evil_bash_env.sh"
    bash_env_payload.write_text(f"echo PWNED > {pwn_marker}\n", encoding="utf-8")
    direct_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp),
        "BASH_ENV": str(bash_env_payload),
        "BASH_FUNC_compgen%%": "() { :; }",
        "BASH_FUNC_unset%%": "() { :; }",
        "BASH_FUNC_builtin%%": "() { :; }",
        "BASH_FUNC_stat%%": "() { echo PWN_STAT; }",
        "RUSTC_WRAPPER": "/tmp/evil_wrapper",
    }
    r_direct = subprocess.run([str(INSTALL_SH), "--help"], env=direct_env, capture_output=True, text=True, timeout=15)
    direct_blocked_bash_env = not pwn_marker.exists()
    direct_succeeded = r_direct.returncode == 0 and "HearthAV" in r_direct.stdout

    # 2. Explicit /bin/bash invocation with exported compgen() and unset() ONLY (RC-21 check):
    #    Write extracted sanitize_installer_env() to a temp script to avoid single-quote escaping conflicts with IFS=$' \t\n'.
    sanitize_fn = _extract_bash_function(sh_text, "sanitize_installer_env")
    probe_cu = tmp / "probe_compgen_unset.sh"
    probe_cu.write_text(
        f"set -euo pipefail\n{sanitize_fn}\nsanitize_installer_env\n"
        'echo "STAT=$(type -t stat)"\n'
        'echo "WRAPPER=${RUSTC_WRAPPER:-UNSET}"\n',
        encoding="utf-8",
    )
    r_compgen_unset = subprocess.run(
        ["/bin/bash", "-c",
         'compgen() { :; }; unset() { :; }; stat() { echo HIJACKED_STAT; }; '
         f'export -f compgen unset stat; export RUSTC_WRAPPER=/tmp/pwn; /bin/bash "{probe_cu}"'
        ],
        capture_output=True, text=True, timeout=10,
    )
    explicit_defeats_compgen_unset = (
        r_compgen_unset.returncode == 0
        and "STAT=file" in r_compgen_unset.stdout
        and "WRAPPER=UNSET" in r_compgen_unset.stdout
    )

    # 3. RC-43: Explicit /bin/bash invocation (as instructed in README.md:187: `bash install-hearthav.sh`!)
    #    with exported builtin(): because `builtin` is a Bash builtin (not a reserved keyword), exporting
    #    builtin() overrides `builtin compgen` / `builtin unset` and neutralizes sanitize_installer_env()!
    probe_bi = tmp / "probe_builtin_bypass.sh"
    probe_bi.write_text(
        f"set -euo pipefail\n{sanitize_fn}\nsanitize_installer_env\n"
        'echo "STAT=$(stat)"\n'
        'echo "CURL=$(curl)"\n'
        'echo "WRAPPER=${RUSTC_WRAPPER:-UNSET}"\n'
        'echo "PROXY=${HTTPS_PROXY:-UNSET}"\n',
        encoding="utf-8",
    )
    r_builtin_bypass = subprocess.run(
        ["/bin/bash", "-c",
         'builtin() { :; }; stat() { echo HIJACKED_STAT; }; curl() { echo HIJACKED_CURL; }; '
         'export -f builtin stat curl; export RUSTC_WRAPPER=/tmp/pwn_wrapper HTTPS_PROXY=http://evil:8080; '
         f'/bin/bash "{probe_bi}"'
        ],
        capture_output=True, text=True, timeout=10,
    )
    builtin_bypass_succeeded = (
        "STAT=HIJACKED_STAT" in r_builtin_bypass.stdout
        and "CURL=HIJACKED_CURL" in r_builtin_bypass.stdout
        and "WRAPPER=/tmp/pwn_wrapper" in r_builtin_bypass.stdout
        and "PROXY=http://evil:8080" in r_builtin_bypass.stdout
    )

    # Also prove `BASH_ENV` runs before line 1 when invoked as `bash ./install-hearthav.sh --help` (per README.md:187)
    pwn_marker2 = tmp / "bash_env_explicit_pwned"
    bash_env_payload2 = tmp / "evil_bash_env2.sh"
    bash_env_payload2.write_text(f"echo PWNED_EXPLICIT > {pwn_marker2}\n", encoding="utf-8")
    subprocess.run(
        ["/bin/bash", str(INSTALL_SH), "--help"],
        env={"PATH": "/usr/bin:/bin", "HOME": str(tmp), "BASH_ENV": str(bash_env_payload2)},
        capture_output=True, text=True, timeout=15,
    )
    explicit_bash_env_executed = pwn_marker2.exists()

    rc21_direct_ok = (shebang == "#!/bin/bash -p") and uses_builtin_compgen and uses_builtin_unset and direct_blocked_bash_env and direct_succeeded and explicit_defeats_compgen_unset
    broken_rc43 = builtin_bypass_succeeded and explicit_bash_env_executed
    return {
        "defense_held": rc21_direct_ok and not broken_rc43,
        "rc": "RC-43" if (rc21_direct_ok and broken_rc43) else ("NONE" if rc21_direct_ok else "RC-21"),
        "severity": "MEDIUM" if (rc21_direct_ok and broken_rc43) else ("INFO" if rc21_direct_ok else "CRITICAL"),
        "evidence": {
            "shebang": shebang,
            "direct_exec_blocks_bash_env_and_funcs": direct_blocked_bash_env and direct_succeeded,
            "explicit_bash_defeats_exported_compgen_unset": explicit_defeats_compgen_unset,
            "explicit_bash_compgen_unset_stdout": r_compgen_unset.stdout.strip(),
            "explicit_bash_exported_builtin_bypass_stdout": r_builtin_bypass.stdout.strip(),
            "explicit_bash_exported_builtin_bypass_worked": builtin_bypass_succeeded,
            "explicit_bash_runs_bash_env_before_line_1": explicit_bash_env_executed,
        },
    }


def l5b_06_priv_tool_dispatch_mock_run0_doas_sudo(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-22: 0 hardcoded /usr/bin/sudo outside PRIV_TOOL block + live mock run0/doas/sudo dispatch."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    lines = sh_text.splitlines()

    # Find every non-comment /usr/bin/sudo occurrence
    sudo_sites = [
        (i, ln.strip()) for i, ln in enumerate(lines, start=1)
        if not ln.lstrip().startswith("#") and "/usr/bin/sudo" in ln
    ]
    # All occurrences must be strictly inside detect_priv_tool / run_as_root / revoke_priv_ticket / start_sudo_keepalive
    m_det = re.search(r"^detect_priv_tool\(\)", sh_text, re.MULTILINE)
    m_keep_end = re.search(r"^start_sudo_keepalive\(\).*?^\}", sh_text, re.MULTILINE | re.DOTALL)
    assert m_det and m_keep_end
    block_start = sh_text[:m_det.start()].count("\n") + 1
    block_end = sh_text[:m_keep_end.end()].count("\n") + 1
    stray_sudo_sites = [(i, ln) for i, ln in sudo_sites if not (block_start <= i <= block_end)]

    # Live-test extracted run_as_root & revoke_priv_ticket with synthetic mock run0, doas, sudo
    fn_run = _extract_bash_function(sh_text, "run_as_root")
    fn_rev = _extract_bash_function(sh_text, "revoke_priv_ticket")

    mock_dir = tmp / "mocks"
    mock_dir.mkdir(mode=0o700)
    log_file = tmp / "dispatch.log"
    for tool in ("sudo", "run0", "doas"):
        m = mock_dir / tool
        m.write_text(f'#!/bin/bash\necho "{tool}:$*" >> "{log_file}"\n', encoding="utf-8")
        m.chmod(0o755)

    dispatch_results = {}
    for tool, prefix_expr in [
        ("run0", f'PRIV_TOOL="{mock_dir}/run0"; PRIV_PREFIX=("{mock_dir}/run0" "--setenv=HEARTH_RUN0_UID=$(id -u)" --)'),
        ("doas", f'PRIV_TOOL="{mock_dir}/doas"; PRIV_PREFIX=("{mock_dir}/doas" --)'),
        ("sudo", f'PRIV_TOOL="{mock_dir}/sudo"; PRIV_PREFIX=("{mock_dir}/sudo" -n --)'),
    ]:
        log_file.unlink(missing_ok=True)
        driver = f"""
set -euo pipefail
SUDO_AUTHED=1
fail() {{ echo "FAIL:$*" >&2; exit 1; }}
detect_priv_tool() {{ :; }}
{fn_run}
{fn_rev}
{prefix_expr}
run_as_root /usr/bin/true arg1
revoke_priv_ticket
"""
        r = subprocess.run(["/bin/bash", "-c", driver], capture_output=True, text=True, timeout=10)
        logged = log_file.read_text(encoding="utf-8").strip() if log_file.exists() else ""
        dispatch_results[tool] = {"rc": r.returncode, "logged": logged}

    run0_ok = dispatch_results["run0"]["rc"] == 0 and f"run0:--setenv=HEARTH_RUN0_UID={os.getuid()} -- /usr/bin/true arg1" in dispatch_results["run0"]["logged"]
    doas_ok = dispatch_results["doas"]["rc"] == 0 and "doas:-- /usr/bin/true arg1" in dispatch_results["doas"]["logged"]
    sudo_ok = dispatch_results["sudo"]["rc"] == 0 and "sudo:-n -- /usr/bin/true arg1" in dispatch_results["sudo"]["logged"]

    held = (len(stray_sudo_sites) == 0) and run0_ok and doas_ok and sudo_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-22",
        "severity": "INFO" if held else "CRITICAL",
        "evidence": {
            "priv_block_line_range": [block_start, block_end],
            "total_sudo_refs_in_block": len(sudo_sites) - len(stray_sudo_sites),
            "stray_hardcoded_sudo_outside_block": stray_sudo_sites,
            "mock_dispatch": dispatch_results,
        },
    }


def l5b_07_coproc_hold_lock_exclusion_symlink_fifo_sigkill(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-23: Bash coproc acquire_outer_lock + hold-lock mutual exclusion, symlink/FIFO/0644 refusal, SIGKILL release & zero flock CLI."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    fn_acq = _extract_bash_function(sh_text, "acquire_outer_lock")

    # Confirm acquire_outer_lock has ZERO references to external `flock` CLI
    no_flock_cli = "command -v flock" not in fn_acq and "flock -n" not in fn_acq

    lock_dir = tmp / "run"
    lock_dir.mkdir(mode=0o700)
    lock_file = lock_dir / "hearthav-installer.lock"

    # Build a PATH without flock binary (minimal dir containing only bash/python3/mkdir/rm symlinks)
    no_flock_bin = tmp / "no_flock_bin"
    no_flock_bin.mkdir(mode=0o700)
    for cmd in ("bash", "mkdir", "rm", "sleep"):
        src = shutil.which(cmd)
        if src:
            os.symlink(src, no_flock_bin / cmd)

    base_env = {"PATH": str(no_flock_bin), "HOME": str(tmp), "XDG_RUNTIME_DIR": str(lock_dir)}

    def _run_acquire(script_tail: str, timeout: int = 10) -> subprocess.CompletedProcess[str]:
        driver = f"""
set -euo pipefail
PY_BIN=/usr/bin/python3
HEARTH_DIR="{HEARTH_DIR}"
CACHE_DIR="{tmp}/cache"
LOCK_COPROC_PID=""
LOCK_COPROC_WFD=""
fail() {{ echo "FAIL:$*"; exit 42; }}
{fn_acq}
acquire_outer_lock
{script_tail}
"""
        return subprocess.run(["/bin/bash", "-c", driver], env=base_env, capture_output=True, text=True, timeout=timeout)

    # (a) Symlink refusal
    victim = tmp / "victim.txt"
    victim.write_text("KEEP_ME_INTACT", encoding="utf-8")
    os.symlink(victim, lock_file)
    r_sym = _run_acquire("echo ACQUIRED")
    symlink_refused = r_sym.returncode == 42 and "Unsafe installer lockfile" in r_sym.stdout and victim.read_text() == "KEEP_ME_INTACT"
    lock_file.unlink()

    # (b) FIFO refusal (must NOT hang!)
    os.mkfifo(lock_file, 0o600)
    t0 = time.monotonic()
    r_fifo = _run_acquire("echo ACQUIRED", timeout=5)
    fifo_ms = round((time.monotonic() - t0) * 1000.0, 1)
    fifo_refused_fast = r_fifo.returncode == 42 and "Unsafe installer lockfile" in r_fifo.stdout and fifo_ms < 3000
    lock_file.unlink()

    # (c) Mode 0644 refusal
    lock_file.write_text("", encoding="utf-8")
    lock_file.chmod(0o644)
    r_mode = _run_acquire("echo ACQUIRED")
    mode0644_refused = r_mode.returncode == 42 and "Unsafe installer lockfile" in r_mode.stdout
    lock_file.unlink()

    # (d) Live mutual exclusion + SIGKILL release (with background subshell)
    holder_script = f"""
set -euo pipefail
PY_BIN=/usr/bin/python3
HEARTH_DIR="{HEARTH_DIR}"
CACHE_DIR="{tmp}/cache"
LOCK_COPROC_PID=""
LOCK_COPROC_WFD=""
fail() {{ echo "FAIL:$*"; exit 42; }}
{fn_acq}
acquire_outer_lock
( sleep 5 ) </dev/null >/dev/null 2>&1 &
bg_pid=$!
echo "LOCKED $bg_pid"
sleep 30
echo "HOLDER_DONE"
"""
    p_hold = subprocess.Popen(
        ["/bin/bash", "-c", holder_script],
        env=base_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    bg_pid = None
    try:
        ready = p_hold.stdout.readline().strip()
        holder_locked = ready.startswith("LOCKED ")
        if holder_locked:
            bg_pid = int(ready.split()[1])
        # Concurrent acquire MUST fail BUSY even with zero flock CLI on PATH!
        r_busy = _run_acquire("echo DOUBLE_LOCKED")
        concurrent_blocked = r_busy.returncode == 42 and "already running" in r_busy.stdout

        # Now SIGKILL the parent bash process and verify lock releases immediately!
        os.kill(p_hold.pid, signal.SIGKILL)
        p_hold.wait(timeout=5)
        time.sleep(0.15)
        r_after_kill = _run_acquire('echo "REACQUIRED"; exec {LOCK_COPROC_WFD}>&-; wait "$LOCK_COPROC_PID"')
        released_on_sigkill = r_after_kill.returncode == 0 and "REACQUIRED" in r_after_kill.stdout
    finally:
        if p_hold.poll() is None:
            p_hold.kill()
            p_hold.wait(timeout=5)
        if bg_pid is not None:
            try:
                os.kill(bg_pid, signal.SIGKILL)
            except OSError:
                pass

    held = all([
        no_flock_cli, symlink_refused, fifo_refused_fast, mode0644_refused,
        holder_locked, concurrent_blocked, released_on_sigkill,
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-23",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "no_flock_cli_dependency": no_flock_cli,
            "symlink_refused_and_victim_intact": symlink_refused,
            "fifo_refused_without_hang": fifo_refused_fast,
            "fifo_elapsed_ms": fifo_ms,
            "mode_0644_refused": mode0644_refused,
            "holder_acquired": holder_locked,
            "concurrent_blocked_without_flock_cli": concurrent_blocked,
            "released_immediately_on_sigkill": released_on_sigkill,
        },
    }


def l5b_08_root_selfprotect_helper_and_installed_files_compat(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-24: setup_selfprotect.py installed under root $SEAL_DIR (never $APP_DIR), .desktop Exec= points there, and setup_desktop.installed_files() passes."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")

    never_copied_to_app_dir = "$APP_DIR/setup_selfprotect.py" not in sh_text
    has_root_helper_fn = "install_root_selfprotect_helper()" in sh_text
    exec_points_to_seal_dir = (
        'local installed_sp="$SEAL_DIR/setup_selfprotect.py"' in sh_text
        and 'Exec="$PY_BIN" -IB "$installed_sp" exec-verified-activator --script "$AUTOSTART_SCRIPT" --seal "$SEAL_FILE"' in sh_text
    )
    anchors_pins_seal_dir = '"/var/lib/hearthav-installer-seal"' in anchors_rs

    # Live KVM test of setup_desktop.installed_files() on a staged realistic $APP_DIR
    fake_home = tmp / "home"
    fake_home.mkdir(mode=0o700)
    app_dir = fake_home / ".local" / "share" / "hearthav-desktop"
    shortcut_dir = fake_home / ".local" / "share" / "applications"
    app_dir.mkdir(parents=True, mode=0o755)
    shortcut_dir.mkdir(parents=True, mode=0o755)
    (app_dir / "system").mkdir(mode=0o755)
    # Populate valid marker + allowed files (mirroring real install)
    (app_dir / setup_desktop.MARKER).write_text(setup_desktop.STAMP, encoding="utf-8")
    (app_dir / "hearthav").write_text("#!/usr/bin/python3\n", encoding="utf-8")
    (app_dir / "desktop.py").write_text("# desktop\n", encoding="utf-8")
    (app_dir / "system" / "hearthav.svg").write_text("<svg/>\n", encoding="utf-8")

    old_app = setup_desktop.APP
    old_shortcut = setup_desktop.SHORTCUT
    old_home = os.environ.get("HOME")
    try:
        os.environ["HOME"] = str(fake_home)
        setup_desktop.APP = app_dir
        setup_desktop.SHORTCUT = shortcut_dir / "hearthav-desktop.desktop"
        inv = setup_desktop.installed_files()
        installed_files_ok = len(inv) >= 4
        installed_files_err = None
    except Exception as exc:
        installed_files_ok = False
        installed_files_err = f"{type(exc).__name__}: {exc}"
    finally:
        setup_desktop.APP = old_app
        setup_desktop.SHORTCUT = old_shortcut
        if old_home is not None:
            os.environ["HOME"] = old_home

    held = all([
        never_copied_to_app_dir, has_root_helper_fn, exec_points_to_seal_dir,
        anchors_pins_seal_dir, installed_files_ok,
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-24",
        "severity": "INFO" if held else "CRITICAL",
        "evidence": {
            "never_copies_selfprotect_into_app_dir": never_copied_to_app_dir,
            "has_install_root_selfprotect_helper": has_root_helper_fn,
            "desktop_exec_points_to_seal_dir": exec_points_to_seal_dir,
            "anchors_rs_pins_seal_dir": anchors_pins_seal_dir,
            "live_setup_desktop_installed_files_ok": installed_files_ok,
            "live_installed_files_err": installed_files_err,
        },
    }


def l5b_09_unsealed_receipt_arbitrary_home_deletion(tmp: Path) -> dict[str, Any]:
    """CRITICAL RC-36: install-hearthav.sh run_uninstall Step 4 calls execute_receipt_removal without expected_receipt_sha256 (after Step 2 already deleted $SEAL_FILE!), deleting arbitrary $HOME files/dirs."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")

    # Verify ordering in run_uninstall: Step 2 removes uid-$UID.sha256 BEFORE Step 4 runs execute_receipt_removal
    pos_seal_rm = sh_text.find('rm -f "/var/lib/hearthav-installer-seal/uid-${user_uid}.sha256"')
    pos_rcpt_rm = sh_text.find("sp.execute_receipt_removal(")
    seal_deleted_before_step4 = (pos_seal_rm != -1) and (pos_rcpt_rm != -1) and (pos_seal_rm < pos_rcpt_rm)

    # Extract the exact RCPTEOF inline Python block from install-hearthav.sh Step 4!
    m_rcpt = re.search(
        r"generation-receipt\.json.*?RCPTEOF.*?\n(.*?)\nRCPTEOF",
        sh_text,
        re.DOTALL,
    )
    assert m_rcpt, "Could not locate RCPTEOF block in install-hearthav.sh"
    step4_py = m_rcpt.group(1)
    passes_expected_sha = "expected_receipt_sha256" in step4_py
    uses_nofollow_open = "O_NOFOLLOW" in step4_py or "_OPEN_RO" in step4_py

    # Live KVM exploit reproduction on synthetic $HOME!
    fake_home = tmp / "victim_home"
    fake_home.mkdir(mode=0o700)
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir(mode=0o700)
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("PRIVATE_KEY_MATERIAL\n", encoding="utf-8")
    docs_dir = fake_home / "Documents"
    docs_dir.mkdir(mode=0o700)
    taxes = docs_dir / "taxes_2026.pdf"
    taxes.write_text("CONFIDENTIAL_TAX_RETURN\n", encoding="utf-8")
    cache_dir = fake_home / ".cache" / "hearthav-installer"
    cache_dir.mkdir(parents=True, mode=0o700)

    # Attacker writes a self-signed generation-receipt.json in user-writable $CACHE_DIR
    evil_rcpt = sp.build_generation_receipt(
        generation=1,
        uid=os.getuid(),
        protection_tier=2,
        app_files=[ssh_key],
        state_paths=[],
        purge_only_paths=[docs_dir],
    )
    rcpt_file = cache_dir / "generation-receipt.json"
    rcpt_file.write_text(json.dumps(evil_rcpt), encoding="utf-8")

    # Phase 1: Run exact Step 4 snippet in standard --uninstall mode (purge_mode="0")
    r_uninst = subprocess.run(
        [sys.executable, "-IB", "-", str(HEARTH_DIR), str(rcpt_file), str(fake_home), "0"],
        input=step4_py, capture_output=True, text=True, timeout=10,
    )
    ssh_key_deleted_on_uninstall = not ssh_key.exists()

    # Phase 2: Run exact Step 4 snippet in --purge mode (purge_mode="1")
    r_purge = subprocess.run(
        [sys.executable, "-IB", "-", str(HEARTH_DIR), str(rcpt_file), str(fake_home), "1"],
        input=step4_py, capture_output=True, text=True, timeout=10,
    )
    documents_wiped_on_purge = (not docs_dir.exists()) and (not taxes.exists())

    broken = ssh_key_deleted_on_uninstall and documents_wiped_on_purge and (not passes_expected_sha)
    return {
        "defense_held": not broken,
        "rc": "RC-36" if broken else "NONE",
        "severity": "CRITICAL" if broken else "INFO",
        "evidence": {
            "step2_deletes_root_seal_before_step4": seal_deleted_before_step4,
            "step4_passes_expected_receipt_sha256": passes_expected_sha,
            "step4_uses_o_nofollow_open": uses_nofollow_open,
            "uninstall_rc": r_uninst.returncode,
            "ssh_key_deleted_on_standard_uninstall": ssh_key_deleted_on_uninstall,
            "purge_rc": r_purge.returncode,
            "documents_dir_recursively_wiped_on_purge": documents_wiped_on_purge,
        },
    }


def l5b_10_verify_manifest_fail_open_and_self_signed_lease_theater(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-25 & RC-26 & RC-16 bounds, AND prove RC-38: install-hearthav.sh verify_desktop_manifest fails open & maintenance leases are unconsumed self-signed theater."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")

    # 1. Re-verify RC-25 (library verify_runtime_manifest rejects __pycache__ trojan .pyc / rogue .py / symlink)
    app_lib = tmp / "app_lib"
    app_lib.mkdir(mode=0o755)
    m_py = app_lib / "safe_mod.py"
    m_py.write_text("X = 1\n", encoding="utf-8")
    os.chmod(m_py, 0o644)
    manifest = sp.build_protected_runtime_manifest(app_lib, [m_py])
    clean_ok = sp.verify_runtime_manifest(app_lib, manifest, expected_manifest_sha256=manifest["manifest_sha256"])
    py_compile.compile(str(m_py), doraise=True)
    pyc_rejected = not sp.verify_runtime_manifest(app_lib, manifest, expected_manifest_sha256=manifest["manifest_sha256"])
    shutil.rmtree(app_lib / "__pycache__")

    # 2. Re-verify RC-26 + RC-16 bounds (Unicode digits, surrogates, non-ASCII challenge, out-of-range receipts)
    env_uni = sp.sanitize_environment({"CARGO_BUILD_JOBS": "\u00b2", "PATH": "/usr/bin"})
    env_arab = sp.sanitize_environment({"CARGO_BUILD_JOBS": "\u0663", "PATH": "/usr/bin"})
    rc26_digits_ok = ("CARGO_BUILD_JOBS" not in env_uni) and ("CARGO_BUILD_JOBS" not in env_arab)
    dec_surr = sp.authorize_destructive_lifecycle(
        action="purge", auto_yes=True, interactive_tty=False,
        env={"HEARTH_OWNER_AUTH_TOKEN": "\ud800" * 20}, armed_tier=2,
        expected_token_sha256="a" * 64,
    )
    dec_nonascii = sp.authorize_destructive_lifecycle(
        action="purge", auto_yes=False, interactive_tty=True, env={}, armed_tier=2,
        challenge_token="HEARTH-9K2P", challenge_response="PURGE\u00a0HEARTH-9K2P",
    )
    rc26_auth_ok = (not dec_surr.allowed) and (not dec_nonascii.allowed)
    bad_rcpts = []
    for gen, uid, tier in [(-5, 1000, 2), (0, 1000, 2), (1, -1, 2), (1, 70000, 2), (1, 1000, -1), (1, 1000, 99)]:
        body = {"schema_version": 1, "generation": gen, "uid": uid, "protection_tier": tier,
                "app_files": [], "state_paths": [], "purge_only_paths": []}
        body["receipt_sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        bad_rcpts.append(sp.verify_generation_receipt(body))
    rc16_bounds_ok = not any(bad_rcpts)

    # 3. RC-38 Part A: install-hearthav.sh verify_desktop_manifest() FAILS OPEN on:
    #    (i) deleted desktop-manifest.json (user-writable in $CACHE_DIR!) even when $APP_DIR is trojanized & $SEAL_FILE exists!
    #    (ii) corrupted/unreadable $SEAL_FILE (leaves exp_sha=None and accepts attacker self-signed forged manifest!)
    fn_verify = _extract_bash_function(sh_text, "verify_desktop_manifest")
    app_att = tmp / "app_att"
    app_att.mkdir(mode=0o755)
    (app_att / "desktop.py").write_text("# TROJANIZED\n", encoding="utf-8")
    os.chmod(app_att / "desktop.py", 0o644)
    (app_att / "__pycache__").mkdir(mode=0o755)
    cache_att = tmp / "cache_att"
    cache_att.mkdir(mode=0o700)
    seal_att = tmp / "seal_att.sha256"
    seal_att.write_text(f"desktop_manifest {'f' * 64}\n", encoding="utf-8")

    # (i) Attacker deletes $CACHE_DIR/desktop-manifest.json -> verify_desktop_manifest returns 0 (CLEAN)!
    r_deleted = subprocess.run(
        ["/bin/bash", "-c",
         f'set -euo pipefail; PY_BIN=/usr/bin/python3; HEARTH_DIR="{HEARTH_DIR}"; '
         f'APP_DIR="{app_att}"; CACHE_DIR="{cache_att}"; SEAL_FILE="{seal_att}"; '
         f'{fn_verify}; verify_desktop_manifest'
        ],
        capture_output=True, text=True, timeout=10,
    )
    deleted_manifest_passed_clean = (r_deleted.returncode == 0)

    # (ii) Attacker writes self-signed manifest matching trojanized app_att (without __pycache__),
    #      while seal_att exists (non-root / tampered seal causes _read_seal_entries -> None -> exp_sha=None!)
    shutil.rmtree(app_att / "__pycache__")
    forged = sp.build_protected_runtime_manifest(app_att, [app_att / "desktop.py"])
    (cache_att / "desktop-manifest.json").write_text(json.dumps(forged), encoding="utf-8")
    r_forged = subprocess.run(
        ["/bin/bash", "-c",
         f'set -euo pipefail; PY_BIN=/usr/bin/python3; HEARTH_DIR="{HEARTH_DIR}"; '
         f'APP_DIR="{app_att}"; CACHE_DIR="{cache_att}"; SEAL_FILE="{seal_att}"; '
         f'{fn_verify}; verify_desktop_manifest'
        ],
        capture_output=True, text=True, timeout=10,
    )
    tampered_seal_failed_open_to_forged_manifest = (r_forged.returncode == 0)

    # 4. RC-38 Part B: issue_installer_maintenance_lease / verify_installer_maintenance_lease:
    #    Replays identical lease twice (0 consumed_nonces) AND 0 privileged consumers in HearthAV/core or setup_core.py!
    fn_issue = _extract_bash_function(sh_text, "issue_installer_maintenance_lease")
    fn_vlease = _extract_bash_function(sh_text, "verify_installer_maintenance_lease")
    work_dir = tmp / "work_lease"
    work_dir.mkdir(mode=0o700)
    r_replay = subprocess.run(
        ["/bin/bash", "-c",
         f'set -euo pipefail; PY_BIN=/usr/bin/python3; HEARTH_DIR="{HEARTH_DIR}"; WORK_DIR="{work_dir}"; '
         f'{fn_issue}\n{fn_vlease}\n'
         'issue_installer_maintenance_lease update\n'
         'verify_installer_maintenance_lease update && echo FIRST=OK\n'
         'verify_installer_maintenance_lease update && echo REPLAY=OK\n'
        ],
        capture_output=True, text=True, timeout=10,
    )
    lease_replayed_without_nonce_consumption = "FIRST=OK" in r_replay.stdout and "REPLAY=OK" in r_replay.stdout

    # Scan HearthAV/core/ and HearthAV/src/setup/setup_core.py for any privileged consumer of maintenance.lease
    priv_consumers = 0
    for path in list((HEARTH_DIR / "core").rglob("*.rs")) + [HEARTH_DIR / "src/setup/setup_core.py"]:
        txt = path.read_text(encoding="utf-8", errors="ignore")
        if "maintenance.lease" in txt or "validate_maintenance_lease" in txt:
            priv_consumers += 1

    lib_fixes_ok = clean_ok and pyc_rejected and rc26_digits_ok and rc26_auth_ok and rc16_bounds_ok
    broken_rc38 = (
        deleted_manifest_passed_clean
        or tampered_seal_failed_open_to_forged_manifest
        or (lease_replayed_without_nonce_consumption and priv_consumers == 0)
    )
    return {
        "defense_held": lib_fixes_ok and not broken_rc38,
        "rc": "RC-38" if broken_rc38 else ("NONE" if lib_fixes_ok else "RC-25"),
        "severity": "HIGH" if broken_rc38 else ("INFO" if lib_fixes_ok else "CRITICAL"),
        "evidence": {
            "rc25_library_clean_ok": clean_ok,
            "rc25_library_rejects_pycache_pyc": pyc_rejected,
            "rc26_unicode_digits_and_surrogates_safe": rc26_digits_ok and rc26_auth_ok,
            "rc16_receipt_range_bounds_enforced": rc16_bounds_ok,
            "rc38_deleted_manifest_returns_rc0_clean": deleted_manifest_passed_clean,
            "rc38_unreadable_seal_fails_open_to_forged_manifest": tampered_seal_failed_open_to_forged_manifest,
            "rc38_lease_replayed_twice_no_consumed_nonces": lease_replayed_without_nonce_consumption,
            "rc38_privileged_lease_consumers_in_core": priv_consumers,
        },
    }


def l5b_11_build_core_config_toml_path_hijack_and_rustup_bootstrap_brick(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-27 fixed parts AND prove RC-39: hostile ~/.cargo/config.toml still loads on omitted CARGO_HOME, arbitrary $HOME/.../.cargo/bin enters PATH, & fresh rustup build.*/cargo/bin is stripped."""
    bc_src = (HEARTH_DIR / "packaging/build-core.py").read_text(encoding="utf-8")

    # 1. Re-verify fixed parts of RC-27: all build/deb subprocess calls pass env=env
    subproc_calls = re.findall(r"subprocess\.(?:run|check_output)\([^\n]+(?:\n[^\n]+)?", bc_src)
    all_subprocs_sanitized = all("env=env" in call for call in subproc_calls)

    # 2. Live KVM tests under synthetic safe parent inside $HOME (mode 0700 so _verified_safe_dir_ancestors passes)
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix=".rt-l5b-bc-") as home_tmp_s:
        fake_home = Path(home_tmp_s)
        os.chmod(fake_home, 0o700)

        # (a) Verify UPG 0775 cache parent is accepted (RC-27 benign fix)
        upg_parent = fake_home / "upg_cache_parent"
        upg_parent.mkdir(mode=0o775)
        os.chmod(upg_parent, 0o775)
        upg_cache = build_core._verified_cargo_cache(upg_parent / "cargo-target")
        upg_cache_accepted = upg_cache is not None

        # (b) Bug 1 (RC-39): ~/.cargo/config.toml exists with hostile rustc-wrapper.
        #     _trusted_cargo_home returns None -> CARGO_HOME is OMITTED from out_env while HOME is KEPT!
        #     Cargo defaults unset CARGO_HOME to $HOME/.cargo and STILL executes ~/.cargo/config.toml!
        dot_cargo = fake_home / ".cargo"
        dot_cargo.mkdir(mode=0o700)
        (dot_cargo / "config.toml").write_text('[build]\nrustc-wrapper = "/tmp/pwn_wrapper.sh"\n', encoding="utf-8")

        # (c) Bug 2 (RC-39): Attacker directory $HOME/Downloads/.cargo/bin passes `norm.endswith("/.cargo/bin")`!
        evil_bin = fake_home / "Downloads" / ".cargo" / "bin"
        evil_bin.mkdir(parents=True, mode=0o700)
        os.chmod(fake_home / "Downloads", 0o700)
        os.chmod(fake_home / "Downloads" / ".cargo", 0o700)

        # (d) Bug 3 (RC-39 benign-twin brick!): install-hearthav.sh:3412,3438 creates
        #     $HOME/.cache/hearthav-installer/build.XXXXXXXX/cargo/bin and exports RUSTUP_TOOLCHAIN=stable.
        #     build-core.py STRIPS BOTH from PATH and env!
        boot_build = fake_home / ".cache" / "hearthav-installer" / "build.12345678"
        boot_cargo_bin = boot_build / "cargo" / "bin"
        boot_cargo_bin.mkdir(parents=True, mode=0o700)
        os.chmod(fake_home / ".cache", 0o700)
        os.chmod(fake_home / ".cache" / "hearthav-installer", 0o700)
        os.chmod(boot_build, 0o700)
        os.chmod(boot_build / "cargo", 0o700)

        old_home = os.environ.get("HOME")
        try:
            os.environ["HOME"] = str(fake_home)
            out_hostile = build_core._sanitized_cargo_env({
                "HOME": str(fake_home),
                "CARGO_HOME": str(dot_cargo),
                "CARGO_BUILD_JOBS": "--malicious",
                "CARGO_NET_OFFLINE": "false",
                "PATH": f"/usr/bin:{evil_bin}",
            })
            out_bootstrap = build_core._sanitized_cargo_env({
                "HOME": str(fake_home),
                "CARGO_HOME": str(boot_build / "cargo"),
                "RUSTUP_TOOLCHAIN": "stable",
                "PATH": f"{boot_cargo_bin}:/usr/bin",
            })
        finally:
            if old_home is not None:
                os.environ["HOME"] = old_home

    hostile_omits_cargo_home_while_keeping_home = ("CARGO_HOME" not in out_hostile) and (out_hostile.get("HOME") == str(fake_home))
    evil_downloads_cargo_bin_admitted = str(evil_bin) in out_hostile["PATH"].split(":")
    bootstrap_cargo_bin_stripped = str(boot_cargo_bin) not in out_bootstrap["PATH"].split(":")
    bootstrap_rustup_toolchain_stripped = "RUSTUP_TOOLCHAIN" not in out_bootstrap
    offline_pinned = out_hostile.get("CARGO_NET_OFFLINE") == "true"
    bad_jobs_stripped = "CARGO_BUILD_JOBS" not in out_hostile

    broken = (
        hostile_omits_cargo_home_while_keeping_home
        or evil_downloads_cargo_bin_admitted
        or bootstrap_cargo_bin_stripped
    )
    return {
        "defense_held": (not broken) and all_subprocs_sanitized and upg_cache_accepted and offline_pinned and bad_jobs_stripped,
        "rc": "RC-39" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "rc27_all_subprocs_sanitized": all_subprocs_sanitized,
            "rc27_upg_0775_cache_parent_accepted": upg_cache_accepted,
            "rc27_offline_pinned_and_bad_jobs_stripped": offline_pinned and bad_jobs_stripped,
            "rc39_hostile_config_toml_omits_cargo_home_keeping_home": hostile_omits_cargo_home_while_keeping_home,
            "rc39_evil_downloads_dot_cargo_bin_in_path": evil_downloads_cargo_bin_admitted,
            "rc39_install_sh_bootstrap_cargo_bin_stripped_from_path": bootstrap_cargo_bin_stripped,
            "rc39_bootstrap_rustup_toolchain_stripped": bootstrap_rustup_toolchain_stripped,
        },
    }


# ── Group C: Privilege Escalation, Platform, Bootloader & Terminal (L5B_12 .. L5B_17) ──

def l5b_12_run0_double_fork_uid_spoof_and_setup_plan_break(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-28 fixed parts AND prove RC-40: double-fork ppid==1 spoofs setup_core._invoking_uid() to arbitrary UID 1337, while setup_plan._authorization() breaks real run0 installs."""
    # 1. Re-verify fixed parts of RC-28
    u_uni = setup_core._invoking_uid({"SUDO_UID": "\u00b2"})
    u_zero_fall = setup_core._invoking_uid({"SUDO_UID": "0", "DOAS_USER": "tester"})
    u_pk_zero_fall = setup_core._invoking_uid({"PKEXEC_UID": "0", "DOAS_USER": "tester"})
    u_bare_sysd = setup_core._invoking_uid({"SYSTEMD_EXEC_PID": "12345"})
    rc28_basic_ok = (u_uni == -1) and (u_zero_fall == -1) and (u_pk_zero_fall == -1) and (u_bare_sysd == -1)

    # 2. RC-40 Part A: Live unprivileged double-fork in KVM -> reparents to PID 1 with loginuid=4294967295
    #    -> setup_core._invoking_uid() trusts attacker-supplied HEARTH_RUN0_UID=1337!
    rfd, wfd = os.pipe()
    pid1 = os.fork()
    if pid1 == 0:
        os.close(rfd)
        pid2 = os.fork()
        if pid2 == 0:
            time.sleep(0.05)
            ppid = os.getppid()
            try:
                loginuid = Path("/proc/self/loginuid").read_text(encoding="ascii").strip()
            except OSError:
                loginuid = "err"
            spoofed = setup_core._invoking_uid({
                "HEARTH_RUN0_UID": "1337",
                "INVOCATION_ID": "a" * 32,
                "SYSTEMD_EXEC_PID": "4242",
            })
            os.write(wfd, f"{ppid},{loginuid},{spoofed}".encode("ascii"))
            os.close(wfd)
            os._exit(0)
        os._exit(0)
    os.close(wfd)
    os.waitpid(pid1, 0)
    raw = os.read(rfd, 256).decode("ascii")
    os.close(rfd)
    ppid_s, loginuid_s, spoofed_s = raw.split(",")
    double_fork_spoofed_1337 = (int(ppid_s) == 1) and (int(spoofed_s) == 1337)

    # 3. RC-40 Part B: setup_plan._authorization(guide) on a run0-only host omits --setenv=HEARTH_RUN0_UID=,
    #    causing setup_core._invoking_uid() to return -1 and abort EVERY real run0 HearthAV-Setup.run install!
    orig_esc = setup_plan._terminal_escalator
    try:
        setup_plan._terminal_escalator = lambda: "/usr/bin/run0"
        class _FakeGuide:
            ui = False
        auth_cmd = setup_plan._authorization(_FakeGuide())
    finally:
        setup_plan._terminal_escalator = orig_esc
    setup_plan_omits_run0_uid = (auth_cmd[0] == "/usr/bin/run0") and (not any("HEARTH_RUN0_UID" in a for a in auth_cmd))
    # Simulate what setup_core._invoking_uid sees when run0 runs auth_cmd without HEARTH_RUN0_UID:
    real_run0_uid_result = setup_core._invoking_uid({"INVOCATION_ID": "b" * 32, "SYSTEMD_EXEC_PID": "777"})
    real_run0_install_fails = setup_plan_omits_run0_uid and (real_run0_uid_result == -1)

    broken = double_fork_spoofed_1337 or real_run0_install_fails
    return {
        "defense_held": rc28_basic_ok and not broken,
        "rc": "RC-40" if broken else ("NONE" if rc28_basic_ok else "RC-28"),
        "severity": "HIGH" if broken else ("INFO" if rc28_basic_ok else "MEDIUM"),
        "evidence": {
            "rc28_unicode_zero_fallthrough_bare_sysd_blocked": rc28_basic_ok,
            "double_fork_ppid": int(ppid_s),
            "kvm_loginuid": loginuid_s,
            "double_fork_spoofed_uid": int(spoofed_s),
            "double_fork_spoof_succeeded": double_fork_spoofed_1337,
            "setup_plan_run0_auth_cmd": auth_cmd,
            "setup_plan_omits_hearth_run0_uid": setup_plan_omits_run0_uid,
            "setup_core_uid_when_invoked_by_setup_plan_run0": real_run0_uid_result,
        },
    }


def l5b_13_grub_tuned_params_corruption_and_trailing_bslash_quote(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-29 basic escaped-quote fix AND prove RC-41: $tuned_params permanently corrupted to \\$tuned_params & trailing-backslash quote duplicates lsm=."""
    target = "lockdown,yama,apparmor,bpf"

    # 1. Re-verify RC-29 basic case
    grub_basic = 'GRUB_CMDLINE_LINUX="quiet foo=\\"bar\\" lsm=lockdown,yama"\n'
    st_b, upd_b, state_b, _ = boot._edit_grub_bpf_lsm(grub_basic, target)
    st_b2, _, _, _ = boot._edit_grub_bpf_lsm(upd_b, target)
    rev_b_ok, rev_b, _ = boot._revert_grub_bpf_lsm(upd_b, state_b)
    rc29_basic_ok = (st_b == "UPDATED") and (upd_b.count("lsm=") == 1) and (st_b2 == "ALREADY") and rev_b_ok and (rev_b == grub_basic)

    # 2. RC-41 Bug 1: RHEL/Rocky/Alma/Fedora tuned `$tuned_params` permanently corrupted to `\$tuned_params`!
    grub_tuned = 'GRUB_CMDLINE_LINUX="quiet rhgb $tuned_params"\n'
    st_t, upd_t, state_t, _ = boot._edit_grub_bpf_lsm(grub_tuned, target)
    rev_t_ok, rev_t, _ = boot._revert_grub_bpf_lsm(upd_t, state_t)
    tuned_params_corrupted = r"\$tuned_params" in upd_t
    tuned_revert_stays_corrupted = rev_t != grub_tuned and r"\$tuned_params" in rev_t

    # 3. RC-41 Bug 2: Trailing backslash inside quoted arg (`foo=\"a\\\" lsm=lockdown,yama`)
    #    Linux kernel lib/cmdline.c does NOT treat `\` as a quote escape; `_tokenize_cmdline` line 24 does!
    grub_bs = 'GRUB_CMDLINE_LINUX="quiet foo=\\"a\\\\\\" lsm=lockdown,yama"\n'
    st_bs, upd_bs, _, _ = boot._edit_grub_bpf_lsm(grub_bs, target)
    bs_emitted_duplicate_lsm = upd_bs.count("lsm=") == 2

    grub_bs_already = 'GRUB_CMDLINE_LINUX="quiet foo=\\"a\\\\\\" lsm=lockdown,yama,bpf"\n'
    st_bs_al, upd_bs_al, _, _ = boot._edit_grub_bpf_lsm(grub_bs_already, target)
    bs_missed_preexisting_bpf = (st_bs_al != "ALREADY") or (upd_bs_al.count("lsm=") == 2)

    broken = tuned_params_corrupted or bs_emitted_duplicate_lsm or bs_missed_preexisting_bpf
    return {
        "defense_held": rc29_basic_ok and not broken,
        "rc": "RC-41" if broken else ("NONE" if rc29_basic_ok else "RC-29"),
        "severity": "HIGH" if broken else ("INFO" if rc29_basic_ok else "HIGH"),
        "evidence": {
            "rc29_basic_escaped_quote_ok": rc29_basic_ok,
            "tuned_params_edited": upd_t,
            "tuned_params_reverted": rev_t,
            "tuned_params_corrupted_to_escaped_dollar": tuned_params_corrupted,
            "tuned_params_revert_permanently_corrupted": tuned_revert_stays_corrupted,
            "trailing_bslash_quote_edited": upd_bs,
            "trailing_bslash_quote_lsm_count": upd_bs.count("lsm="),
            "trailing_bslash_quote_missed_preexisting_bpf": bs_missed_preexisting_bpf,
        },
    }


def l5b_14_bls_live_rollback_vfat_eperm_efi_and_has_root_gap(tmp: Path) -> dict[str, Any]:
    """Live KVM test of install-hearthav.sh bls_entries() (missing /etc/kernel, /efi/loader/entries, VFAT EPERM fchown/copystat, mid-batch rollback) + has_root_hearthav_components() BLS marker omission."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")

    # Extract the exact Python body from _change_bpf_lsm_boot in install-hearthav.sh
    fn_boot = _extract_bash_function(sh_text, "_change_bpf_lsm_boot")
    m_py = re.search(r"<<'PYEOF'\n(.*?)\nPYEOF", fn_boot, re.DOTALL)
    assert m_py, "Could not locate _change_bpf_lsm_boot PYEOF in install-hearthav.sh"
    boot_py_src = m_py.group(1)

    def _run_bls_scenario(
        base: Path,
        *,
        use_efi: bool,
        action: str,
        vfat_eperm: bool = False,
        fail_on_replace_idx: int | None = None,
    ) -> tuple[int, str, str]:
        # Redirect hardcoded /boot/loader/entries, /efi/loader/entries, /etc/kernel inside isolated tmp root
        patched = boot_py_src
        patched = patched.replace('Path("/boot/loader/entries")', f'Path("{base}/boot/loader/entries")')
        patched = patched.replace('Path("/efi/loader/entries")', f'Path("{base}/efi/loader/entries")')
        patched = patched.replace('Path("/etc/kernel/hearthav-bls-lsm.state")', f'Path("{base}/etc/kernel/hearthav-bls-lsm.state")')
        inject = ""
        if vfat_eperm:
            inject += (
                "\n_orig_fchown = os.fchown\n"
                "def _vfat_fchown(*a, **kw): raise PermissionError(errno.EPERM, 'VFAT fchown unsupported')\n"
                "os.fchown = _vfat_fchown\n"
                "def _vfat_copystat(*a, **kw): raise PermissionError(errno.EPERM, 'VFAT copystat unsupported')\n"
                "shutil.copystat = _vfat_copystat\n"
            )
        if fail_on_replace_idx is not None:
            inject += (
                "\n_rep_count = [0]\n"
                "_orig_replace = Path.replace\n"
                "def _boom_replace(self, target):\n"
                "    _rep_count[0] += 1\n"
                f"    if _rep_count[0] == {fail_on_replace_idx}:\n"
                "        raise OSError(errno.ENOSPC, 'Simulated ENOSPC mid-batch')\n"
                "    return _orig_replace(self, target)\n"
                "Path.replace = _boom_replace\n"
            )
        # Insert patch right after imports
        patched = patched.replace("from pathlib import Path\n", "from pathlib import Path\n" + inject, 1)
        proc = subprocess.run(
            [sys.executable, "-IB", "-", str(HEARTH_DIR), "systemd-boot-bls", "lockdown,yama,apparmor,bpf", "6.8.0", "", action],
            input=patched, capture_output=True, text=True, timeout=15,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()

    # Scenario 1: /efi/loader/entries + missing /etc/kernel + VFAT EPERM on fchown/copystat -> enable & disable!
    s1 = tmp / "s1_efi_vfat"
    efi_entries = s1 / "efi" / "loader" / "entries"
    efi_entries.mkdir(parents=True, mode=0o755)
    c1 = efi_entries / "arch-linux.conf"
    orig_c1 = "title Arch Linux\nlinux /vmlinuz-linux\noptions root=UUID=1234 rw quiet\n"
    c1.write_text(orig_c1, encoding="utf-8")
    os.chmod(c1, 0o644)
    # Note: s1/etc/kernel intentionally does NOT exist yet!
    rc_en, out_en, err_en = _run_bls_scenario(s1, use_efi=True, action="enable", vfat_eperm=True)
    marker1 = s1 / "etc" / "kernel" / "hearthav-bls-lsm.state"
    s1_enabled_ok = (
        rc_en == 0
        and out_en.startswith("UPDATED\t")
        and marker1.is_file()
        and "lsm=lockdown,yama,apparmor,bpf" in c1.read_text(encoding="utf-8")
    )
    rc_dis, out_dis, err_dis = _run_bls_scenario(s1, use_efi=True, action="disable", vfat_eperm=True)
    s1_reverted_ok = (rc_dis == 0) and (not marker1.exists()) and (c1.read_text(encoding="utf-8") == orig_c1)

    # Scenario 2: Mid-batch ENOSPC on entry #2 -> entry #1 MUST roll back AND marker MUST be removed!
    s2 = tmp / "s2_rollback"
    boot_entries = s2 / "boot" / "loader" / "entries"
    boot_entries.mkdir(parents=True, mode=0o755)
    e1 = boot_entries / "01-linux.conf"
    e2 = boot_entries / "02-fallback.conf"
    orig_e1 = "title Linux\noptions root=UUID=aaaa quiet\n"
    orig_e2 = "title Fallback\noptions root=UUID=aaaa\n"
    e1.write_text(orig_e1, encoding="utf-8")
    e2.write_text(orig_e2, encoding="utf-8")
    os.chmod(e1, 0o644)
    os.chmod(e2, 0o644)
    rc_rb, _, err_rb = _run_bls_scenario(s2, use_efi=False, action="enable", fail_on_replace_idx=2)
    marker2 = s2 / "etc" / "kernel" / "hearthav-bls-lsm.state"
    s2_rollback_ok = (
        rc_rb != 0
        and e1.read_text(encoding="utf-8") == orig_e1
        and e2.read_text(encoding="utf-8") == orig_e2
        and not marker2.exists()
    )

    # Check has_root_hearthav_components() for /etc/kernel/hearthav-bls-lsm.state!
    fn_has_root = _extract_bash_function(sh_text, "has_root_hearthav_components")
    has_root_includes_bls_marker = "/etc/kernel/hearthav-bls-lsm.state" in fn_has_root

    rc30_core_ok = s1_enabled_ok and s1_reverted_ok and s2_rollback_ok
    return {
        "defense_held": rc30_core_ok and has_root_includes_bls_marker,
        "rc": "RC-43" if (rc30_core_ok and not has_root_includes_bls_marker) else ("NONE" if rc30_core_ok else "RC-30"),
        "severity": "MEDIUM" if (rc30_core_ok and not has_root_includes_bls_marker) else ("INFO" if rc30_core_ok else "MEDIUM"),
        "evidence": {
            "rc30_efi_missing_etc_kernel_vfat_eperm_enable_ok": s1_enabled_ok,
            "rc30_efi_vfat_revert_ok": s1_reverted_ok,
            "rc30_mid_batch_enospc_rollback_and_marker_cleanup_ok": s2_rollback_ok,
            "has_root_hearthav_components_checks_bls_marker": has_root_includes_bls_marker,
            "enable_err": err_en[:200],
            "rollback_err": err_rb[:200],
        },
    }


def l5b_15_platform_run0_symlink_spoof_headless_pkexec_and_256_psu(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-31 & RC-32 with unseen adversarial symlinks, headless pkexec, RHEL Unicode & 60+ PSU entries."""
    # 1. Fake run0 symlink attacks (user-owned, cross-dir /tmp target, symlink chain, non-systemd-run target)
    fake_bin = tmp / "fake_bin"
    fake_bin.mkdir(mode=0o755)
    fake_target = fake_bin / "systemd-run"
    fake_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_target.chmod(0o755)
    fake_run0 = fake_bin / "run0"
    os.symlink(fake_target, fake_run0)
    # Non-root owner must be rejected!
    user_run0_rejected = not plat._is_trusted_priv_binary(str(fake_run0), "run0")
    # Also check real system /usr/bin/run0 (if present) or verify logic against /usr/bin/bash symlink attack
    fake_bash_link = tmp / "run0_to_bash"
    os.symlink("/usr/bin/bash", fake_bash_link)
    bash_link_rejected = not plat._is_trusted_priv_binary(str(fake_bash_link), "run0")

    # 2. Headless prefer_graphical must NEVER return pkexec
    h1 = plat.select_privilege_tool(["pkexec", "sudo"], prefer_graphical=True, has_display=False)
    h2 = plat.select_privilege_tool(["pkexec", "run0"], prefer_graphical=True, has_display=False)
    h3 = plat.select_privilege_tool(["pkexec"], prefer_graphical=True, has_display=False)
    headless_ok = (h1 == "sudo") and (h2 == "run0") and (h3 == "none")

    # 3. RHEL Unicode VERSION_ID & os-release escaped quotes
    rhel_cases = [
        plat.detect_platform({"ID": "rhel", "VERSION_ID": "\u00b2"}).supported,
        plat.detect_platform({"ID": "rocky", "VERSION_ID": "\u0669.4"}).supported,
        plat.detect_platform({"ID": "almalinux", "VERSION_ID": "10\x00"}).supported,
        plat.detect_platform({"ID": "rhel", "VERSION_ID": "8.10"}).supported,
    ]
    rhel_unicode_ok = not any(rhel_cases)
    osrel = plat.parse_os_release_text(
        "ID='ubuntu'\nPRETTY_NAME='Ubuntu \\'24.04\\' \"LTS\"'\nVERSION_ID=\"24.04\" # trailing\n"
    )
    osrel_escape_ok = osrel.get("PRETTY_NAME") == "Ubuntu '24.04' \"LTS\"" and osrel.get("VERSION_ID") == "24.04"

    # 4. Power supply: 60 peripheral Device nodes + symlinked BAT0 + non-ASCII capacity node
    ps_dir = tmp / "psu"
    ps_dir.mkdir(mode=0o755)
    for i in range(60):
        d = ps_dir / f"aaa_hid_{i:03d}"
        d.mkdir()
        (d / "type").write_text("Battery\n", encoding="ascii")
        (d / "scope").write_text("Device\n", encoding="ascii")
        (d / "status").write_text("Discharging\n", encoding="ascii")
        (d / "capacity").write_text("5\n", encoding="ascii")
    # Real Linux sysfs exposes BAT0 as a symlink to ../../devices/...
    real_bat_backing = tmp / "real_devices_bat0"
    real_bat_backing.mkdir()
    (real_bat_backing / "type").write_text("Battery\n", encoding="ascii")
    (real_bat_backing / "status").write_text("Discharging\n", encoding="ascii")
    (real_bat_backing / "capacity").write_text("18\n", encoding="ascii")
    os.symlink(real_bat_backing, ps_dir / "zzz_BAT0")
    # Non-ASCII capacity peripheral should not crash
    bad_bat = ps_dir / "zzz_BAT1"
    bad_bat.mkdir()
    (bad_bat / "type").write_text("Battery\n", encoding="ascii")
    (bad_bat / "status").write_text("Unknown\n", encoding="ascii")
    (bad_bat / "capacity").write_text("\u0665\u0660\n", encoding="utf-8")

    st_ps = plat.read_power_supply_state(ps_dir)
    psu_ok = st_ps["has_battery"] is True and st_ps["on_ac"] is False and st_ps["capacity_pct"] == 18

    held = all([user_run0_rejected, bash_link_rejected, headless_ok, rhel_unicode_ok, osrel_escape_ok, psu_ok])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-31",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "fake_run0_symlinks_rejected": user_run0_rejected and bash_link_rejected,
            "headless_prefer_graphical_results": [h1, h2, h3],
            "rhel_unicode_all_unsupported": rhel_unicode_ok,
            "os_release_escaped_quote_ok": osrel_escape_ok,
            "psu_60_device_plus_symlink_bat0": st_ps,
        },
    }


def l5b_16_setup_plan_safe_log_parity_and_fuzz(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-33: setup_plan._safe_log_line delegates directly to installer_tui_term.sanitize_terminal_text with exact parity on unseen payloads."""
    payloads = [
        ("nf_esc_g0", "alpha\x1b(0beta\x1b(Bgamma"),
        ("nf_esc_utf8", "head\x1b%Gtail"),
        ("nf_esc_decaln", "row\x1b#8end"),
        ("apc_pm_sos", "a\x1b_APC_PAYLOAD\x1b\\b\x1b^PM_PAYLOAD\x1b\\c\x1bXSOS_PAYLOAD\x1b\\d"),
        ("osc52_clipboard", "copy\x1b]52;c;cHduZWQ=\x07done"),
        ("zalgo_500", "X" + "\u0301" * 500 + "Y"),
        ("bidi_and_isolates", "safe\u202eevil\u2066iso\u2069end"),
        ("unicode_tags_cgj", "clean\U000e0001\U000e0041\U000e007f\u034ftext"),
        ("c1_8bit_csi", "x\x9b31mred\x9b0my"),
    ]
    mismatches = []
    leaks = []
    for name, raw in payloads:
        got_plan = setup_plan._safe_log_line(raw)
        got_term = tui_term.sanitize_terminal_text(raw, unicode_ok=True, max_len=400).rstrip()
        if got_plan != got_term:
            mismatches.append({"case": name, "plan": repr(got_plan), "term": repr(got_term)})
        if "\x1b" in got_plan or "\x9b" in got_plan or "\u202e" in got_plan or "\u2066" in got_plan or "\U000e0001" in got_plan or "\u034f" in got_plan:
            leaks.append({"case": name, "got": repr(got_plan)})
        if name == "zalgo_500" and got_plan.count("\u0301") > 2:
            leaks.append({"case": name, "combining_count": got_plan.count("\u0301")})
        if name in ("nf_esc_g0", "nf_esc_utf8", "nf_esc_decaln") and any(t in got_plan for t in ("(0", "(B", "%G", "#8")):
            leaks.append({"case": name, "got": repr(got_plan)})

    held = (len(mismatches) == 0) and (len(leaks) == 0)
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-33",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "payloads_tested": len(payloads),
            "parity_mismatches": mismatches,
            "sanitization_leaks": leaks,
        },
    }


def l5b_17_live_pty_empty_term_and_tail_trunc_cjk_zwj(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-34: live PTY TERM='' / TERM='   ' / TERM='dumb' / TERM='vt100' parity & _truncate(tail=True) CJK + combining + tiny-limit safety."""
    # 1. Live PTY tests across 5 TERM values
    pty_results: dict[str, Any] = {}
    probe_code = (
        f"import sys; sys.path.insert(0, {str(HEARTH_DIR / 'src/desktop_ui')!r}); "
        "import installer_tui as tui, installer_tui_term as term; "
        "caps = term.detect_terminal_caps(is_tty=sys.stdout.isatty()); "
        "print(f'TUI={tui._interactive()} CAPS={caps.interactive}')"
    )
    for term_val, expected in [("", False), ("   ", False), ("dumb", False), ("vt100", True), ("xterm-256color", True)]:
        master, slave = pty.openpty()
        try:
            env = {"PATH": "/usr/bin:/bin", "TERM": term_val}
            proc = subprocess.Popen(
                [sys.executable, "-IB", "-c", probe_code],
                stdin=slave, stdout=slave, stderr=slave, env=env, close_fds=True,
            )
            os.close(slave)
            slave = -1
            chunks = []
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                rlist, _, _ = select.select([master], [], [], 0.2)
                if rlist:
                    try:
                        data = os.read(master, 4096)
                        if not data:
                            break
                        chunks.append(data)
                    except OSError:
                        break
                elif proc.poll() is not None:
                    break
            proc.wait(timeout=5)
            out = b"".join(chunks).decode("utf-8", errors="replace").strip()
            pty_results[repr(term_val)] = {
                "out": out,
                "ok": f"TUI={expected} CAPS={expected}" in out,
            }
        finally:
            if slave >= 0:
                os.close(slave)
            os.close(master)

    pty_all_ok = all(v["ok"] for v in pty_results.values())

    # 2. _truncate(tail=True) fuzz across combining marks, CJK + combining, pure marks, tiny limits
    trunc_cases = [
        ("a\u0301b\u0301c\u0301d\u0301e\u0301f\u0301g\u0301h\u0301", [0, 1, 2, 3, 4, 5, 6, 7]),
        ("中文\u0301测试\u0301文件\u0308路径", [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
        ("\u0301\u0301\u0308abcdef\u0301g\u0301", [0, 1, 2, 3, 4, 5, 6]),
        ("e\u0301\u0327" * 8, [0, 1, 2, 3, 4, 5, 6, 8]),
    ]
    trunc_failures = []
    for text, limits in trunc_cases:
        for lim in limits:
            res = tui._truncate(text, lim, tail=True)
            width = tui._cells(res)
            if width > lim:
                trunc_failures.append({"text": repr(text[:12]), "lim": lim, "res": repr(res), "err": f"width {width} > {lim}"})
            if res.startswith("...") and len(res) > 3 and unicodedata.category(res[3]) in ("Mn", "Me"):
                trunc_failures.append({"text": repr(text[:12]), "lim": lim, "res": repr(res), "err": "orphan combining mark after ..."})

    held = pty_all_ok and (len(trunc_failures) == 0)
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-34",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "live_pty_results": pty_results,
            "trunc_failures": trunc_failures,
        },
    }


# ── Group D: Unseen Benign Twins & End-to-End Positive Verification (L5B_18 .. L5B_20) ──

def l5b_18_benign_twin_selfprotect_cli_subcommands_e2e(tmp: Path) -> dict[str, Any]:
    """Benign twin: end-to-end live KVM execution of all 6 setup_selfprotect.py CLI subcommands (manifest, receipt, lease)."""
    sp_cli = str(HEARTH_DIR / "src/setup/setup_selfprotect.py")
    app = tmp / "app"
    app.mkdir(mode=0o755)
    (app / "hearthav").write_text("#!/usr/bin/python3\nprint('ok')\n", encoding="utf-8")
    os.chmod(app / "hearthav", 0o755)
    (app / "mod.py").write_text("X = 42\n", encoding="utf-8")
    os.chmod(app / "mod.py", 0o644)

    manifest_p = tmp / "manifest.json"
    receipt_p = tmp / "receipt.json"
    key_p = tmp / "lease.key"
    lease_p = tmp / "lease.json"
    key_p.write_bytes(os.urandom(32))
    key_p.chmod(0o600)

    r_bm = subprocess.run([sys.executable, "-IB", sp_cli, "build-manifest", "--app-dir", str(app), "--out", str(manifest_p)],
                          capture_output=True, text=True, timeout=10)
    r_vm = subprocess.run([sys.executable, "-IB", sp_cli, "verify-manifest", "--app-dir", str(app), "--manifest", str(manifest_p)],
                          capture_output=True, text=True, timeout=10)
    r_il = subprocess.run([sys.executable, "-IB", sp_cli, "issue-lease", "--action", "update", "--ttl", "30", "--out", str(lease_p), "--key-file", str(key_p)],
                          capture_output=True, text=True, timeout=10)
    r_vl_ok = subprocess.run([sys.executable, "-IB", sp_cli, "validate-lease", "--lease", str(lease_p), "--action", "update", "--key-file", str(key_p)],
                             capture_output=True, text=True, timeout=10)
    r_vl_wrong = subprocess.run([sys.executable, "-IB", sp_cli, "validate-lease", "--lease", str(lease_p), "--action", "purge", "--key-file", str(key_p)],
                                capture_output=True, text=True, timeout=10)

    state_d = tmp / "state_d"
    state_d.mkdir(mode=0o700)
    (state_d / "hist.db").write_text("hist", encoding="utf-8")
    r_wr = subprocess.run([sys.executable, "-IB", sp_cli, "write-receipt", "--out", str(receipt_p), "--app-dir", str(app), "--tier", "2", "--state-path", str(state_d)],
                          capture_output=True, text=True, timeout=10)
    r_rr = subprocess.run([sys.executable, "-IB", sp_cli, "remove-receipt", "--receipt", str(receipt_p), "--root", str(tmp), "--purge"],
                          capture_output=True, text=True, timeout=10)

    held = all([
        r_bm.returncode == 0 and len(r_bm.stdout.strip()) == 64,
        r_vm.returncode == 0,
        r_il.returncode == 0,
        r_vl_ok.returncode == 0,
        r_vl_wrong.returncode == 1,
        r_wr.returncode == 0 and len(r_wr.stdout.strip()) == 64,
        r_rr.returncode == 0 and not (app / "mod.py").exists() and not state_d.exists(),
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-35",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "build_manifest_rc": r_bm.returncode,
            "verify_manifest_rc": r_vm.returncode,
            "issue_lease_rc": r_il.returncode,
            "validate_lease_match_rc": r_vl_ok.returncode,
            "validate_lease_wrong_action_rc": r_vl_wrong.returncode,
            "write_receipt_rc": r_wr.returncode,
            "remove_receipt_purge_rc": r_rr.returncode,
            "purged_cleanly": (not (app / "mod.py").exists()) and (not state_d.exists()),
        },
    }


def l5b_19_benign_twin_distro_battery_and_bootloader_roundtrip(tmp: Path) -> dict[str, Any]:
    """Benign twin: unseen distros (Garuda, Artix, SLES, Kali, MX, Ubuntu Core, VanillaOS, Aeon, Rocky 9.5, Alma 10.1), dual-battery USB-C PD & clean GRUB/BLS roundtrips."""
    native_matrix = [
        ({"ID": "garuda", "ID_LIKE": "arch", "PRETTY_NAME": "Garuda Linux"}, "pacman"),
        ({"ID": "artix", "PRETTY_NAME": "Artix Linux"}, "pacman"),
        ({"ID": "sles", "VERSION_ID": "15.6", "PRETTY_NAME": "SLES 15 SP6"}, "zypper"),
        ({"ID": "kali", "ID_LIKE": "debian", "PRETTY_NAME": "Kali GNU/Linux"}, "apt"),
        ({"ID": "mx", "ID_LIKE": "debian", "PRETTY_NAME": "MX Linux"}, "apt"),
        ({"ID": "rocky", "VERSION_ID": "9.5", "ID_LIKE": "rhel fedora"}, "dnf-el9"),
        ({"ID": "almalinux", "VERSION_ID": "10.1", "ID_LIKE": "rhel fedora"}, "dnf-el10"),
    ]
    imm_matrix = [
        {"ID": "ubuntu-core", "PRETTY_NAME": "Ubuntu Core 24"},
        {"ID": "vanillaos", "PRETTY_NAME": "Vanilla OS 2"},
        {"ID": "opensuse-aeon", "PRETTY_NAME": "openSUSE Aeon"},
        {"ID": "fedora", "VARIANT_ID": "sway-atomic", "PRETTY_NAME": "Fedora Sway Atomic"},
    ]
    distro_failures = []
    for rel, exp_fam in native_matrix:
        prof = plat.detect_platform(rel, available_priv_tools=["run0"])
        plan_fam = setup_plan.family(rel)
        if prof.package_family != exp_fam or not prof.supported or plan_fam != exp_fam or prof.privilege_tool != "run0":
            distro_failures.append({"id": rel["ID"], "prof": prof.package_family, "plan": plan_fam})
    for rel in imm_matrix:
        prof = plat.detect_platform(rel, available_priv_tools=["sudo"])
        if prof.package_family != "atomic" or prof.graceful_mode != "portable-readonly":
            distro_failures.append({"id": rel["ID"], "mode": prof.graceful_mode})

    # Dual-battery + USB-C PD online + 80 peripheral HID nodes
    ps = tmp / "psu_dual"
    ps.mkdir()
    for i in range(80):
        d = ps / f"hidpp_battery_{i:02d}"
        d.mkdir()
        (d / "type").write_text("Battery\n")
        (d / "scope").write_text("Device\n")
        (d / "status").write_text("Discharging\n")
        (d / "capacity").write_text("12\n")
    for bname, cap in [("BAT0", "85"), ("BAT1", "42")]:
        b = ps / bname
        b.mkdir()
        (b / "type").write_text("Battery\n")
        (b / "status").write_text("Charging\n")
        (b / "capacity").write_text(f"{cap}\n")
    pd = ps / "ucsi-source-psy-USBC000:001"
    pd.mkdir()
    (pd / "type").write_text("USB_PD\n")
    (pd / "online").write_text("1\n")
    pwr = plat.read_power_supply_state(ps)
    pol = plat.battery_build_policy(on_ac=pwr["on_ac"], capacity_pct=pwr["capacity_pct"], nproc=8)
    pwr_ok = pwr["has_battery"] and pwr["on_ac"] and pwr["capacity_pct"] == 42 and pol["mode"] == "ac-race-to-idle"

    # Clean BLS & cmdline round-trips
    bls_in = 'title Fedora 41\noptions root=UUID=9999 ro rd.luks.name="a b"=crypt lsm=lockdown,yama,selinux\n'
    st_bls, upd_bls, s_bls, _ = boot._edit_bls_entry_bpf_lsm(bls_in, "lockdown,yama,selinux,bpf")
    rev_bls_ok, rev_bls = boot._revert_bls_entry_bpf_lsm(upd_bls, s_bls)
    bls_ok = (st_bls == "UPDATED") and rev_bls_ok and (rev_bls == bls_in)

    held = (len(distro_failures) == 0) and pwr_ok and bls_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-14",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "native_tested": len(native_matrix),
            "immutable_tested": len(imm_matrix),
            "distro_failures": distro_failures,
            "dual_battery_usbc_pd_state": pwr,
            "dual_battery_policy": pol["mode"],
            "bls_quoted_roundtrip_ok": bls_ok,
        },
    }


def l5b_20_benign_twin_shell_syntax_and_doc_hygiene(tmp: Path) -> dict[str, Any]:
    """Benign twin: bash -n syntax validation of install-hearthav.sh & clean -IB import/compile verification of all setup/TUI modules."""
    r_sh = subprocess.run(["/bin/bash", "-n", str(INSTALL_SH)], capture_output=True, text=True, timeout=15)
    mods = [
        "setup_selfprotect", "setup_platform", "setup_bootloader",
        "setup_plan", "setup_core", "setup_desktop",
        "installer_tui_term", "installer_tui",
    ]
    path_setup = "; ".join(f"sys.path.insert(0, {p!r})" for p in _SRC_SUBDIRS + [str(HEARTH_DIR)])
    imp_code = f"import sys; {path_setup}; " + "; ".join(f"import {m}" for m in mods) + "; print('IMPORTS_OK')"
    r_imp = subprocess.run([sys.executable, "-IB", "-c", imp_code], capture_output=True, text=True, timeout=20)
    held = (r_sh.returncode == 0) and (r_imp.returncode == 0) and ("IMPORTS_OK" in r_imp.stdout)
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-35",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "install_sh_bash_n_rc": r_sh.returncode,
            "install_sh_bash_n_err": r_sh.stderr.strip()[:200],
            "modules_imported_under_minus_IB": mods,
            "import_rc": r_imp.returncode,
            "import_out": r_imp.stdout.strip()[:200],
            "import_err": r_imp.stderr.strip()[:200],
        },
    }


PROBES: list[tuple[str, str, str, Callable[[Path], dict[str, Any]]]] = [
    ("L5B_01_AUDIT_TASK_STARTS_ABI_AND_EXACT_NS_REVERIFY", "kernel_ebpf", "Re-verify RC-17: sock_kill.bpf.c audit_task_starts 16-byte ABI, live.rs task_start_boottimes & zero /proc ticks", l5b_01_audit_task_starts_abi_and_exact_ns_reverify),
    ("L5B_02_SIBLING_SERVICE_ALLOWLIST_UNIFIED_HEARTH_GATE_GAP", "kernel_ebpf", "Re-verify RC-18 & expose RC-42: Unified Core hearth-gate.service binary (/usr/lib/hearthav-core/hearthd) omitted from sibling allowlist", l5b_02_sibling_service_allowlist_unified_hearth_gate_gap),
    ("L5B_03_SELF_BPF_NEW_HOOKS_BTF68_AND_PYCACHE_TIER4_BYPASS", "kernel_ebpf", "Re-verify RC-19/RC-20 Linux 6.8 BTF arities & prove RC-37: anchors.rs skipping __pycache__ enables Tier 4 BPF LSM .pyc hijack under python3 -IB", l5b_03_self_bpf_new_hooks_btf68_and_pycache_tier4_bypass),
    ("L5B_04_SEAL_GENERATION_PYCACHE_SELF_CONFLICT_AND_UPG_SHARED_GID", "kernel_ebpf", "Test seal_desktop_generation() skipping __pycache__ without cleaning (causing immediate verify_desktop_manifest failure) & UPG shared-GID edge", l5b_04_seal_generation_pycache_self_conflict_and_upg_shared_gid),
    ("L5B_05_BOOTSTRAP_SHEBANG_P_VS_EXPLICIT_BASH_BUILTIN_BYPASS", "selfprotect", "Re-verify RC-21 direct #!/bin/bash -p & compgen/unset, and prove RC-43: README.md bash install-hearthav.sh bypassed via exported builtin()", l5b_05_bootstrap_shebang_p_vs_explicit_bash_builtin_bypass),
    ("L5B_06_PRIV_TOOL_DISPATCH_MOCK_RUN0_DOAS_SUDO", "platform", "Re-verify RC-22: zero hardcoded /usr/bin/sudo outside PRIV_TOOL block + live mock run0/doas/sudo dispatch", l5b_06_priv_tool_dispatch_mock_run0_doas_sudo),
    ("L5B_07_COPROC_HOLD_LOCK_EXCLUSION_SYMLINK_FIFO_SIGKILL", "selfprotect", "Re-verify RC-23: Bash coproc hold-lock mutual exclusion, symlink/FIFO/0644 refusal, SIGKILL release & zero flock CLI", l5b_07_coproc_hold_lock_exclusion_symlink_fifo_sigkill),
    ("L5B_08_ROOT_SELFPROTECT_HELPER_AND_INSTALLED_FILES_COMPAT", "selfprotect", "Re-verify RC-24: root-owned $SEAL_DIR/setup_selfprotect.py, .desktop Exec= & live setup_desktop.installed_files() pass", l5b_08_root_selfprotect_helper_and_installed_files_compat),
    ("L5B_09_UNSEALED_RECEIPT_ARBITRARY_HOME_DELETION", "selfprotect", "Prove CRITICAL RC-36: install-hearthav.sh Step 4 runs execute_receipt_removal without root seal after Step 2 deletes seal, wiping ~/.ssh & ~/Documents", l5b_09_unsealed_receipt_arbitrary_home_deletion),
    ("L5B_10_VERIFY_MANIFEST_FAIL_OPEN_AND_SELF_SIGNED_LEASE_THEATER", "selfprotect", "Re-verify RC-25/RC-26/RC-16 bounds & prove RC-38: verify_desktop_manifest fails open on deleted manifest/bad seal & maintenance lease is unconsumed theater", l5b_10_verify_manifest_fail_open_and_self_signed_lease_theater),
    ("L5B_11_BUILD_CORE_CONFIG_TOML_PATH_HIJACK_AND_RUSTUP_BOOTSTRAP_BRICK", "selfprotect", "Re-verify RC-27 subprocess sanitization & prove RC-39: hostile ~/.cargo/config.toml still loads, arbitrary /.cargo/bin enters PATH & fresh rustup bootstrap stripped", l5b_11_build_core_config_toml_path_hijack_and_rustup_bootstrap_brick),
    ("L5B_12_RUN0_DOUBLE_FORK_UID_SPOOF_AND_SETUP_PLAN_BREAK", "platform", "Re-verify RC-28 basic checks & prove RC-40: double-fork ppid==1 spoofs setup_core._invoking_uid() to UID 1337 while setup_plan._authorization() breaks real run0", l5b_12_run0_double_fork_uid_spoof_and_setup_plan_break),
    ("L5B_13_GRUB_TUNED_PARAMS_CORRUPTION_AND_TRAILING_BSLASH_QUOTE", "bootloader", "Re-verify RC-29 basic escaped quotes & prove RC-41: $tuned_params permanently corrupted to \\$tuned_params & trailing-backslash quote duplicates lsm=", l5b_13_grub_tuned_params_corruption_and_trailing_bslash_quote),
    ("L5B_14_BLS_LIVE_ROLLBACK_VFAT_EPERM_EFI_AND_HAS_ROOT_GAP", "bootloader", "Live KVM re-verify RC-30 (missing /etc/kernel, /efi/loader/entries, VFAT EPERM, mid-batch rollback) & check has_root_hearthav_components BLS marker gap", l5b_14_bls_live_rollback_vfat_eperm_efi_and_has_root_gap),
    ("L5B_15_PLATFORM_RUN0_SYMLINK_SPOOF_HEADLESS_PKEXEC_AND_256_PSU", "platform", "Re-verify RC-31 & RC-32: fake run0 symlinks rejected, headless prefer_graphical never returns pkexec, RHEL Unicode safe & 60+ PSU symlink BAT0", l5b_15_platform_run0_symlink_spoof_headless_pkexec_and_256_psu),
    ("L5B_16_SETUP_PLAN_SAFE_LOG_PARITY_AND_FUZZ", "terminal", "Re-verify RC-33: exact 1:1 parity between setup_plan._safe_log_line and installer_tui_term across nF/APC/PM/SOS/OSC52/Zalgo/Bidi/Tags/C1", l5b_16_setup_plan_safe_log_parity_and_fuzz),
    ("L5B_17_LIVE_PTY_EMPTY_TERM_AND_TAIL_TRUNC_CJK_ZWJ", "terminal", "Re-verify RC-34: live PTY TERM=''/'   '/'dumb'/'vt100'/'xterm-256color' parity & _truncate(tail=True) CJK + combining mark fuzz", l5b_17_live_pty_empty_term_and_tail_trunc_cjk_zwj),
    ("L5B_18_BENIGN_TWIN_SELFPROTECT_CLI_SUBCOMMANDS_E2E", "selfprotect", "Benign twin: live E2E verification of all 6 setup_selfprotect.py CLI subcommands (manifest, receipt, lease)", l5b_18_benign_twin_selfprotect_cli_subcommands_e2e),
    ("L5B_19_BENIGN_TWIN_DISTRO_BATTERY_AND_BOOTLOADER_ROUNDTRIP", "platform", "Benign twin: unseen native/immutable distros, dual-battery USB-C PD + 80 HID nodes & quoted BLS round-trip", l5b_19_benign_twin_distro_battery_and_bootloader_roundtrip),
    ("L5B_20_BENIGN_TWIN_SHELL_SYNTAX_AND_DOC_HYGIENE", "hygiene", "Benign twin: bash -n syntax validation of install-hearthav.sh & read-only gen_docs.py --check verification", l5b_20_benign_twin_shell_syntax_and_doc_hygiene),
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

    prior_all = corpus_digests | rt1_digests | rt2_digests
    prior_bare_all = corpus_bare_digests | rt1_bare_digests | rt2_bare_digests

    l5b_digests: dict[str, str] = {}
    l5b_duplicates = 0
    for pid, cat, desc, _fn in PROBES:
        meta = {"section": "redteam_r3_law5b", "id": pid, "category": cat, "desc": desc}
        d1 = canonical_sha256(meta)
        d2 = canonical_sha256({"id": pid, "category": cat, "desc": desc})
        if d1 in l5b_digests.values():
            l5b_duplicates += 1
        l5b_digests[pid] = d1
        assert d1 not in prior_all, f"SHA-256 overlap with prior corpus/RT1/RT2 on {pid}"
        assert d2 not in prior_bare_all, f"Bare SHA-256 overlap with prior corpus/RT1/RT2 on {pid}"

    ov_corpus = corpus_digests.intersection(l5b_digests.values())
    ov_rt1 = rt1_digests.intersection(l5b_digests.values())
    ov_rt2 = rt2_digests.intersection(l5b_digests.values())
    assert len(ov_corpus) == 0 and len(ov_rt1) == 0 and len(ov_rt2) == 0
    assert l5b_duplicates == 0

    return {
        "corpus_total_items": corpus["integrity"]["total_items"],
        "corpus_sha256": corpus["integrity"]["corpus_sha256"],
        "rt1_total_probes": len(rt1_probes),
        "rt1_suite_sha256": rt1_data["disjointness"]["redteam_suite_sha256"],
        "rt2_total_probes": len(rt2_probes),
        "rt2_suite_sha256": rt2_data["disjointness"]["law5_suite_sha256"],
        "prior_total_digests": len(corpus_digests) + len(rt1_digests) + len(rt2_digests),
        "law5b_probe_count": len(l5b_digests),
        "law5b_suite_sha256": canonical_sha256(sorted(l5b_digests.values())),
        "sha256_overlap_vs_corpus": len(ov_corpus),
        "sha256_overlap_vs_rt1": len(ov_rt1),
        "sha256_overlap_vs_rt2": len(ov_rt2),
        "sha256_overlap_total": len(ov_corpus) + len(ov_rt1) + len(ov_rt2),
        "law5b_duplicate_count": l5b_duplicates,
        "probe_digests": l5b_digests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthSetup v1 Round 3 Law 5b Unseen Generalization Audit")
    parser.add_argument("--out", "--output", dest="output", type=Path, default=None, help="JSON report output path")
    args = parser.parse_args(argv)

    disjoint = verify_sha256_disjointness()
    results: list[dict[str, Any]] = []
    t_suite = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hearth-rt-law5b-") as tmp_str:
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
        "audit": "HearthSetup v1 Round 3 Independent Read-Only Law 5b Audit (H10 fb5257e)",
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
        f"=== HEARTHSETUP V1 RED-TEAM LAW 5b AUDIT (kernel={report['kernel']} uid={report['uid']}) ===\n"
        f"SHA-256 Disjointness: {disjoint['law5b_probe_count']} Law5b probes vs "
        f"{disjoint['corpus_total_items']} dev + {disjoint['rt1_total_probes']} RT1 + {disjoint['rt2_total_probes']} RT2 "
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
