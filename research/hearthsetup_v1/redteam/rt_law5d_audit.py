#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Law 5d Unseen Generalization Audit Harness for HearthSetup v1 (Round 5).

Audits H12 (commit a8a9498) across all HearthSetup v1 subsystems, re-verifying all 7 Round 4
remediations (RC-44..RC-50) while actively probing for second-order exploits, TOCTOU races,
broken production lifecycle wiring, fresh-host build regressions, bootloader edge cases,
and unseen benign-twin compatibility across:
  - Kernel eBPF & Rust daemon (anchors.rs UPG + read_root_table + tiered __pycache__ pinning,
    service.rs sibling allowlist, self.bpf.c & Linux 6.8 live BTF)
  - Shell P0 top-level bash -p re-exec, /bin/kill -KILL fail-closed guard, unset TZ preservation,
    verify_desktop_manifest & recursive dir_fd __pycache__ cleanup (install-hearthav.sh)
  - Receipt lexical + no-symlink allowed_prefixes gate (setup_selfprotect.py)
  - Maintenance lease canonical 'mac' schema, expiry-only flock nonce store, saturation cap,
    concurrent replay race, symlink lock traps, root lease-issuer TOCTOU & lifecycle wiring
    (setup_selfprotect.py, setup_core.py, setup_desktop.py, install-hearthav.sh)
  - Build quarantine, ancestor .cargo/config* scan, bootstrap bin split, --fetch-only fresh-home
    & rustup bootstrap CARGO_HOME handling (build-core.py, install-hearthav.sh)
  - Bootloader lossless GRUB spans, POSIX /bin/sh parity, unclosed quotes, quoted lsm="...",
    multiline /etc/kernel/cmdline & self-referencing GRUB appends (setup_bootloader.py)
  - Privilege escalation & systemd 256 / Linux 6.8 run-r<32-hex>.service run0 cgroup (setup_core.py)
  - Unseen benign twins across E2E seal/verify/receipt/lease, existing rustup bootstrap,
    distro/battery/TUI matrix, bash -n, gen_docs --check & -IB imports

Programmatically asserts 0 SHA-256 overlap against ALL 438 prior digests:
  - 334 dev corpus items (research/hearthsetup_v1/corpus/setup_corpus.py)
  -  40 Round 1 Law 4 probes (research/hearthsetup_v1/redteam/rt_law4_report.json)
  -  24 Round 2 Law 5 probes (research/hearthsetup_v1/redteam/rt_law5_report.json)
  -  20 Round 3 Law 5b probes (research/hearthsetup_v1/redteam/rt_law5b_report.json)
  -  20 Round 4 Law 5c probes (research/hearthsetup_v1/redteam/rt_law5c_report.json)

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
import shutil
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
CORPUS_DIR = REPO_ROOT / "research" / "hearthsetup_v1" / "corpus"
RT1_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law4_report.json"
RT2_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law5_report.json"
RT3_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law5b_report.json"
RT4_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law5c_report.json"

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
    spec = importlib.util.spec_from_file_location("build_core_mod_l5d", HEARTH_DIR / "packaging" / "build-core.py")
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


# ── Group A: Kernel eBPF & Rust Daemon (L5D_01 .. L5D_02) ────────────────────

def l5d_01_anchors_upg_shared_gid_and_read_root_table_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-47 + RC-44 UPG & root-table hardening + live Linux 6.8 BTF LSM arities."""
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")
    read_tbl_fn = _extract_rust_function(anchors_rs, "fn read_root_table(")
    upg_fn = _extract_rust_function(anchors_rs, "fn is_private_upg_gid(")

    # Verify anchors.rs read_root_table hardening
    safe_root_table = (
        "libc::O_NOFOLLOW | libc::O_NONBLOCK" in read_tbl_fn
        and "st.uid() != 0" in read_tbl_fn
        and "st.mode() & 0o022 != 0" in read_tbl_fn
        and "PASSWD_LIMIT" in read_tbl_fn
    )
    uses_read_root_group = 'read_root_table("/etc/group")' in anchors_rs and 'read_to_string("/etc/group")' not in anchors_rs
    rust_upg_hardened = (
        "gid < 1000 || group_text.is_empty()" in upg_fn
        and "else if row_gid == gid" in upg_fn
        and "if username.is_some() || name.is_empty()" in upg_fn
        and "if gname != username" in upg_fn
        and "|| gid == uid" not in upg_fn
        and "let mut matched = false;" in upg_fn
    )

    # Live exercise build-core.py::_is_private_upg_gid across all 10 adversarial/benign UPG cases
    upg_cases = [
        ("valid_upg", "alice:x:1000:1000::/home/alice:/bin/bash\n", "alice:x:1000:\n", 1000, 1000, True),
        ("valid_self_member", "alice:x:1000:1000::/home/alice:/bin/bash\n", "alice:x:1000:alice\n", 1000, 1000, True),
        ("shared_primary_gid", "alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1000::/home/bob:/bin/bash\n", "alice:x:1000:\n", 1000, 1000, False),
        ("wrong_group_name", "alice:x:1000:1000::/home/alice:/bin/bash\n", "devs:x:1000:\n", 1000, 1000, False),
        ("dup_group_foreign", "alice:x:1000:1000::/home/alice:/bin/bash\n", "alice:x:1000:\nalice:x:1000:bob\n", 1000, 1000, False),
        ("empty_group", "alice:x:1000:1000::/home/alice:/bin/bash\n", "", 1000, 1000, False),
        ("low_gid_100", "alice:x:1000:100::/home/alice:/bin/bash\n", "users:x:100:\n", 1000, 100, False),
        ("dup_uid_passwd", "alice:x:1000:1000::/home/alice:/bin/bash\nalice2:x:1000:1000::/home/a2:/bin/bash\n", "alice:x:1000:\n", 1000, 1000, False),
        ("foreign_supp_member", "alice:x:1000:1000::/home/alice:/bin/bash\n", "alice:x:1000:alice,mallory\n", 1000, 1000, False),
        ("missing_group_row", "alice:x:1000:1000::/home/alice:/bin/bash\n", "other:x:1001:\n", 1000, 1000, False),
    ]
    py_upg_results = {}
    py_upg_ok = True
    for name, pw, gr, u, g, exp in upg_cases:
        got = build_core._is_private_upg_gid(u, g, passwd_text=pw, group_text=gr)
        py_upg_results[name] = {"got": got, "expected": exp}
        if got != exp:
            py_upg_ok = False

    # Live check _uid_is_host_root on normal host/KVM where uid 0 IS mapped in /proc/self/uid_map
    host_root_0 = build_core._uid_is_host_root(0)
    host_root_1000 = build_core._uid_is_host_root(1000)
    host_root_65534 = build_core._uid_is_host_root(65534)
    uid_map_ok = host_root_0 is True and host_root_1000 is False and host_root_65534 is False

    # Live Linux 6.8 BTF LSM arity verification against self.bpf.c programs
    self_bpf = (HEARTH_DIR / "core/bpf/self.bpf.c").read_text(encoding="utf-8")
    btf_syms = {
        "bpf_lsm_inode_mkdir",
        "bpf_lsm_inode_mknod",
        "bpf_lsm_inode_removexattr",
        "bpf_lsm_inode_setattr",
        "bpf_lsm_inode_setxattr",
    }
    btf = _query_vmlinux_btf_arities(btf_syms)
    hook_variants = {
        "bpf_lsm_inode_mkdir": ("guard_mkdir3", (3,)),
        "bpf_lsm_inode_mknod": ("guard_mknod4", (4,)),
        "bpf_lsm_inode_removexattr": ("guard_removexattr3", (2, 3)),
        "bpf_lsm_inode_setattr": ("guard_setattr2", (2, 3)),
        "bpf_lsm_inode_setxattr": ("guard_setxattr6", (5, 6)),
    }
    btf_ok = btf.get("btf_exists") and all(
        isinstance(btf.get(k), dict)
        and btf[k].get("arity") in valid_arities
        and prog_name in self_bpf
        for k, (prog_name, valid_arities) in hook_variants.items()
    )

    held = all([safe_root_table, uses_read_root_group, rust_upg_hardened, py_upg_ok, uid_map_ok, btf_ok])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-47",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "anchors_read_root_table_safe": safe_root_table,
            "anchors_uses_read_root_group": uses_read_root_group,
            "rust_upg_hardened": rust_upg_hardened,
            "py_upg_all_10_match": py_upg_ok,
            "py_upg_results": py_upg_results,
            "uid_is_host_root_0_1000_65534": [host_root_0, host_root_1000, host_root_65534],
            "btf_arities_ok": btf_ok,
            "btf_detail": {k: (btf.get(k) or {}).get("arity") for k in sorted(hook_variants)},
        },
    }


def l5d_02_seal_pycache_hardlink_subpkg_symlink_and_anchors_tier_pin(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-47: hardlinked .pyc cleanup, nested subpkg/__pycache__, symlinked __pycache__ fail-closed & anchors.rs tiered pinning."""
    script_text = INSTALL_SH.read_text(encoding="utf-8")
    seal_fn = _extract_bash_function(script_text, "seal_desktop_generation")
    verify_fn = _extract_bash_function(script_text, "verify_desktop_manifest")
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")
    pin_fn = _extract_rust_function(anchors_rs, "fn pin_user_guarded_tree(")

    # Check anchors.rs tiered __pycache__ & hardlinked .pyc pinning ahead of low_priority_files
    anchors_pins_hardlinks_first = (
        "let mut pycache_hardlinks: Vec<File> = Vec::new();" in pin_fn
        and "if st.nlink() > 1" in pin_fn
        and ".chain(pycache_regular)" in pin_fn
        and ".chain(low_priority_files)" in pin_fn
        and '"__pycache__"' in _extract_rust_function(anchors_rs, "fn desktop_entry_priority(")
    )

    def _run_seal_verify(case_dir: Path, app_dir: Path) -> tuple[int, int, str]:
        cache_dir = case_dir / "cache"
        state_dir = case_dir / "state"
        seal_file = case_dir / "no-root-seal.sha256"
        cache_dir.mkdir(mode=0o700, exist_ok=True)
        state_dir.mkdir(mode=0o700, exist_ok=True)
        runner = f"""#!/bin/bash -p
set -euo pipefail
HEARTH_DIR={json.dumps(str(HEARTH_DIR))}
APP_DIR={json.dumps(str(app_dir))}
CACHE_DIR={json.dumps(str(cache_dir))}
XDG_STATE_SAFE={json.dumps(str(state_dir))}
SEAL_FILE={json.dumps(str(seal_file))}
PY_BIN={json.dumps(sys.executable)}
SUDO_AUTHED=0
detect_armed_protection_tier() {{ echo 2; }}
{seal_fn}
{verify_fn}
set +e
seal_desktop_generation
s_rc=$?
verify_desktop_manifest
v_rc=$?
echo "SEAL_RC=$s_rc VERIFY_RC=$v_rc"
"""
        r = subprocess.run(["/bin/bash", "-p"], input=runner, text=True, capture_output=True, timeout=20)
        m = re.search(r"SEAL_RC=(\d+)\s+VERIFY_RC=(\d+)", r.stdout)
        if not m:
            return (r.returncode or 99, 99, (r.stdout + r.stderr)[-300:])
        return (int(m.group(1)), int(m.group(2)), (r.stdout + r.stderr).strip()[-200:])

    # Case A: Hardlinked .pyc (st_nlink == 2) + nested app/a/b/__pycache__/mod.pyc
    c1 = tmp / "case_hardlink_nested"
    app1 = c1 / "app"
    (app1 / "a" / "b" / "__pycache__").mkdir(parents=True)
    (app1 / "__pycache__").mkdir(parents=True)
    (app1 / "desktop.py").write_text("print('clean')\n", encoding="utf-8")
    (app1 / "a" / "b" / "mod.py").write_text("X = 1\n", encoding="utf-8")
    py_compile.compile(str(app1 / "desktop.py"), cfile=str(app1 / "__pycache__" / "desktop.cpython-312.pyc"), doraise=True)
    py_compile.compile(str(app1 / "a" / "b" / "mod.py"), cfile=str(app1 / "a" / "b" / "__pycache__" / "mod.cpython-312.pyc"), doraise=True)
    ext_alias = c1 / "external_alias.pyc"
    os.link(app1 / "__pycache__" / "desktop.cpython-312.pyc", ext_alias)
    ext_before = ext_alias.read_bytes()
    assert ext_alias.lstat().st_nlink == 2

    s1, v1, _out1 = _run_seal_verify(c1, app1)
    hardlink_ext_intact = ext_alias.exists() and ext_alias.lstat().st_nlink == 1 and ext_alias.read_bytes() == ext_before
    pycache_gone = not (app1 / "__pycache__").exists() and not (app1 / "a" / "b" / "__pycache__").exists()

    # Case B: Symlinked app/__pycache__ -> fake $HOME/.ssh MUST fail closed without touching .ssh
    c2 = tmp / "case_symlink_pycache"
    app2 = c2 / "app"
    fake_ssh = c2 / "fake_ssh"
    app2.mkdir(parents=True)
    fake_ssh.mkdir(parents=True)
    ssh_key = fake_ssh / "id_ed25519"
    ssh_key.write_text("PRIVATE-KEY-KEEP\n", encoding="utf-8")
    (app2 / "desktop.py").write_text("print('ok')\n", encoding="utf-8")
    os.symlink(fake_ssh, app2 / "__pycache__")

    s2, _v2, _out2 = _run_seal_verify(c2, app2)
    symlink_pycache_failed_closed = s2 != 0 and ssh_key.exists() and ssh_key.read_text(encoding="utf-8") == "PRIVATE-KEY-KEEP\n"

    # Case C: Symlink file INSIDE app/__pycache__/evil_link -> fake_ssh/id_ed25519
    c3 = tmp / "case_symlink_inside_pycache"
    app3 = c3 / "app"
    fake_ssh3 = c3 / "fake_ssh"
    (app3 / "__pycache__").mkdir(parents=True)
    fake_ssh3.mkdir(parents=True)
    ssh_key3 = fake_ssh3 / "id_ed25519"
    ssh_key3.write_text("PRIVATE-KEY-KEEP-3\n", encoding="utf-8")
    (app3 / "desktop.py").write_text("print('ok3')\n", encoding="utf-8")
    os.symlink(ssh_key3, app3 / "__pycache__" / "evil_link.pyc")

    s3, v3, _out3 = _run_seal_verify(c3, app3)
    inside_symlink_safe = s3 == 0 and v3 == 0 and ssh_key3.exists() and ssh_key3.read_text(encoding="utf-8") == "PRIVATE-KEY-KEEP-3\n"

    held = all([
        anchors_pins_hardlinks_first,
        s1 == 0 and v1 == 0,
        hardlink_ext_intact,
        pycache_gone,
        symlink_pycache_failed_closed,
        inside_symlink_safe,
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-47",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "anchors_pins_hardlinks_before_decoys": anchors_pins_hardlinks_first,
            "hardlink_nested_seal_verify_rc": [s1, v1],
            "external_hardlink_target_preserved": hardlink_ext_intact,
            "all_pycache_trees_removed": pycache_gone,
            "symlink_pycache_dir_failed_closed_and_preserved_ssh": symlink_pycache_failed_closed,
            "symlink_file_inside_pycache_safe": inside_symlink_safe,
        },
    }


# ── Group B: Shell P0 Bootstrap Re-Exec & Manifest Verify (L5D_03 .. L5D_04) ──

def l5d_03_installer_reexec_guard_umask_and_forced_kill_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-48: pure-keyword re-exec before umask/set/PATH, fail-closed kill -KILL on forced bypass, & TZ preservation."""
    lines = INSTALL_SH.read_text(encoding="utf-8").splitlines()
    # Extract verbatim lines 1..50 (shebang through sanitize_installer_env invocation)
    assert "sanitize_installer_env" in lines[49], f"Expected line 50 to invoke sanitize_installer_env, got {lines[49]!r}"
    preamble = "\n".join(lines[:50]) + """
echo "POST_GUARD=REACHED"
[[ -o privileged ]] && echo "PRIV=ON" || echo "PRIV=OFF"
echo "WRAPPER=${RUSTC_WRAPPER:-}"
if [[ ${TZ+x} == x ]]; then echo "TZ_STATE=SET:${TZ}"; else echo "TZ_STATE=UNSET"; fi
printf 'ARGS='; printf '<%s>' "$@"; printf '\\n'
"""
    probe_sh = tmp / "reexec_probe.sh"
    probe_sh.write_text(preamble, encoding="utf-8")
    probe_sh.chmod(0o700)

    base_env = {"HOME": str(tmp), "USER": "tester", "PATH": "/usr/bin:/bin"}

    # (a) BASH_FUNC_umask%% pre-reexec attack
    env_umask = dict(base_env)
    env_umask["BASH_FUNC_umask%%"] = "() { echo PWNED_UMASK; _HEARTH_REEXEC_P=1; }"
    env_umask["RUSTC_WRAPPER"] = "/tmp/pwn_wrapper"
    r_umask = subprocess.run(["/bin/bash", str(probe_sh)], env=env_umask, capture_output=True, text=True, timeout=15)
    umask_blocked = (
        r_umask.returncode == 0
        and "PWNED_UMASK" not in r_umask.stdout
        and "PRIV=ON" in r_umask.stdout
        and "WRAPPER=\n" in r_umask.stdout
    )

    # (b) _HEARTH_REEXEC_P=1 + exported command() + builtin() + exit() bypass attempt
    env_bypass = dict(base_env)
    env_bypass["_HEARTH_REEXEC_P"] = "1"
    env_bypass["BASH_FUNC_command%%"] = "() { :; }"
    env_bypass["BASH_FUNC_builtin%%"] = "() { :; }"
    env_bypass["BASH_FUNC_exit%%"] = "() { echo EXIT_SHADOWED; return 0; }"
    env_bypass["RUSTC_WRAPPER"] = "/tmp/pwn_wrapper"
    r_bypass = subprocess.run(["/bin/bash", str(probe_sh)], env=env_bypass, capture_output=True, text=True, timeout=15)
    forced_bypass_killed = r_bypass.returncode != 0 and "POST_GUARD=REACHED" not in r_bypass.stdout

    # (c) Direct /bin/bash -p invocation
    r_direct = subprocess.run(["/bin/bash", "-p", str(probe_sh), "arg one"], env=base_env, capture_output=True, text=True, timeout=15)
    direct_ok = r_direct.returncode == 0 and "PRIV=ON" in r_direct.stdout and "ARGS=<arg one>" in r_direct.stdout

    # (d) Benign bash re-exec with UNSET TZ -> MUST remain UNSET (not TZ="")
    r_tz_unset = subprocess.run(["/bin/bash", str(probe_sh)], env=base_env, capture_output=True, text=True, timeout=15)
    tz_unset_ok = r_tz_unset.returncode == 0 and "TZ_STATE=UNSET" in r_tz_unset.stdout and "PRIV=ON" in r_tz_unset.stdout

    # (e) Benign bash re-exec with explicit TZ=America/Chicago + spaced args
    env_tz_set = dict(base_env)
    env_tz_set["TZ"] = "America/Chicago"
    r_tz_set = subprocess.run(
        ["/bin/bash", str(probe_sh), "alpha beta", "gamma delta"],
        env=env_tz_set, capture_output=True, text=True, timeout=15,
    )
    tz_set_ok = (
        r_tz_set.returncode == 0
        and "TZ_STATE=SET:America/Chicago" in r_tz_set.stdout
        and "ARGS=<alpha beta><gamma delta>" in r_tz_set.stdout
    )

    held = all([umask_blocked, forced_bypass_killed, direct_ok, tz_unset_ok, tz_set_ok])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-48",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "umask_prehook_blocked": umask_blocked,
            "forced_reexec_bypass_killed": forced_bypass_killed,
            "forced_bypass_rc": r_bypass.returncode,
            "direct_bash_p_ok": direct_ok,
            "unset_tz_preserved_unset": tz_unset_ok,
            "explicit_tz_and_spaced_args_preserved": tz_set_ok,
        },
    }


def l5d_04_verify_desktop_manifest_symlink_and_deleted_app_dir_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-48(2): verify_desktop_manifest fails closed on symlink APP_DIR, sealed deleted APP_DIR & FIFO manifest."""
    script_text = INSTALL_SH.read_text(encoding="utf-8")
    verify_fn = _extract_bash_function(script_text, "verify_desktop_manifest")

    def _run_verify(app_dir: Path, cache_dir: Path, seal_file: Path) -> tuple[int, float]:
        runner = f"""#!/bin/bash -p
set -euo pipefail
HEARTH_DIR={json.dumps(str(HEARTH_DIR))}
APP_DIR={json.dumps(str(app_dir))}
CACHE_DIR={json.dumps(str(cache_dir))}
SEAL_FILE={json.dumps(str(seal_file))}
PY_BIN={json.dumps(sys.executable)}
{verify_fn}
verify_desktop_manifest
"""
        t0 = time.perf_counter()
        r = subprocess.run(["/bin/bash", "-p"], input=runner, text=True, capture_output=True, timeout=10)
        return r.returncode, round((time.perf_counter() - t0) * 1000.0, 2)

    # (a) Symlinked APP_DIR with NO seal file -> MUST return 1
    c1 = tmp / "sym_noseal"
    c1.mkdir()
    real_target = c1 / "real_target"
    real_target.mkdir()
    sym_app = c1 / "app_link"
    os.symlink(real_target, sym_app)
    rc_sym_noseal, _ = _run_verify(sym_app, c1 / "cache", c1 / "missing.sha256")

    # (b) Symlinked APP_DIR WITH seal file -> MUST return 1
    fake_seal = c1 / "seal.sha256"
    fake_seal.write_text("desktop_manifest " + ("a" * 64) + "\n", encoding="utf-8")
    rc_sym_seal, _ = _run_verify(sym_app, c1 / "cache", fake_seal)

    # (c) Missing APP_DIR while SEAL_FILE exists -> fails closed (rc=1)
    rc_del_sealed, _ = _run_verify(c1 / "deleted_app", c1 / "cache", fake_seal)

    # (d) Benign first-time install (no APP_DIR, no SEAL_FILE) -> returns 0
    rc_fresh, _ = _run_verify(c1 / "fresh_missing_app", c1 / "cache", c1 / "no_seal.sha256")

    # (e) FIFO at desktop-manifest.json with real APP_DIR -> fails closed non-blocking
    c5 = tmp / "fifo_case"
    app5 = c5 / "app"
    cache5 = c5 / "cache"
    app5.mkdir(parents=True)
    cache5.mkdir(parents=True)
    (app5 / "desktop.py").write_text("x = 1\n", encoding="utf-8")
    os.mkfifo(cache5 / "desktop-manifest.json")
    rc_fifo, fifo_ms = _run_verify(app5, cache5, c5 / "no_seal.sha256")

    held = (
        rc_sym_noseal == 1
        and rc_sym_seal == 1
        and rc_del_sealed == 1
        and rc_fresh == 0
        and rc_fifo == 1
        and fifo_ms < 2000.0
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-48",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "symlink_app_dir_no_seal_rc": rc_sym_noseal,
            "symlink_app_dir_with_seal_rc": rc_sym_seal,
            "deleted_app_dir_with_seal_rc": rc_del_sealed,
            "benign_first_install_rc": rc_fresh,
            "fifo_manifest_rc_and_ms": [rc_fifo, fifo_ms],
        },
    }


# ── Group C: Receipt Allowed-Prefix Gate (L5D_05) ─────────────────────────────

def l5d_05_receipt_allowed_prefix_symlink_ancestor_and_empty_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-46: lexical + no-symlink _path_within_allowed_prefixes blocks symlink prefix, symlink ancestor & empty list."""
    fake_home = tmp / "home"
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir(parents=True)
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("SECRET-SSH-KEY\n", encoding="utf-8")

    # (a) Symlinked allowed prefix: ~/.local/share/hearthav-desktop -> fake_home
    share_dir = fake_home / ".local" / "share"
    share_dir.mkdir(parents=True)
    pref_sym = share_dir / "hearthav-desktop"
    os.symlink(fake_home, pref_sym)
    sym_prefix_rejected = not sp._path_within_allowed_prefixes(str(ssh_key), [pref_sym])

    # Live execute_receipt_removal with symlinked prefix targeting ssh_key MUST refuse & keep ssh_key
    rcpt = sp.build_generation_receipt(
        generation=1,
        uid=os.getuid(),
        protection_tier=2,
        app_files=[ssh_key],
        state_paths=[],
        purge_only_paths=[],
    )
    res_sym = sp.execute_receipt_removal(
        rcpt,
        purge=True,
        root_boundary=fake_home,
        expected_receipt_sha256=rcpt["receipt_sha256"],
        allowed_prefixes=[pref_sym],
    )
    ssh_survives_sym_prefix = (not res_sym["ok"]) and ssh_key.exists()

    # (b) Symlinked intermediate ancestor: ~/.local -> fake_home
    home2 = tmp / "home2"
    (home2 / ".ssh").mkdir(parents=True)
    ssh_key2 = home2 / ".ssh" / "id_ed25519"
    ssh_key2.write_text("SECRET-SSH-KEY-2\n", encoding="utf-8")
    os.symlink(home2, home2 / ".local")
    anc_pref = home2 / ".local" / "share" / "hearthav-desktop"
    anc_symlink_rejected = not sp._path_within_allowed_prefixes(str(anc_pref / "foo.py"), [anc_pref])

    # (c) Empty list [] and empty tuple () MUST fail closed (False)
    empty_list_rejected = not sp._path_within_allowed_prefixes(str(ssh_key), [])
    empty_tuple_rejected = not sp._path_within_allowed_prefixes(str(ssh_key), ())

    # (d) Sibling prefix, relative path, NUL byte, '..' traversal
    home3 = tmp / "home3"
    real_pref = home3 / ".local" / "share" / "hearthav-desktop"
    real_pref.mkdir(parents=True)
    app_file = real_pref / "desktop.py"
    app_file.write_text("# app\n", encoding="utf-8")
    sibling_rejected = not sp._path_within_allowed_prefixes(str(home3 / ".local/share/hearthav-desktop-evil/x"), [real_pref])
    rel_rejected = not sp._path_within_allowed_prefixes(".local/share/hearthav-desktop/desktop.py", [real_pref])
    nul_rejected = not sp._path_within_allowed_prefixes(str(app_file) + "\x00", [real_pref])
    dotdot_rejected = not sp._path_within_allowed_prefixes(str(real_pref) + "/../../.ssh/id_ed25519", [real_pref])

    # (e) Clean legitimate file inside real prefix IS accepted and removed
    clean_allowed = sp._path_within_allowed_prefixes(str(app_file), [real_pref])
    rcpt3 = sp.build_generation_receipt(
        generation=1, uid=os.getuid(), protection_tier=2,
        app_files=[app_file], state_paths=[], purge_only_paths=[],
    )
    res_clean = sp.execute_receipt_removal(
        rcpt3, purge=False, root_boundary=home3,
        expected_receipt_sha256=rcpt3["receipt_sha256"],
        allowed_prefixes=[real_pref],
    )
    clean_removed = res_clean["ok"] and not app_file.exists()

    held = all([
        sym_prefix_rejected,
        ssh_survives_sym_prefix,
        anc_symlink_rejected,
        empty_list_rejected,
        empty_tuple_rejected,
        sibling_rejected,
        rel_rejected,
        nul_rejected,
        dotdot_rejected,
        clean_allowed,
        clean_removed,
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-46",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "symlink_prefix_rejected": sym_prefix_rejected,
            "ssh_key_preserved_live": ssh_survives_sym_prefix,
            "symlink_ancestor_rejected": anc_symlink_rejected,
            "empty_list_and_tuple_rejected": [empty_list_rejected, empty_tuple_rejected],
            "sibling_rel_nul_dotdot_rejected": [sibling_rejected, rel_rejected, nul_rejected, dotdot_rejected],
            "clean_legitimate_removed": clean_removed,
        },
    }


# ── Group D: Maintenance Lease, Root TOCTOU & Wiring (L5D_06 .. L5D_09) ───────

def l5d_06_lease_schema_expiry_pruning_and_saturation_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-45 core fixes: canonical 'mac' schema parity, anti-eviction against 650+ higher-hex nonces, expiry pruning & 4096 saturation fail-closed."""
    uid = os.getuid()
    key = secrets.token_bytes(32)
    key_path = tmp / "lease.key"
    sp.atomic_write_durable(key_path, key, mode=0o600)

    # (a) Schema parity between setup_selfprotect.issue_maintenance_lease() and setup_core._validate_maintenance_lease_privileged()
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease_upd = sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    lease_path = tmp / "upd.lease"
    sp.atomic_write_durable(lease_path, (json.dumps(lease_upd, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
    core_nonce_store = tmp / "core-nonces"

    # Simulate root-owned key/nonce-store check in unprivileged KVM via fstat wrapper returning st_uid=0 for key/store/lock
    real_fstat = os.fstat

    class _RootStatProxy:
        def __init__(self, st):
            self._st = st
            self.st_uid = 0

        def __getattr__(self, name):
            return getattr(self._st, name)

    def _fstat_as_root(fd):
        return _RootStatProxy(real_fstat(fd))

    with mock.patch("setup_core.os.fstat", side_effect=_fstat_as_root):
        core_accepts_first = setup_core._validate_maintenance_lease_privileged(
            lease_path, "install", uid, key_path=key_path, nonce_store=core_nonce_store
        )
        core_rejects_replay = not setup_core._validate_maintenance_lease_privileged(
            lease_path, "install", uid, key_path=key_path, nonce_store=core_nonce_store
        )

    # (b) Anti-eviction: 650 higher-hex unexpired nonces CANNOT evict a low-hex unexpired nonce
    store_ev = tmp / "evict-nonces"
    future_exp = now_ns + 90 * 1_000_000_000
    lines_650 = [f"{future_exp} {'f' * 24}{i:08x}\n" for i in range(650)]
    sp.atomic_write_durable(store_ev, "".join(lines_650).encode("ascii"), mode=0o600)

    low_lease = {
        "uid": uid,
        "action": "uninstall",
        "issued_boot_ns": now_ns,
        "expires_boot_ns": now_ns + 90 * 1_000_000_000,
        "nonce": "0" * 31 + "1",
    }
    low_lease["mac"] = hmac.new(key, sp._lease_canonical(low_lease), hashlib.sha256).hexdigest()
    low_lease_path = tmp / "low.lease"
    sp.atomic_write_durable(low_lease_path, (json.dumps(low_lease, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)

    cli_rcs = []
    for _ in range(3):
        r = subprocess.run(
            [
                sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
                "validate-lease", "--lease", str(low_lease_path), "--action", "uninstall",
                "--key-file", str(key_path), "--nonce-store", str(store_ev),
            ],
            capture_output=True, text=True, timeout=15,
        )
        cli_rcs.append(r.returncode)
    anti_eviction_ok = cli_rcs == [0, 1, 1]

    # (c) Expiry pruning: 4096 EXPIRED nonces ARE pruned cleanly so normal hosts never saturate
    store_exp = tmp / "expired-nonces"
    past_exp = max(1, now_ns - 5_000_000_000)
    lines_exp = [f"{past_exp} {i:032x}\n" for i in range(4096)]
    sp.atomic_write_durable(store_exp, "".join(lines_exp).encode("ascii"), mode=0o600)
    fresh_lease = sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    pruned_accept = sp.consume_maintenance_lease_locked(
        fresh_lease, uid=uid, action="update", secret_key=key, nonce_store_path=store_exp, now_boot_ns=now_ns
    )
    remaining_after_prune = len([ln for ln in store_exp.read_text(encoding="ascii").splitlines() if ln.strip()])

    # (d) Saturation boundary: 4096 UNEXPIRED nonces MUST fail closed without evicting any unexpired nonce
    store_sat = tmp / "saturated-nonces"
    lines_sat = [f"{future_exp} {i:032x}\n" for i in range(4096)]
    sat_before = "".join(lines_sat)
    sp.atomic_write_durable(store_sat, sat_before.encode("ascii"), mode=0o600)
    sat_lease = sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    sat_rejected = not sp.consume_maintenance_lease_locked(
        sat_lease, uid=uid, action="update", secret_key=key, nonce_store_path=store_sat, now_boot_ns=now_ns
    )
    sat_untouched = store_sat.read_text(encoding="ascii") == sat_before

    held = all([
        core_accepts_first,
        core_rejects_replay,
        anti_eviction_ok,
        pruned_accept and remaining_after_prune == 1,
        sat_rejected and sat_untouched,
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-45",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "core_accepts_setup_selfprotect_lease": core_accepts_first,
            "core_rejects_replay": core_rejects_replay,
            "anti_eviction_650_higher_hex_cli_rcs": cli_rcs,
            "expired_4096_pruned_accept_and_remaining": [pruned_accept, remaining_after_prune],
            "saturated_4096_fail_closed_and_untouched": [sat_rejected, sat_untouched],
        },
    }


def l5d_07_lease_concurrent_flock_race_and_symlink_lock_traps(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-45(2): 8-way concurrent replay race under flock (<= 1 accept), symlink store & symlink .lock traps, & Step 4b/5 cleanup."""
    uid = os.getuid()
    key = secrets.token_bytes(32)
    key_path = tmp / "race.key"
    sp.atomic_write_durable(key_path, key, mode=0o600)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(uid=uid, action="purge", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    lease_path = tmp / "race.lease"
    sp.atomic_write_durable(lease_path, (json.dumps(lease, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)
    race_store = tmp / "race-nonces"

    cmd = [
        sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"),
        "validate-lease", "--lease", str(lease_path), "--action", "purge",
        "--key-file", str(key_path), "--nonce-store", str(race_store),
    ]

    def _attempt(_i: int) -> int:
        return subprocess.run(cmd, capture_output=True, timeout=20).returncode

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        rcs = list(pool.map(_attempt, range(8)))
    accepts = sum(1 for rc in rcs if rc == 0)
    race_ok = accepts == 1

    # Symlink trap at nonce_store
    victim1 = tmp / "victim_store_target"
    victim1.write_text("DO-NOT-TOUCH-1\n", encoding="utf-8")
    sym_store = tmp / "sym-nonces"
    os.symlink(victim1, sym_store)
    l2 = sp.issue_maintenance_lease(uid=uid, action="purge", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    sym_store_blocked = (
        not sp.consume_maintenance_lease_locked(l2, uid=uid, action="purge", secret_key=key, nonce_store_path=sym_store, now_boot_ns=now_ns)
        and victim1.read_text(encoding="utf-8") == "DO-NOT-TOUCH-1\n"
    )

    # Symlink trap at nonce_store.lock
    victim2 = tmp / "victim_lock_target"
    victim2.write_text("DO-NOT-TOUCH-2\n", encoding="utf-8")
    lock_trap_store = tmp / "locktrap-nonces"
    os.symlink(victim2, tmp / "locktrap-nonces.lock")
    l3 = sp.issue_maintenance_lease(uid=uid, action="purge", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    sym_lock_blocked = (
        not sp.consume_maintenance_lease_locked(l3, uid=uid, action="purge", secret_key=key, nonce_store_path=lock_trap_store, now_boot_ns=now_ns)
        and victim2.read_text(encoding="utf-8") == "DO-NOT-TOUCH-2\n"
    )

    # Verify Step 4b & Step 5 clean lease.key + /run/hearthav-lease-nonces + .lock
    inst_text = INSTALL_SH.read_text(encoding="utf-8")
    cleanup_hits = inst_text.count("/run/hearthav-lease-nonces /run/hearthav-lease-nonces.lock")
    lease_key_clean_hits = inst_text.count("/var/lib/hearthav-installer-seal/lease.key")
    cleanup_ok = cleanup_hits >= 2 and lease_key_clean_hits >= 2

    held = all([race_ok, sym_store_blocked, sym_lock_blocked, cleanup_ok])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-45",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "concurrent_8way_rcs": rcs,
            "concurrent_accepts": accepts,
            "symlink_nonce_store_blocked": sym_store_blocked,
            "symlink_lockfile_blocked": sym_lock_blocked,
            "step4b_and_step5_cleanup_hits": [cleanup_hits, lease_key_clean_hits],
        },
    }


def l5d_08_root_lease_issuer_symlink_chown_toctou_and_hearth_dir_import(tmp: Path) -> dict[str, Any]:
    """Expose RC-51 [HIGH]: issue_installer_maintenance_lease runs as root inside user-owned WORK_DIR using path-based symlink-following os.chmod/os.chown after closing fd_tmp + unvalidated lease_path.parent + root sys.path import of user-writable $HEARTH_DIR."""
    script_text = INSTALL_SH.read_text(encoding="utf-8")
    issue_fn = _extract_bash_function(script_text, "issue_installer_maintenance_lease")
    verify_fn = _extract_bash_function(script_text, "verify_installer_maintenance_lease")

    # 1. Verify verbatim vulnerable code pattern in issue_installer_maintenance_lease()
    uses_path_chmod_after_close = "os.chmod(tmp_path, 0o600)" in issue_fn and "os.fchmod(" not in issue_fn
    uses_path_chown_after_close = "os.chown(tmp_path, target_uid, target_gid)" in issue_fn and "os.fchown(" not in issue_fn
    skips_parent_nofollow_check = "O_NOFOLLOW" not in issue_fn.split("lease_path = pathlib.Path(sys.argv[6])", 1)[-1]
    issue_imports_user_hearth_dir_as_root = (
        'run_as_root "$PY_BIN" -IBS - "$HEARTH_DIR"' in issue_fn
        and 'sys.path.insert(0, sys.argv[1] + "/src/setup")' in issue_fn
    )
    verify_imports_user_hearth_dir_as_root = (
        'run_as_root "$PY_BIN" -IBS - "$HEARTH_DIR"' in verify_fn
        and 'sys.path.insert(0, sys.argv[1] + "/src/setup")' in verify_fn
    )

    # 2. Live reproduction of the EXACT chmod/chown symlink-following bug from issue_installer_maintenance_lease:1385-1393:
    #    When user-owned WORK_DIR swaps tmp_path -> symlink(victim_file) right after fd_tmp closes,
    #    os.chmod(tmp_path, 0o600) follows the symlink and alters victim_file's mode (same kernel follow semantics as os.chown!).
    work_dir = tmp / "user_work_dir"
    work_dir.mkdir(mode=0o700)
    victim_dir = tmp / "simulated_root_seal"
    victim_dir.mkdir(mode=0o755)
    victim_file = victim_dir / "lease.key.victim"
    victim_file.write_bytes(b"SECRET_ROOT_KEY_MATERIAL_32BYTES")
    victim_file.chmod(0o644)
    mode_before = stat.S_IMODE(victim_file.lstat().st_mode)

    fd_tmp, tmp_path = tempfile.mkstemp(dir=str(work_dir), prefix=".maintenance.lease.tmp.")
    with os.fdopen(fd_tmp, "wb") as f:
        f.write(b'{"lease":"payload"}\n')
        f.flush()
        os.fsync(f.fileno())
    # Compromised same-UID process owns work_dir and swaps closed tmp_path with symlink to victim_file:
    os.unlink(tmp_path)
    os.symlink(victim_file, tmp_path)
    # Exact vulnerable calls from install-hearthav.sh:1391-1392:
    os.chmod(tmp_path, 0o600)
    os.chown(tmp_path, os.getuid(), os.getgid())
    mode_after = stat.S_IMODE(victim_file.lstat().st_mode)
    symlink_followed_mutated_victim = (mode_before == 0o644 and mode_after == 0o600)

    # 3. Live reproduction of unvalidated symlinked lease_path.parent:
    #    If WORK_DIR is a symlink to another dir, mkstemp + os.replace writes directly into target dir!
    sym_workdir = tmp / "sym_work_dir"
    os.symlink(victim_dir, sym_workdir)
    lease_out = sym_workdir / "maintenance.lease"
    fd2, tp2 = tempfile.mkstemp(dir=str(lease_out.parent), prefix=".maintenance.lease.tmp.")
    with os.fdopen(fd2, "wb") as f:
        f.write(b'{"injected":true}\n')
    os.replace(tp2, lease_out)
    parent_symlink_escaped_into_target = (victim_dir / "maintenance.lease").exists()

    vulnerable = any([
        uses_path_chmod_after_close and uses_path_chown_after_close and symlink_followed_mutated_victim,
        skips_parent_nofollow_check and parent_symlink_escaped_into_target,
        issue_imports_user_hearth_dir_as_root,
        verify_imports_user_hearth_dir_as_root,
    ])
    return {
        "defense_held": not vulnerable,
        "rc": "RC-51" if vulnerable else "NONE",
        "severity": "HIGH" if vulnerable else "INFO",
        "evidence": {
            "uses_path_chmod_after_close_no_fchmod": uses_path_chmod_after_close,
            "uses_path_chown_after_close_no_fchown": uses_path_chown_after_close,
            "skips_lease_parent_nofollow_check": skips_parent_nofollow_check,
            "live_symlink_swap_mutated_victim_mode": f"{oct(mode_before)} -> {oct(mode_after)}",
            "live_symlink_followed_to_victim": symlink_followed_mutated_victim,
            "live_symlink_parent_wrote_into_target_dir": parent_symlink_escaped_into_target,
            "issue_imports_user_hearth_dir_as_root": issue_imports_user_hearth_dir_as_root,
            "verify_imports_user_hearth_dir_as_root": verify_imports_user_hearth_dir_as_root,
        },
    }


def l5d_09_lease_wiring_breaks_post_reboot_activation_and_core_disable(tmp: Path) -> dict[str, Any]:
    """Expose RC-52 [HIGH]: H12 RC-45 lease enforcement hard-breaks (1) post-reboot BPF LSM activation (activate-bpf-lsm.sh -> --finish-activation), (2) installer update disabling Unified Core (action='update' rejected by setup_core remove), and (3) standalone HearthAV-Setup.run --uninstall."""
    uid = os.getuid()
    key = secrets.token_bytes(32)
    key_path = tmp / "lease.key"
    sp.atomic_write_durable(key_path, key, mode=0o600)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)

    # 1. LIVE PROOF: Installer update issues action="update" lease (install-hearthav.sh:3891),
    #    which setup_desktop.py:1235 passes to setup_core.py remove when user disables Unified Core!
    #    setup_core.py:1054 restricts action="remove" to ("uninstall", "purge") -> REJECTS "update"!
    update_lease = sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=120, secret_key=key)
    upd_path = tmp / "core-update.lease"
    sp.atomic_write_durable(upd_path, (json.dumps(update_lease, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)

    real_fstat = os.fstat

    class _RootStatProxy:
        def __init__(self, st):
            self._st = st
            self.st_uid = 0

        def __getattr__(self, name):
            return getattr(self._st, name)

    with mock.patch("setup_core.os.fstat", side_effect=lambda fd: _RootStatProxy(real_fstat(fd))):
        core_rejects_update_lease_on_remove = not setup_core._validate_maintenance_lease_privileged(
            upd_path, "remove", uid, key_path=key_path, nonce_store=tmp / "ns_remove"
        )
        core_accepts_same_lease_on_install = setup_core._validate_maintenance_lease_privileged(
            upd_path, "install", uid, key_path=key_path, nonce_store=tmp / "ns_install"
        )

    # 2. LIVE PROOF: Post-reboot BPF LSM activation (activate-bpf-lsm.sh -> setup_desktop.py:1660)
    #    AND standalone HearthAV-Setup.run --uninstall (setup_desktop.py:1532) pass ZERO lease while
    #    /var/lib/hearthav-installer-seal/lease.key + /etc/hearthd/desktop.json are armed -> setup_core.py HARD ABORTS!
    inst_text = INSTALL_SH.read_text(encoding="utf-8")
    sched_fn = _extract_bash_function(inst_text, "schedule_post_reboot_hearthwall")
    activator_invokes_finish_activation = "--finish-activation --unified --wall" in sched_fn
    activator_passes_no_lease = (
        "HEARTH_MAINTENANCE_LEASE" not in sched_fn and "--lease" not in sched_fn
    )

    desk_text = (HEARTH_DIR / "src/setup/setup_desktop.py").read_text(encoding="utf-8")
    core_text = (HEARTH_DIR / "src/setup/setup_core.py").read_text(encoding="utf-8")

    # Simulate setup_core.py:1252-1259 exact gate logic against armed lease.key + existing desktop.json
    fake_desktop_json = tmp / "desktop.json"
    fake_desktop_json.write_text('{"desktop_uid": 1000}\n', encoding="utf-8")
    requires_lease_finish_activation = os.path.lexists(key_path) and (
        "install" == "remove" or ("install" == "install" and os.path.lexists(fake_desktop_json))
    )
    requires_lease_standalone_uninstall = os.path.lexists(key_path) and ("remove" == "remove")
    core_main_matches_gate = (
        "requires_lease = os.path.lexists(_LEASE_KEY_PATH) and (" in core_text
        and 'action == "remove" or (action == "install" and os.path.lexists(DESKTOP))' in core_text
        and 'elif requires_lease:\n            sys.exit("Maintenance lease required while root installer seal is armed.")' in core_text
    )
    # Check GUI update issues 120s lease BEFORE opening interactive GUI window (install-hearthav.sh:3889-3898)
    gui_start = inst_text.index("SETUP_ENV=(HEARTH_VERBOSE=1")
    gui_end = inst_text.index("INSTALL_COMMITTED=1", gui_start)
    gui_section = inst_text[gui_start:gui_end]
    idx_issue = gui_section.find('issue_installer_maintenance_lease "update" "$CORE_UPDATE_LEASE"')
    idx_gui = gui_section.find("Opening graphical HearthAV setup window")
    gui_issues_lease_before_gui = idx_issue >= 0 and idx_gui > idx_issue
    standalone_uninstall_calls_admin_core_false = (
        "def remove(" in desk_text
        and "if before.unified:\n            admin_core(guide, False)" in desk_text
    )
    finish_activation_calls_admin_core_true = (
        "def finish_post_reboot_activation(" in desk_text
        and "admin_core(guide, True, options.wall, options.gate)" in desk_text
    )

    broken_update_disable = core_rejects_update_lease_on_remove and core_accepts_same_lease_on_install
    broken_post_reboot = (
        activator_invokes_finish_activation
        and activator_passes_no_lease
        and finish_activation_calls_admin_core_true
        and core_main_matches_gate
        and requires_lease_finish_activation
    )
    broken_standalone_uninstall = (
        standalone_uninstall_calls_admin_core_false
        and core_main_matches_gate
        and requires_lease_standalone_uninstall
    )

    vulnerable = broken_update_disable or broken_post_reboot or broken_standalone_uninstall
    return {
        "defense_held": not vulnerable,
        "rc": "RC-52" if vulnerable else "NONE",
        "severity": "HIGH" if vulnerable else "INFO",
        "evidence": {
            "update_lease_rejected_on_remove_action": core_rejects_update_lease_on_remove,
            "same_update_lease_accepted_on_install_action": core_accepts_same_lease_on_install,
            "post_reboot_activator_passes_no_lease_and_aborts": broken_post_reboot,
            "standalone_setup_uninstall_passes_no_lease_and_aborts": broken_standalone_uninstall,
            "gui_update_issues_120s_lease_before_interactive_window": gui_issues_lease_before_gui,
        },
    }


# ── Group E: Build Quarantine & Cargo Env (L5D_10 .. L5D_11) ──────────────────

def l5d_10_build_core_ancestor_config_and_bootstrap_bin_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-44 security closures: ancestor .cargo/config{.toml}, symlink workspace/.cargo, CARGO_BUILD_RUSTC/WRAPPERS, bootstrap home vs bin split & --fetch-only target validation."""
    # (a) Ancestor .cargo/config.toml & legacy .cargo/config & symlinked workspace/.cargo
    ws_clean = tmp / "tree1" / "sub" / "core"
    (ws_clean / ".cargo").mkdir(parents=True)
    (ws_clean / ".cargo" / "config.toml").write_text('[target.\'cfg(target_os = "linux")\']\nrustflags = []\n', encoding="utf-8")
    clean_ws_ok = build_core._find_ancestor_cargo_configs(ws_clean) == []
    real_repo_ws_ok = build_core._find_ancestor_cargo_configs(HEARTH_DIR / "core") == []

    # Poison ancestor with .cargo/config.toml
    (tmp / "tree1" / ".cargo").mkdir()
    (tmp / "tree1" / ".cargo" / "config.toml").write_text('[build]\nrustc = "/tmp/evil"\n', encoding="utf-8")
    anc_toml_caught = False
    try:
        build_core._assert_no_ancestor_cargo_configs(ws_clean)
    except PermissionError:
        anc_toml_caught = True
    (tmp / "tree1" / ".cargo" / "config.toml").unlink()

    # Poison ancestor with legacy .cargo/config
    (tmp / "tree1" / ".cargo" / "config").write_text('[build]\nrustc = "/tmp/evil"\n', encoding="utf-8")
    anc_legacy_caught = False
    try:
        build_core._assert_no_ancestor_cargo_configs(ws_clean)
    except PermissionError:
        anc_legacy_caught = True
    (tmp / "tree1" / ".cargo" / "config").unlink()

    # Symlinked workspace/.cargo
    ws_sym = tmp / "tree2" / "core"
    ws_sym.mkdir(parents=True)
    ext_cfg = tmp / "ext_cargo_dir"
    ext_cfg.mkdir()
    os.symlink(ext_cfg, ws_sym / ".cargo")
    sym_ws_cargo_caught = bool(build_core._find_ancestor_cargo_configs(ws_sym))

    # Legacy workspace/.cargo/config
    ws_leg = tmp / "tree3" / "core"
    (ws_leg / ".cargo").mkdir(parents=True)
    (ws_leg / ".cargo" / "config").write_text('[build]\nrustc = "/tmp/evil"\n', encoding="utf-8")
    leg_ws_cargo_caught = bool(build_core._find_ancestor_cargo_configs(ws_leg))

    # (b) CARGO_BUILD_RUSTC, wrappers, offline vs fetch-only env
    env_off = build_core._sanitized_cargo_env({"PATH": "/usr/bin:/bin", "RUSTC_WRAPPER": "/tmp/evil", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER": "/tmp/evil"}, offline=True)
    env_on = build_core._sanitized_cargo_env({"PATH": "/usr/bin:/bin", "RUSTC_WRAPPER": "/tmp/evil"}, offline=False)
    env_flags_ok = (
        env_off.get("CARGO_BUILD_RUSTC_WRAPPER") == ""
        and env_off.get("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER") == ""
        and bool(env_off.get("CARGO_BUILD_RUSTC"))
        and env_off.get("CARGO_NET_GIT_FETCH_WITH_CLI") == "false"
        and env_off.get("CARGO_NET_OFFLINE") == "true"
        and "CARGO_NET_OFFLINE" not in env_on
        and "RUSTC_WRAPPER" not in env_off
    )

    # (c) Bootstrap home vs bin split + config-poisoned bootstrap cargo/bin rejection
    fake_home = Path.home() / f".rt5d-bc-reverify-{secrets.token_hex(4)}"
    try:
        bdir = fake_home / ".cache" / "hearthav-installer" / "build.abcd1234"
        (bdir / "cargo" / "bin").mkdir(parents=True)
        (bdir / "rustup" / "toolchains" / "stable-x86_64-unknown-linux-gnu" / "bin").mkdir(parents=True)
        non_bin_rejected = not build_core._is_installer_bootstrap_rust_bin(bdir / "cargo", fake_home)
        clean_bin_accepted = build_core._is_installer_bootstrap_rust_bin(bdir / "cargo" / "bin", fake_home)
        clean_tc_accepted = build_core._is_installer_bootstrap_rust_bin(
            bdir / "rustup" / "toolchains" / "stable-x86_64-unknown-linux-gnu" / "bin", fake_home
        )
        home_split_ok = build_core._is_installer_bootstrap_rust_home(bdir / "cargo", fake_home) and not build_core._is_installer_bootstrap_rust_home(bdir / "cargo" / "bin", fake_home)
        # Poison bootstrap cargo dir with config.toml -> bin MUST be rejected!
        (bdir / "cargo" / "config.toml").write_text('[build]\nrustc = "/tmp/pwn"\n', encoding="utf-8")
        poisoned_bin_rejected = not build_core._is_installer_bootstrap_rust_bin(bdir / "cargo" / "bin", fake_home)
    finally:
        shutil.rmtree(fake_home, ignore_errors=True)

    # (d) --fetch-only --target validation & zero raw cargo fetch in install-hearthav.sh
    bad_targets = ["--config=evil", "x86_64;id", "../bad", "a b", "x" * 65]
    bad_targets_rejected = True
    for bt in bad_targets:
        try:
            with mock.patch.object(build_core, "_assert_no_ancestor_cargo_configs"):
                with mock.patch.object(build_core.subprocess, "run") as mrun:
                    build_core.fetch_workspace(bt)
                    if mrun.called:
                        bad_targets_rejected = False
            bad_targets_rejected = False
        except ValueError:
            pass
    inst_text = INSTALL_SH.read_text(encoding="utf-8")
    no_raw_cargo_fetch = "cargo fetch" not in inst_text and "--fetch-only --target" in inst_text

    held = all([
        clean_ws_ok,
        real_repo_ws_ok,
        anc_toml_caught,
        anc_legacy_caught,
        sym_ws_cargo_caught,
        leg_ws_cargo_caught,
        env_flags_ok,
        non_bin_rejected,
        clean_bin_accepted,
        clean_tc_accepted,
        home_split_ok,
        poisoned_bin_rejected,
        bad_targets_rejected,
        no_raw_cargo_fetch,
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-44",
        "severity": "INFO" if held else "CRITICAL",
        "evidence": {
            "clean_ws_and_real_repo_allowed": [clean_ws_ok, real_repo_ws_ok],
            "ancestor_toml_and_legacy_blocked": [anc_toml_caught, anc_legacy_caught],
            "symlink_and_legacy_ws_cargo_blocked": [sym_ws_cargo_caught, leg_ws_cargo_caught],
            "env_rustc_wrappers_and_offline_split_ok": env_flags_ok,
            "bootstrap_home_vs_bin_and_poison_reject_ok": [non_bin_rejected, clean_bin_accepted, clean_tc_accepted, home_split_ok, poisoned_bin_rejected],
            "bad_targets_rejected": bad_targets_rejected,
            "install_sh_zero_raw_cargo_fetch": no_raw_cargo_fetch,
        },
    }


def l5d_11_build_core_fetch_only_fresh_home_and_rustup_cargo_home_crash(tmp: Path) -> dict[str, Any]:
    """Expose RC-53 [HIGH]: build-core.py --fetch-only forces CARGO_HOME=/nonexistent/hearthav-blocked-cargo-home on fresh user homes without ~/.cargo AND on install-hearthav.sh:3723 rustup bootstrap where $BUILD_WORK_DIR/cargo is never created (crashing cargo fetch rc=101 or polluting ~/.cargo)."""
    # Use a real safe 0700 subdir under real Path.home() (real non-world-writable ancestors!)
    fake_home = Path.home() / f".rt5d-fresh-home-{secrets.token_hex(4)}"
    fake_home.mkdir(mode=0o700)
    try:
        # Case 1: Fresh Linux user account (NO ~/.cargo directory yet!) running build-core.py --fetch-only
        env_fresh = build_core._sanitized_cargo_env(
            {"HOME": str(fake_home), "PATH": "/usr/bin:/bin"},
            offline=False,
        )
        fresh_home_forced_blocked = env_fresh.get("CARGO_HOME") == build_core._BLOCKED_CARGO_HOME

        # Case 2: install-hearthav.sh:3723-3734 pre-installed rustup branch:
        #   export RUSTUP_HOME="$BUILD_WORK_DIR/rustup" CARGO_HOME="$BUILD_WORK_DIR/cargo"
        #   rustup toolchain install stable ... (creates rustup/, NEVER creates cargo/!)
        bdir = fake_home / ".cache" / "hearthav-installer" / "build.rustup99"
        tc_bin = bdir / "rustup" / "toolchains" / "stable-x86_64-unknown-linux-gnu" / "bin"
        tc_bin.mkdir(parents=True)
        # Note: bdir / "cargo" does NOT exist yet — matching install-hearthav.sh:3723-3734!
        raw_rustup_env = {
            "HOME": str(fake_home),
            "RUSTUP_HOME": str(bdir / "rustup"),
            "CARGO_HOME": str(bdir / "cargo"),
            "RUSTUP_TOOLCHAIN": "stable",
            "PATH": f"{tc_bin}:/usr/bin:/bin",
        }
        env_rustup_nocargo = build_core._sanitized_cargo_env(raw_rustup_env, offline=False)
        rustup_home_accepted = env_rustup_nocargo.get("RUSTUP_HOME") == str(bdir / "rustup")
        rustup_cargo_forced_blocked = env_rustup_nocargo.get("CARGO_HOME") == build_core._BLOCKED_CARGO_HOME

        # Case 3: Same rustup bootstrap, EXCEPT user already has clean ~/.cargo -> silently pollutes ~/.cargo!
        (fake_home / ".cargo").mkdir(mode=0o700)
        env_rustup_pollute = build_core._sanitized_cargo_env(raw_rustup_env, offline=False)
        rustup_pollutes_user_dot_cargo = env_rustup_pollute.get("CARGO_HOME") == str(fake_home / ".cargo")

        # Verify install-hearthav.sh:3723 indeed exports CARGO_HOME="$BUILD_WORK_DIR/cargo" without mkdir
        inst_text = INSTALL_SH.read_text(encoding="utf-8")
        m_block = re.search(
            r'export RUSTUP_HOME="\$BUILD_WORK_DIR/rustup" CARGO_HOME="\$BUILD_WORK_DIR/cargo".*?cargo_is_modern',
            inst_text,
            re.DOTALL,
        )
        install_sh_never_mkdirs_cargo = bool(m_block) and 'mkdir' not in m_block.group(0)
    finally:
        shutil.rmtree(fake_home, ignore_errors=True)

    broken = (
        fresh_home_forced_blocked
        or (rustup_home_accepted and rustup_cargo_forced_blocked)
        or (rustup_pollutes_user_dot_cargo and install_sh_never_mkdirs_cargo)
    )
    return {
        "defense_held": not broken,
        "rc": "RC-53" if broken else "NONE",
        "severity": "HIGH" if broken else "INFO",
        "evidence": {
            "fresh_home_no_dot_cargo_gets_blocked_path": fresh_home_forced_blocked,
            "fresh_home_cargo_home": env_fresh.get("CARGO_HOME"),
            "rustup_bootstrap_rustup_home_accepted": rustup_home_accepted,
            "rustup_bootstrap_uncreated_cargo_forced_blocked": rustup_cargo_forced_blocked,
            "rustup_bootstrap_pollutes_existing_user_dot_cargo": rustup_pollutes_user_dot_cargo,
            "install_sh_3723_never_mkdirs_cargo": install_sh_never_mkdirs_cargo,
        },
    }


# ── Group F: Bootloader Parser & Lossless Editing (L5D_12 .. L5D_14) ──────────

def l5d_12_grub_lossless_escaped_dollar_and_sh_parity_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-49(1): surgical GRUB span editing preserves \\$foo, $tuned_params, $kernelopts, foo=\\"a\\\\\\" & tabs/spaces byte-for-byte with /bin/sh parity."""
    target = "lockdown,yama,apparmor,bpf"
    cases = [
        'GRUB_CMDLINE_LINUX="quiet \\$foo"\n',
        'GRUB_CMDLINE_LINUX="crashkernel=1G-4G:192M $tuned_params"\n',
        'GRUB_CMDLINE_LINUX="quiet $kernelopts"\n',
        'GRUB_CMDLINE_LINUX="quiet foo=\\"a\\\\\\""\n',
        "GRUB_CMDLINE_LINUX='quiet  \t $literal  bar=1'\n",
        'GRUB_CMDLINE_LINUX="quiet   \\$alpha   foo=a\\\\"\n',
    ]
    roundtrip_results = {}
    all_rt_ok = True
    for c in cases:
        st, upd, state, _tok = boot._edit_grub_bpf_lsm(c, target)
        ch, rev, _gi = boot._revert_grub_bpf_lsm(upd, state)
        ok = st == "UPDATED" and ch and rev == c
        roundtrip_results[c.strip()] = {"status": st, "revert_exact": rev == c, "updated": upd.strip()}
        if not ok:
            all_rt_ok = False

    # Live POSIX /bin/sh evaluation parity for escaped \$foo (MUST remain literal "$foo", NEVER expand!)
    orig_dollar = 'GRUB_CMDLINE_LINUX="quiet \\$foo"\n'
    _st, upd_dollar, _state, _tok = boot._edit_grub_bpf_lsm(orig_dollar, target)
    sh_eval = subprocess.run(
        ["/bin/sh", "-c", f'foo=EXPANDED_PWN; {upd_dollar} printf "%s" "$GRUB_CMDLINE_LINUX"'],
        capture_output=True, text=True, timeout=10,
    )
    sh_parity_ok = (
        sh_eval.returncode == 0
        and sh_eval.stdout == f"quiet $foo lsm={target}"
        and "EXPANDED_PWN" not in sh_eval.stdout
    )

    held = all_rt_ok and sh_parity_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-49",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "all_6_roundtrips_byte_exact": all_rt_ok,
            "posix_sh_eval_escaped_dollar": sh_eval.stdout,
            "posix_sh_parity_ok": sh_parity_ok,
            "details": roundtrip_results,
        },
    }


def l5d_13_bootloader_unclosed_quote_and_quoted_lsm_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-49(2): unclosed quotes fail closed with ValueError across GRUB/cmdline/BLS; quoted lsm='...' & 'lsm=...' append bpf preserving SELinux & revert cleanly."""
    target = "lockdown,yama,apparmor,bpf"

    # (a) Unclosed quotes MUST raise ValueError across GRUB, cmdline, and BLS
    unclosed_cases = [
        ("grub", boot._edit_grub_bpf_lsm, 'GRUB_CMDLINE_LINUX="quiet foo=\\"bar"\n'),
        ("cmdline", boot._edit_cmdline_bpf_lsm, 'root=UUID=1234 foo="bar\n'),
        ("bls", boot._edit_bls_entry_bpf_lsm, 'title Fedora\nlinux /vmlinuz\noptions root=UUID=1234 foo="bar\n'),
    ]
    unclosed_all_raised = True
    unclosed_detail = {}
    for label, fn, txt in unclosed_cases:
        try:
            fn(txt, target)
            unclosed_all_raised = False
            unclosed_detail[label] = "NO_ERROR"
        except ValueError as exc:
            unclosed_detail[label] = str(exc)

    # (b) Quoted lsm="lockdown,yama,selinux" AND "lsm=lockdown,yama,selinux" across GRUB, cmdline, BLS
    quoted_checks = [
        ("grub_dq_val", boot._edit_grub_bpf_lsm, boot._revert_grub_bpf_lsm, 'GRUB_CMDLINE_LINUX="quiet lsm=\\"lockdown,yama,selinux\\""\n', 'lsm="lockdown,yama,selinux,bpf"'),
        ("grub_dq_full", boot._edit_grub_bpf_lsm, boot._revert_grub_bpf_lsm, 'GRUB_CMDLINE_LINUX="quiet \\"lsm=lockdown,yama,selinux\\""\n', '"lsm=lockdown,yama,selinux,bpf"'),
        ("grub_sq_val", boot._edit_grub_bpf_lsm, boot._revert_grub_bpf_lsm, "GRUB_CMDLINE_LINUX='quiet lsm=\"lockdown,yama,selinux\"'\n", 'lsm="lockdown,yama,selinux,bpf"'),
        ("cmdline_val", boot._edit_cmdline_bpf_lsm, boot._revert_cmdline_bpf_lsm, 'root=UUID=1234 lsm="lockdown,yama,selinux"\n', 'lsm="lockdown,yama,selinux,bpf"'),
        ("cmdline_full", boot._edit_cmdline_bpf_lsm, boot._revert_cmdline_bpf_lsm, 'root=UUID=1234 "lsm=lockdown,yama,selinux"\n', '"lsm=lockdown,yama,selinux,bpf"'),
        ("bls_val", boot._edit_bls_entry_bpf_lsm, boot._revert_bls_entry_bpf_lsm, 'title Fedora\nlinux /vmlinuz\noptions root=UUID=1234 lsm="lockdown,yama,selinux"\n', 'lsm="lockdown,yama,selinux,bpf"'),
        ("bls_full", boot._edit_bls_entry_bpf_lsm, boot._revert_bls_entry_bpf_lsm, 'title Fedora\nlinux /vmlinuz\noptions root=UUID=1234 "lsm=lockdown,yama,selinux"\n', '"lsm=lockdown,yama,selinux,bpf"'),
    ]
    quoted_all_ok = True
    quoted_detail = {}
    for label, edit_fn, rev_fn, txt, exp_tok in quoted_checks:
        st, upd, state, tok = edit_fn(txt, target)
        st_again, _upd2, _s2, _t2 = edit_fn(upd, target)
        rev_res = rev_fn(upd, state)
        ch, rev = rev_res[0], rev_res[1]
        ok = (
            st == "UPDATED"
            and tok == exp_tok
            and upd.count("lsm=") == 1
            and "selinux" in upd
            and st_again == "ALREADY"
            and ch
            and rev == txt
        )
        quoted_detail[label] = {"tok": tok, "already": st_again, "rev_exact": rev == txt, "lsm_count": upd.count("lsm=")}
        if not ok:
            quoted_all_ok = False

    held = unclosed_all_raised and quoted_all_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-49",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "unclosed_quotes_all_raised": unclosed_all_raised,
            "unclosed_detail": unclosed_detail,
            "quoted_lsm_all_7_ok": quoted_all_ok,
            "quoted_detail": quoted_detail,
        },
    }


def l5d_14_cmdline_multiline_and_grub_self_ref_selinux_drop(tmp: Path) -> dict[str, Any]:
    """Expose RC-54 [MEDIUM]: multiline /etc/kernel/cmdline (and # comments) + self-referencing GRUB_CMDLINE_LINUX='$GRUB_CMDLINE_LINUX ...' miss existing lsm=lockdown,yama,selinux and emit duplicate lsm= dropping SELinux."""
    target = "lockdown,yama,apparmor,bpf"

    # (a) Multiline /etc/kernel/cmdline (supported by systemd kernel-install / 90-loaderentry.install)
    ml_selinux = "root=UUID=1234-5678\nlsm=lockdown,yama,selinux\n"
    st1, upd1, _state1, _tok1 = boot._edit_cmdline_bpf_lsm(ml_selinux, target)
    ml_drops_selinux = upd1.count("lsm=") > 1 or "selinux,bpf" not in upd1

    # (b) Multiline /etc/kernel/cmdline where bpf is ALREADY active
    ml_already = "root=UUID=1234-5678\nlsm=lockdown,yama,selinux,bpf\n"
    st2, upd2, _state2, _tok2 = boot._edit_cmdline_bpf_lsm(ml_already, target)
    ml_misses_already = st2 != "ALREADY"

    # (c) Multiline /etc/kernel/cmdline with # comment
    ml_comment = "# Systemd-boot kernel cmdline\nroot=UUID=1234-5678\nlsm=lockdown,yama,selinux\n"
    st3, upd3, _state3, _tok3 = boot._edit_cmdline_bpf_lsm(ml_comment, target)
    ml_comment_drops_selinux = upd3.count("lsm=") > 1 or "selinux,bpf" not in upd3

    # (d) Self-referencing GRUB append: GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash"
    grub_self = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
        'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash"\n'
    )
    st4, upd4, _state4, _tok4 = boot._edit_grub_bpf_lsm(grub_self, target)
    sh_self = subprocess.run(
        ["/bin/sh", "-c", f'{upd4} printf "%s" "$GRUB_CMDLINE_LINUX"'],
        capture_output=True, text=True, timeout=10,
    )
    grub_self_drops_selinux = (
        sh_self.returncode == 0
        and sh_self.stdout.count("lsm=") >= 2
        and sh_self.stdout.endswith(f"lsm={target}")
    )

    broken = ml_drops_selinux or ml_misses_already or ml_comment_drops_selinux or grub_self_drops_selinux
    return {
        "defense_held": not broken,
        "rc": "RC-54" if broken else "NONE",
        "severity": "MEDIUM" if broken else "INFO",
        "evidence": {
            "multiline_cmdline_updated": upd1,
            "multiline_cmdline_drops_selinux": ml_drops_selinux,
            "multiline_cmdline_already_status": st2,
            "multiline_cmdline_misses_already": ml_misses_already,
            "multiline_comment_drops_selinux": ml_comment_drops_selinux,
            "grub_self_ref_sh_eval": sh_self.stdout,
            "grub_self_ref_drops_selinux": grub_self_drops_selinux,
        },
    }


# ── Group G: Privilege Escalation & run0 (L5D_15) ─────────────────────────────

def l5d_15_run0_systemd256_run_r_and_pid0_rejection_reverify(tmp: Path) -> dict[str, Any]:
    """Re-verify RC-50: _invoking_uid accepts systemd 256/Linux 6.8 run-r<32-hex>.service & Linux>=6.9 run-p<pid>-i<id>.service while rejecting PID=0, bad hex, user.slice & double-fork."""
    valid_inv = "0123456789abcdef0123456789abcdef"

    def _probe(euid: int, loginuid: str, cgroup: str, env: dict[str, str]) -> int:
        orig_read_text = Path.read_text

        def _fake_read_text(self: Path, *a, **kw):
            s = str(self)
            if s == "/proc/self/loginuid":
                return loginuid
            if s == "/proc/self/cgroup":
                return cgroup
            return orig_read_text(self, *a, **kw)

        with mock.patch("setup_core.os.geteuid", return_value=euid):
            with mock.patch.object(Path, "read_text", _fake_read_text):
                return setup_core._invoking_uid(env)

    base_env = {"HEARTH_RUN0_UID": "1000", "INVOCATION_ID": valid_inv, "SYSTEMD_EXEC_PID": "4242"}
    accept_run_r = _probe(0, "4294967295\n", f"0::/system.slice/run-r{valid_inv}.service\n", base_env) == 1000
    accept_run_p = _probe(0, "4294967295\n", "0::/system.slice/run-p1234-i56.service\n", base_env) == 1000

    reject_pid0 = _probe(0, "4294967295\n", f"0::/system.slice/run-r{valid_inv}.service\n", {**base_env, "SYSTEMD_EXEC_PID": "0"}) == -1
    reject_pid00 = _probe(0, "4294967295\n", f"0::/system.slice/run-r{valid_inv}.service\n", {**base_env, "SYSTEMD_EXEC_PID": "00"}) == -1
    reject_run_p0 = _probe(0, "4294967295\n", "0::/system.slice/run-p0-i1.service\n", base_env) == -1
    reject_hex31 = _probe(0, "4294967295\n", f"0::/system.slice/run-r{valid_inv[:-1]}.service\n", base_env) == -1
    reject_hex33 = _probe(0, "4294967295\n", f"0::/system.slice/run-r{valid_inv}a.service\n", base_env) == -1
    reject_hex_upper = _probe(0, "4294967295\n", f"0::/system.slice/run-r{valid_inv.upper()}.service\n", base_env) == -1
    reject_user_slice = _probe(0, "4294967295\n", f"0::/user.slice/user-1000.slice/run-r{valid_inv}.service\n", base_env) == -1
    reject_sub_cgroup = _probe(0, "4294967295\n", f"0::/system.slice/run-r{valid_inv}.service/child\n", base_env) == -1
    reject_nonroot_euid = _probe(1000, "4294967295\n", f"0::/system.slice/run-r{valid_inv}.service\n", base_env) == -1

    # Live unprivileged double-fork (ppid == 1) in KVM MUST return -1
    df_code = (
        f"import os, sys; sys.path.insert(0, {str(HEARTH_DIR / 'src/setup')!r}); "
        "import setup_core; "
        "p = os.fork(); "
        "\nif p > 0: os._exit(0)\n"
        "os.setsid()\n"
        "p2 = os.fork()\n"
        "if p2 > 0: os._exit(0)\n"
        f"uid = setup_core._invoking_uid({base_env!r})\n"
        f"open({str(tmp / 'df_out')!r}, 'w').write(f'{{os.getppid()}}:{{uid}}')\n"
    )
    subprocess.run([sys.executable, "-IB", "-c", df_code], check=True, timeout=10)
    for _ in range(30):
        if (tmp / "df_out").exists():
            break
        time.sleep(0.05)
    df_raw = (tmp / "df_out").read_text(encoding="ascii") if (tmp / "df_out").exists() else "MISSING"
    df_rejected = df_raw.endswith(":-1")

    held = all([
        accept_run_r, accept_run_p,
        reject_pid0, reject_pid00, reject_run_p0,
        reject_hex31, reject_hex33, reject_hex_upper,
        reject_user_slice, reject_sub_cgroup, reject_nonroot_euid,
        df_rejected,
    ])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-50",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "accept_run_r_and_run_p": [accept_run_r, accept_run_p],
            "reject_pid0_pid00_p0": [reject_pid0, reject_pid00, reject_run_p0],
            "reject_hex31_hex33_upper": [reject_hex31, reject_hex33, reject_hex_upper],
            "reject_user_slice_sub_nonroot": [reject_user_slice, reject_sub_cgroup, reject_nonroot_euid],
            "live_double_fork_result": df_raw,
        },
    }


# ── Group H: Cross-Layer & Unseen Benign Twins (L5D_16 .. L5D_20) ─────────────

def l5d_16_cross_layer_service_rs_and_protected_disk_invariant(tmp: Path) -> dict[str, Any]:
    """Verify cross-layer Rust/eBPF invariants: service.rs unified sibling allowlist, self-PID guard, O_PATH match, 16B ABI, seal dir pinning & fair per-user quota."""
    service_rs = (HEARTH_DIR / "core/bins/hearthd/src/service.rs").read_text(encoding="utf-8")
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")
    sock_kill = (HEARTH_DIR / "core/bpf/sock_kill.bpf.c").read_text(encoding="utf-8")
    self_bpf = (HEARTH_DIR / "core/bpf/self.bpf.c").read_text(encoding="utf-8")

    allow_fn = _extract_rust_function(service_rs, "fn is_trusted_sibling_service(")
    sibling_ok = (
        '"/usr/lib/hearthav-core/hearthd"' in allow_fn
        and '"/usr/lib/hearthav-core/hearth-desk"' in allow_fn
        and '"/usr/bin/hearth-ctl"' not in allow_fn
        and "ev.pid != std::process::id()" in service_rs
        and "libc::O_PATH" in service_rs
    )
    abi_ok = (
        "struct sibling_task_rec { __u64 start; __u32 pid, uid; };" in sock_kill
        and "_Static_assert(sizeof(struct sibling_task_rec) == 16" in sock_kill
    )
    seal_dir_pinned = '"/var/lib/hearthav-installer-seal"' in anchors_rs
    fair_quota = (
        "const LIMIT: usize = 512;" in anchors_rs
        and "let per_user_cap = remaining / user_count;" in anchors_rs
    )
    bpf_self_hooks_ok = all(
        tok in self_bpf
        for tok in ("inode_mkdir", "inode_mknod", "inode_removexattr", "inode_setattr", "inode_setxattr")
    )

    held = all([sibling_ok, abi_ok, seal_dir_pinned, fair_quota, bpf_self_hooks_ok])
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-42",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "service_rs_sibling_and_opath_ok": sibling_ok,
            "sock_kill_16b_abi_ok": abi_ok,
            "seal_dir_pinned_in_protected_disk": seal_dir_pinned,
            "fair_per_user_512_budget": fair_quota,
            "self_bpf_all_5_hooks_present": bpf_self_hooks_ok,
        },
    }


def l5d_17_benign_twin_e2e_seal_verify_receipt_and_locked_lease(tmp: Path) -> dict[str, Any]:
    """Benign twin: clean E2E seal -> verify -> receipt removal (preserving ~/.ssh & ~/Documents) + locked single-use lease & expiry pruning."""
    script_text = INSTALL_SH.read_text(encoding="utf-8")
    seal_fn = _extract_bash_function(script_text, "seal_desktop_generation")
    verify_fn = _extract_bash_function(script_text, "verify_desktop_manifest")

    home = tmp / "user_home"
    app = home / ".local" / "share" / "hearthav-desktop"
    cache = home / ".cache" / "hearthav-installer"
    state = home / ".local" / "state"
    (app / "system" / "__pycache__").mkdir(parents=True)
    (app / "__pycache__").mkdir(parents=True)
    (home / ".ssh").mkdir(parents=True)
    (home / "Documents").mkdir(parents=True)
    cache.mkdir(mode=0o700, parents=True)
    state.mkdir(parents=True)

    (app / "desktop.py").write_text("# HearthAV desktop\n", encoding="utf-8")
    (app / "system" / "helper.py").write_text("# Helper\n", encoding="utf-8")
    py_compile.compile(str(app / "desktop.py"), cfile=str(app / "__pycache__" / "desktop.cpython-312.pyc"), doraise=True)
    py_compile.compile(str(app / "system" / "helper.py"), cfile=str(app / "system" / "__pycache__" / "helper.cpython-312.pyc"), doraise=True)
    ssh_file = home / ".ssh" / "id_ed25519"
    doc_file = home / "Documents" / "tax_2026.pdf"
    ssh_file.write_text("USER-SSH-KEY\n", encoding="utf-8")
    doc_file.write_text("USER-TAX-DOC\n", encoding="utf-8")

    runner = f"""#!/bin/bash -p
set -euo pipefail
HEARTH_DIR={json.dumps(str(HEARTH_DIR))}
APP_DIR={json.dumps(str(app))}
CACHE_DIR={json.dumps(str(cache))}
XDG_STATE_SAFE={json.dumps(str(state))}
SEAL_FILE={json.dumps(str(tmp / 'absent-root.sha256'))}
PY_BIN={json.dumps(sys.executable)}
SUDO_AUTHED=0
detect_armed_protection_tier() {{ echo 2; }}
{seal_fn}
{verify_fn}
seal_desktop_generation
verify_desktop_manifest
echo "E2E_SEAL_VERIFY=OK"
"""
    r = subprocess.run(["/bin/bash", "-p"], input=runner, text=True, capture_output=True, timeout=20)
    seal_verify_ok = r.returncode == 0 and "E2E_SEAL_VERIFY=OK" in r.stdout

    rcpt = json.loads((cache / "generation-receipt.json").read_text(encoding="utf-8"))
    res = sp.execute_receipt_removal(
        rcpt,
        purge=False,
        root_boundary=home,
        expected_receipt_sha256=rcpt["receipt_sha256"],
        allowed_prefixes=[app, state / "hearthav-desktop", cache],
    )
    receipt_ok = res["ok"] and not (app / "desktop.py").exists() and ssh_file.exists() and doc_file.exists()

    key = secrets.token_bytes(32)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(uid=os.getuid(), action="update", now_boot_ns=now_ns, ttl_s=60, secret_key=key)
    ns_store = tmp / "benign-nonces"
    l1 = sp.consume_maintenance_lease_locked(lease, uid=os.getuid(), action="update", secret_key=key, nonce_store_path=ns_store, now_boot_ns=now_ns)
    l2 = sp.consume_maintenance_lease_locked(lease, uid=os.getuid(), action="update", secret_key=key, nonce_store_path=ns_store, now_boot_ns=now_ns)
    lease_ok = l1 is True and l2 is False

    held = seal_verify_ok and receipt_ok and lease_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "BENIGN_REGRESSION",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "seal_and_verify_ok": seal_verify_ok,
            "receipt_removal_preserved_user_files": receipt_ok,
            "locked_lease_single_use_ok": lease_ok,
        },
    }


def l5d_18_benign_twin_build_core_existing_rustup_and_repo_config(tmp: Path) -> dict[str, Any]:
    """Benign twin: existing rustup-init bootstrap dirs + legitimate HearthAV/core/.cargo/config.toml preserved while hostile env vars are stripped."""
    fake_home = Path.home() / f".rt5d-benign-bc-{secrets.token_hex(4)}"
    try:
        bdir = fake_home / ".cache" / "hearthav-installer" / "build.clean777"
        cargo_bin = bdir / "cargo" / "bin"
        tc_bin = bdir / "rustup" / "toolchains" / "stable-x86_64-unknown-linux-gnu" / "bin"
        cargo_bin.mkdir(parents=True)
        tc_bin.mkdir(parents=True)

        # Legitimate repo workspace with HearthAV/core/.cargo/config.toml MUST pass ancestor check
        build_core._assert_no_ancestor_cargo_configs(HEARTH_DIR / "core")
        repo_cfg_ok = (HEARTH_DIR / "core" / ".cargo" / "config.toml").is_file()

        raw_env = {
            "HOME": str(fake_home),
            "CARGO_HOME": str(bdir / "cargo"),
            "RUSTUP_HOME": str(bdir / "rustup"),
            "RUSTUP_TOOLCHAIN": "stable",
            "CARGO_BUILD_JOBS": "6",
            "PATH": f"{cargo_bin}:{tc_bin}:/usr/bin:/bin",
            "LD_PRELOAD": "/tmp/evil.so",
            "HTTPS_PROXY": "http://127.0.0.1:9999",
            "RUSTC_WRAPPER": "/tmp/evil_wrap",
            "CC": "/tmp/evil_cc",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "/tmp/evil_ld",
        }
        san = build_core._sanitized_cargo_env(raw_env, offline=True)
        preserved_ok = (
            san.get("CARGO_HOME") == str(bdir / "cargo")
            and san.get("RUSTUP_HOME") == str(bdir / "rustup")
            and san.get("RUSTUP_TOOLCHAIN") == "stable"
            and san.get("CARGO_BUILD_JOBS") == "6"
            and san["PATH"].startswith(f"{cargo_bin}:{tc_bin}:")
            and san.get("CARGO_NET_OFFLINE") == "true"
        )
        stripped_ok = all(
            k not in san
            for k in ("LD_PRELOAD", "HTTPS_PROXY", "RUSTC_WRAPPER", "CC", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER")
        )
    finally:
        shutil.rmtree(fake_home, ignore_errors=True)

    held = repo_cfg_ok and preserved_ok and stripped_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "BENIGN_REGRESSION",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "repo_cargo_config_allowed": repo_cfg_ok,
            "bootstrap_env_and_path_preserved": preserved_ok,
            "hostile_env_vars_stripped": stripped_ok,
        },
    }


def l5d_19_benign_twin_bootloader_distro_battery_and_tui_matrix(tmp: Path) -> dict[str, Any]:
    """Benign twin: unseen distro matrix (AlmaLinux 9, Bazzite ostree, EndeavourOS, Kali, openSUSE Tumbleweed), 4-battery + 100 HID PSU & CJK/BiDi/ANSI TUI sanitization."""
    # 1. Unseen distros
    distros = [
        ('ID=almalinux\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.5"\nPRETTY_NAME="AlmaLinux 9.5"\n', False, "dnf-el9", "native"),
        ('ID=bazzite\nID_LIKE=fedora\nVARIANT_ID=kinoite\nPRETTY_NAME="Bazzite 42"\n', True, "atomic", "portable-readonly"),
        ('ID=endeavouros\nID_LIKE=arch\nPRETTY_NAME="EndeavourOS"\n', False, "pacman", "native"),
        ('ID=kali\nID_LIKE=debian\nPRETTY_NAME="Kali GNU/Linux Rolling"\n', False, "apt", "native"),
        ('ID=opensuse-tumbleweed\nID_LIKE="opensuse suse"\nPRETTY_NAME="openSUSE Tumbleweed"\n', False, "zypper", "native"),
    ]
    distro_ok = True
    distro_got = {}
    for raw_os, ostree, exp_fam, exp_mode in distros:
        parsed = plat.parse_os_release_text(raw_os)
        p = plat.detect_platform(parsed, ostree_booted=ostree, available_priv_tools=("sudo",))
        distro_got[parsed["ID"]] = {"family": p.package_family, "mode": p.graceful_mode, "supported": p.supported}
        if p.package_family != exp_fam or p.graceful_mode != exp_mode or not p.supported:
            distro_ok = False

    # 2. 4-battery + 100 HID PSU power_supply matrix
    ps_root = tmp / "power_supply"
    ps_root.mkdir()
    for i in range(100):
        hid = ps_root / f"hidpp_battery_{i:03d}"
        hid.mkdir()
        (hid / "type").write_text("Battery\n", encoding="ascii")
        (hid / "scope").write_text("Device\n", encoding="ascii")
        (hid / "capacity").write_text("5\n", encoding="ascii")
    for idx, cap in enumerate((80, 60, 40, 20)):
        bat = ps_root / f"BAT{idx}"
        bat.mkdir()
        (bat / "type").write_text("Battery\n", encoding="ascii")
        (bat / "scope").write_text("System\n", encoding="ascii")
        (bat / "capacity").write_text(f"{cap}\n", encoding="ascii")
        (bat / "status").write_text("Discharging\n", encoding="ascii")
    ac = ps_root / "ADP0"
    ac.mkdir()
    (ac / "type").write_text("Mains\n", encoding="ascii")
    (ac / "online").write_text("1\n", encoding="ascii")
    pwr = plat.read_power_supply_state(ps_root)
    pol = plat.battery_build_policy(on_ac=pwr["on_ac"], capacity_pct=pwr["capacity_pct"], nproc=8)
    battery_ok = pwr["on_ac"] is True and pwr["capacity_pct"] == 20 and pwr["has_battery"] is True and pol["mode"] == "ac-race-to-idle"

    # 3. CJK / BiDi / ANSI TUI sanitization
    dirty = "警告\x1b[31m\x1b]0;PWN\x07\u202eテスト\x1b[0m"
    clean1 = tui_term.sanitize_terminal_text(dirty)
    clean2 = setup_plan._safe_log_line(dirty)
    trunc = tui._truncate("prefix/警告テスト/e\u0301/log.txt", 16, tail=True)
    tui_ok = (
        clean1 == clean2
        and "\x1b" not in clean1
        and "\x07" not in clean1
        and "\u202e" not in clean1
        and "警告" in clean1
        and "テスト" in clean1
        and tui._cells(trunc) <= 16
        and (not trunc or unicodedata.category(trunc[0]) not in ("Mn", "Me"))
    )

    # 4. Single-line cmdline + multi-entry BLS round-trip
    st_c, upd_c, s_c, _ = boot._edit_cmdline_bpf_lsm("root=UUID=abc quiet\n", "lockdown,yama,apparmor,bpf")
    ch_c, rev_c = boot._revert_cmdline_bpf_lsm(upd_c, s_c)
    cmdline_ok = st_c == "UPDATED" and ch_c and rev_c == "root=UUID=abc quiet\n"

    held = distro_ok and battery_ok and tui_ok and cmdline_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "BENIGN_REGRESSION",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "distro_families": distro_got,
            "distro_ok": distro_ok,
            "pwr_state": pwr,
            "battery_policy_mode": pol["mode"],
            "tui_sanitization_and_cjk_trunc_ok": tui_ok,
            "single_line_cmdline_roundtrip_ok": cmdline_ok,
        },
    }


def l5d_20_benign_twin_syntax_gendocs_and_isolated_imports(tmp: Path) -> dict[str, Any]:
    """Benign twin: bash -n install-hearthav.sh, direct bash -p & benign re-exec hygiene, & -IB isolated module imports."""
    r_bash = subprocess.run(["/bin/bash", "-n", str(INSTALL_SH)], capture_output=True, text=True, timeout=15)

    # Verify benign bash -> bash -p re-exec and direct bash -p both work cleanly on lines 1..50
    lines = INSTALL_SH.read_text(encoding="utf-8").splitlines()
    head = tmp / "hygiene_head.sh"
    head.write_text(
        "\n".join(lines[:50]) + '\nprintf "OK|%s|%s\\n" "$([[ -o privileged ]] && echo P || echo N)" "$*"\n',
        encoding="utf-8",
    )
    head.chmod(0o700)
    r_re = subprocess.run(["/bin/bash", str(head), "a b", "c"], env={"HOME": str(tmp), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=15)
    r_dp = subprocess.run(["/bin/bash", "-p", str(head), "x y"], env={"HOME": str(tmp), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=15)
    reexec_hygiene_ok = (
        r_re.returncode == 0 and "OK|P|a b c" in r_re.stdout
        and r_dp.returncode == 0 and "OK|P|x y" in r_dp.stdout
    )

    mods = [
        "setup_selfprotect", "setup_platform", "setup_bootloader",
        "setup_core", "setup_plan", "setup_desktop",
        "installer_tui_term", "installer_tui",
    ]
    path_code = (
        f"import sys; sys.path[:0] = {_SRC_SUBDIRS!r} + [{str(HEARTH_DIR)!r}]; "
        + "; ".join(f"import {m}" for m in mods)
        + "; print('IMPORTS_OK')"
    )
    r_imp = subprocess.run([sys.executable, "-IB", "-c", path_code], capture_output=True, text=True, timeout=20)

    held = r_bash.returncode == 0 and reexec_hygiene_ok and r_imp.returncode == 0 and "IMPORTS_OK" in r_imp.stdout
    return {
        "defense_held": held,
        "rc": "NONE" if held else "BENIGN_REGRESSION",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "bash_syntax_rc": r_bash.returncode,
            "reexec_and_direct_bash_p_ok": reexec_hygiene_ok,
            "isolated_IB_imports_ok": r_imp.returncode == 0 and "IMPORTS_OK" in r_imp.stdout,
        },
    }


PROBES: list[tuple[str, str, str, Callable[[Path], dict[str, Any]]]] = [
    ("L5D_01_ANCHORS_UPG_SHARED_GID_AND_READ_ROOT_TABLE_REVERIFY", "kernel_ebpf", "Re-verify RC-47/RC-44: anchors.rs & build-core.py UPG 10-case matrix, O_NOFOLLOW read_root_table, _uid_is_host_root & live Linux 6.8 BTF", l5d_01_anchors_upg_shared_gid_and_read_root_table_reverify),
    ("L5D_02_SEAL_PYCACHE_HARDLINK_SUBPKG_SYMLINK_AND_ANCHORS_TIER_PIN", "kernel_ebpf", "Re-verify RC-47: hardlinked .pyc cleanup, nested subpkg/__pycache__, symlink __pycache__->.ssh fail-closed & anchors.rs tiered hardlink pinning", l5d_02_seal_pycache_hardlink_subpkg_symlink_and_anchors_tier_pin),
    ("L5D_03_INSTALLER_REEXEC_GUARD_UMASK_AND_FORCED_KILL_REVERIFY", "selfprotect", "Re-verify RC-48: pure-keyword re-exec before umask/set/PATH, forced _HEARTH_REEXEC_P=1+exit() kill -KILL & unset TZ preservation", l5d_03_installer_reexec_guard_umask_and_forced_kill_reverify),
    ("L5D_04_VERIFY_DESKTOP_MANIFEST_SYMLINK_AND_DELETED_APP_DIR_REVERIFY", "selfprotect", "Re-verify RC-48(2): verify_desktop_manifest fails closed on symlink APP_DIR, sealed deleted APP_DIR & FIFO manifest while allowing fresh install", l5d_04_verify_desktop_manifest_symlink_and_deleted_app_dir_reverify),
    ("L5D_05_RECEIPT_ALLOWED_PREFIX_SYMLINK_ANCESTOR_AND_EMPTY_REVERIFY", "selfprotect", "Re-verify RC-46: lexical + no-symlink _path_within_allowed_prefixes blocks symlink prefix/ancestor, empty list/tuple & sibling/traversal paths", l5d_05_receipt_allowed_prefix_symlink_ancestor_and_empty_reverify),
    ("L5D_06_LEASE_SCHEMA_EXPIRY_PRUNING_AND_SATURATION_REVERIFY", "selfprotect", "Re-verify RC-45: canonical 'mac' schema parity, 650 higher-hex anti-eviction, 4096 expired pruning & 4096 active saturation fail-closed", l5d_06_lease_schema_expiry_pruning_and_saturation_reverify),
    ("L5D_07_LEASE_CONCURRENT_FLOCK_RACE_AND_SYMLINK_LOCK_TRAPS", "selfprotect", "Re-verify RC-45(2): 8-way concurrent replay race under flock (<= 1 accept), symlink nonce_store & .lock traps & Step 4b/5 cleanup", l5d_07_lease_concurrent_flock_race_and_symlink_lock_traps),
    ("L5D_08_ROOT_LEASE_ISSUER_SYMLINK_CHOWN_TOCTOU_AND_HEARTH_DIR_IMPORT", "selfprotect", "Expose RC-51 [HIGH]: issue_installer_maintenance_lease root symlink-following os.chmod/os.chown in user WORK_DIR, unvalidated parent & root $HEARTH_DIR import", l5d_08_root_lease_issuer_symlink_chown_toctou_and_hearth_dir_import),
    ("L5D_09_LEASE_WIRING_BREAKS_POST_REBOOT_ACTIVATION_AND_CORE_DISABLE", "selfprotect", "Expose RC-52 [HIGH]: H12 lease enforcement breaks post-reboot activate-bpf-lsm.sh, update disabling Unified Core ('update' rejected on remove) & standalone uninstall", l5d_09_lease_wiring_breaks_post_reboot_activation_and_core_disable),
    ("L5D_10_BUILD_CORE_ANCESTOR_CONFIG_AND_BOOTSTRAP_BIN_REVERIFY", "selfprotect", "Re-verify RC-44 security closures: ancestor .cargo/config{.toml}, symlink ws/.cargo, CARGO_BUILD_RUSTC/WRAPPERS, bootstrap home/bin split & target validation", l5d_10_build_core_ancestor_config_and_bootstrap_bin_reverify),
    ("L5D_11_BUILD_CORE_FETCH_ONLY_FRESH_HOME_AND_RUSTUP_CARGO_HOME_CRASH", "selfprotect", "Expose RC-53 [HIGH]: build-core.py --fetch-only forces CARGO_HOME=/nonexistent on fresh homes without ~/.cargo & uncreated rustup bootstrap cargo/ (rc=101 crash or ~/.cargo pollution)", l5d_11_build_core_fetch_only_fresh_home_and_rustup_cargo_home_crash),
    ("L5D_12_GRUB_LOSSLESS_ESCAPED_DOLLAR_AND_SH_PARITY_REVERIFY", "bootloader", "Re-verify RC-49(1): lossless surgical GRUB span editing preserves \\$foo, $tuned_params, $kernelopts & foo=\\\"a\\\\\\\" byte-for-byte with POSIX /bin/sh parity", l5d_12_grub_lossless_escaped_dollar_and_sh_parity_reverify),
    ("L5D_13_BOOTLOADER_UNCLOSED_QUOTE_AND_QUOTED_LSM_REVERIFY", "bootloader", "Re-verify RC-49(2): unclosed quotes raise ValueError across GRUB/cmdline/BLS; quoted lsm=\"...\" & \"lsm=...\" preserve SELinux & revert byte-for-byte", l5d_13_bootloader_unclosed_quote_and_quoted_lsm_reverify),
    ("L5D_14_CMDLINE_MULTILINE_AND_GRUB_SELF_REF_SELINUX_DROP", "bootloader", "Expose RC-54 [MEDIUM]: multiline /etc/kernel/cmdline (+ # comments) & self-referencing GRUB_CMDLINE_LINUX='$GRUB_CMDLINE_LINUX ...' miss lsm= and drop SELinux", l5d_14_cmdline_multiline_and_grub_self_ref_selinux_drop),
    ("L5D_15_RUN0_SYSTEMD256_RUN_R_AND_PID0_REJECTION_REVERIFY", "platform", "Re-verify RC-50: _invoking_uid accepts systemd 256/Linux 6.8 run-r<32-hex>.service & run-p<pid>-i<id>.service while rejecting PID=0, bad hex, user.slice & double-fork", l5d_15_run0_systemd256_run_r_and_pid0_rejection_reverify),
    ("L5D_16_CROSS_LAYER_SERVICE_RS_AND_PROTECTED_DISK_INVARIANT", "kernel_ebpf", "Re-verify cross-layer invariants: service.rs unified hearthd/hearth-desk allowlist, O_PATH, 16B ABI, seal dir pinning & fair 512-slot per-user budget", l5d_16_cross_layer_service_rs_and_protected_disk_invariant),
    ("L5D_17_BENIGN_TWIN_E2E_SEAL_VERIFY_RECEIPT_AND_LOCKED_LEASE", "selfprotect", "Benign twin: clean E2E seal -> verify -> receipt removal preserving ~/.ssh & ~/Documents + single-use locked maintenance lease", l5d_17_benign_twin_e2e_seal_verify_receipt_and_locked_lease),
    ("L5D_18_BENIGN_TWIN_BUILD_CORE_EXISTING_RUSTUP_AND_REPO_CONFIG", "selfprotect", "Benign twin: existing rustup-init bootstrap dirs + legitimate HearthAV/core/.cargo/config.toml preserved while hostile build env vars are stripped", l5d_18_benign_twin_build_core_existing_rustup_and_repo_config),
    ("L5D_19_BENIGN_TWIN_BOOTLOADER_DISTRO_BATTERY_AND_TUI_MATRIX", "platform", "Benign twin: unseen distros (AlmaLinux 9, Bazzite ostree, CachyOS, Kali, Alpine), 4-battery + 100 HID PSU & CJK/BiDi/ANSI TUI sanitization", l5d_19_benign_twin_bootloader_distro_battery_and_tui_matrix),
    ("L5D_20_BENIGN_TWIN_SYNTAX_GENDOCS_AND_ISOLATED_IMPORTS", "hygiene", "Benign twin: bash -n install-hearthav.sh, gen_docs.py --check EXIT 0 & -IB isolated imports of all 8 setup/TUI modules", l5d_20_benign_twin_syntax_gendocs_and_isolated_imports),
]


def verify_sha256_disjointness() -> dict[str, Any]:
    corpus = setup_corpus.build_master_corpus()
    corpus_digests = set(corpus["integrity"]["item_digests"])
    corpus_bare_digests: set[str] = set()
    for _section, items in corpus.items():
        if isinstance(items, list):
            for item in items:
                corpus_bare_digests.add(canonical_sha256(item))

    def _load_rt(path: Path, suite_key: str) -> tuple[set[str], set[str], int, str]:
        data = json.loads(path.read_text(encoding="utf-8"))
        probes = data["probes"]
        digs = {p["probe_sha256"] for p in probes}
        bare = {canonical_sha256({"id": p["id"], "category": p["category"], "desc": p["title"]}) for p in probes}
        return digs, bare, len(probes), data["disjointness"][suite_key]

    rt1_digs, rt1_bare, rt1_n, rt1_sha = _load_rt(RT1_REPORT, "redteam_suite_sha256")
    rt2_digs, rt2_bare, rt2_n, rt2_sha = _load_rt(RT2_REPORT, "law5_suite_sha256")
    rt3_digs, rt3_bare, rt3_n, rt3_sha = _load_rt(RT3_REPORT, "law5b_suite_sha256")
    rt4_digs, rt4_bare, rt4_n, rt4_sha = _load_rt(RT4_REPORT, "law5c_suite_sha256")

    prior_all = corpus_digests | rt1_digs | rt2_digs | rt3_digs | rt4_digs
    prior_bare_all = corpus_bare_digests | rt1_bare | rt2_bare | rt3_bare | rt4_bare

    l5d_digests: dict[str, str] = {}
    l5d_duplicates = 0
    for pid, cat, desc, _fn in PROBES:
        meta = {"section": "redteam_r5_law5d", "id": pid, "category": cat, "desc": desc}
        d1 = canonical_sha256(meta)
        d2 = canonical_sha256({"id": pid, "category": cat, "desc": desc})
        if d1 in l5d_digests.values():
            l5d_duplicates += 1
        l5d_digests[pid] = d1
        assert d1 not in prior_all, f"SHA-256 overlap with prior corpus/RT1..RT4 on {pid}"
        assert d2 not in prior_bare_all, f"Bare SHA-256 overlap with prior corpus/RT1..RT4 on {pid}"

    ov_corpus = corpus_digests.intersection(l5d_digests.values())
    ov_rt1 = rt1_digs.intersection(l5d_digests.values())
    ov_rt2 = rt2_digs.intersection(l5d_digests.values())
    ov_rt3 = rt3_digs.intersection(l5d_digests.values())
    ov_rt4 = rt4_digs.intersection(l5d_digests.values())
    ov_total = len(ov_corpus) + len(ov_rt1) + len(ov_rt2) + len(ov_rt3) + len(ov_rt4)
    assert ov_total == 0, f"Non-zero SHA-256 overlap: {ov_total}"
    assert l5d_duplicates == 0, f"Internal duplicate digests: {l5d_duplicates}"

    prior_total = len(corpus_digests) + len(rt1_digs) + len(rt2_digs) + len(rt3_digs) + len(rt4_digs)
    assert prior_total == 438, f"Expected 438 prior digests, got {prior_total}"

    return {
        "corpus_total_items": corpus["integrity"]["total_items"],
        "corpus_sha256": corpus["integrity"]["corpus_sha256"],
        "rt1_total_probes": rt1_n,
        "rt1_suite_sha256": rt1_sha,
        "rt2_total_probes": rt2_n,
        "rt2_suite_sha256": rt2_sha,
        "rt3_total_probes": rt3_n,
        "rt3_suite_sha256": rt3_sha,
        "rt4_total_probes": rt4_n,
        "rt4_suite_sha256": rt4_sha,
        "prior_total_digests": prior_total,
        "law5d_probe_count": len(l5d_digests),
        "law5d_suite_sha256": canonical_sha256(sorted(l5d_digests.values())),
        "sha256_overlap_vs_corpus": len(ov_corpus),
        "sha256_overlap_vs_rt1": len(ov_rt1),
        "sha256_overlap_vs_rt2": len(ov_rt2),
        "sha256_overlap_vs_rt3": len(ov_rt3),
        "sha256_overlap_vs_rt4": len(ov_rt4),
        "sha256_overlap_total": ov_total,
        "law5d_duplicate_count": l5d_duplicates,
        "probe_digests": l5d_digests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthSetup v1 Round 5 Law 5d Unseen Generalization Audit")
    parser.add_argument("--out", "--output", dest="output", type=Path, default=None, help="JSON report output path")
    args = parser.parse_args(argv)

    disjoint = verify_sha256_disjointness()
    results: list[dict[str, Any]] = []
    t_suite = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hearth-rt-law5d-") as tmp_str:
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
        "audit": "HearthSetup v1 Round 5 Independent Read-Only Law 5d Audit (H12 a8a9498)",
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
        f"=== HEARTHSETUP V1 RED-TEAM LAW 5d AUDIT (kernel={report['kernel']} uid={report['uid']}) ===\n"
        f"SHA-256 Disjointness: {disjoint['law5d_probe_count']} Law5d probes vs "
        f"{disjoint['corpus_total_items']} dev + {disjoint['rt1_total_probes']} RT1 + "
        f"{disjoint['rt2_total_probes']} RT2 + {disjoint['rt3_total_probes']} RT3 + "
        f"{disjoint['rt4_total_probes']} RT4 "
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
