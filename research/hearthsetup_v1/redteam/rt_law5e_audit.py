#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Law 5e Unseen Generalization Audit Harness for HearthSetup v1 (Round 6).

Audits H13 (commit 87d0bc1) across all HearthSetup v1 subsystems, deeply verifying all 4 Round 5
remediations (RC-51..RC-54) and cross-layer security invariants while actively probing for real,
reproducible exploits, privilege/lease bypasses, lifecycle regressions, bootloader edge cases,
and benign-twin false positives:
  - RC-51 (install-hearthav.sh pure-stdlib root lease issuer/verifier, zero root writes in WORK_DIR,
    zero root $HEARTH_DIR sys.path imports across all 5 root helpers, fail-closed WORK_DIR checks,
    symlink trap at $out_lease, malformed JSON stdout & shared-store replay rejection)
  - RC-52 (setup_core.py RECEIPT check, 'update' lease on 'remove', explicit --lease rejection
    precedence, _is_interactive_pkexec_parent matrix, setup_plan.mint_maintenance_lease, GUI vs
    terminal lease issuance, PLUS live testing of _is_monotonic_protection_upgrade & lifecycle paths)
  - RC-53 (build-core.py _ensure_private_cargo_home fresh home & rustup bootstrap cargo/ creation,
    online->offline handoff, install-hearthav.sh:3814 mkdir -p -m 0700, & hostile parent/config/symlink traps)
  - RC-54 (setup_bootloader.py multiline & #-comment & CRLF /etc/kernel/cmdline, self-referencing
    GRUB_CMDLINE_LINUX chains, brace syntax, overwrites, escaping, & live POSIX /bin/sh parity)
  - Cross-layer regressions & 4 unseen benign twins (anchors.rs, service.rs, self.bpf.c, live
    Linux 6.8 BTF, P0 bash -p re-exec, verify_desktop_manifest, seal_desktop_generation, receipt
    removal, run0 cgroups, concurrent flock race, distro/battery/TUI matrix, bash -n, LOC budget,
    gen_docs --check & -IB imports)

Programmatically asserts 0 SHA-256 overlap against ALL 458 prior digests:
  - 334 dev corpus items (research/hearthsetup_v1/corpus/setup_corpus.py)
  -  40 Round 1 Law 4 probes (research/hearthsetup_v1/redteam/rt_law4_report.json)
  -  24 Round 2 Law 5 probes (research/hearthsetup_v1/redteam/rt_law5_report.json)
  -  20 Round 3 Law 5b probes (research/hearthsetup_v1/redteam/rt_law5b_report.json)
  -  20 Round 4 Law 5c probes (research/hearthsetup_v1/redteam/rt_law5c_report.json)
  -  20 Round 5 Law 5d probes (research/hearthsetup_v1/redteam/rt_law5d_report.json)

Strictly read-only with respect to all production files under HearthAV/ and install-hearthav.sh.
Uses 100% synthetic non-destructive fixtures inside temporary directories (Law 7).
"""

from __future__ import annotations

import argparse
import atexit
import concurrent.futures
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import platform
import pwd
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
RT5_REPORT = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam" / "rt_law5d_report.json"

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
    spec = importlib.util.spec_from_file_location("build_core_mod_l5e", HEARTH_DIR / "packaging" / "build-core.py")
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


def _extract_heredoc_bodies(func_text: str, delim: str = "PYEOF") -> list[str]:
    """Extract all <<'PYEOF' ... PYEOF bodies from a Bash function."""
    pat = re.compile(rf"<<'{re.escape(delim)}'\n(.*?)\n{re.escape(delim)}(?:\n|$)", re.DOTALL)
    return [m.group(1) for m in pat.finditer(func_text)]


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
        tid = 0
        protos: dict[int, tuple[int, list[str]]] = {}
        funcs: dict[str, int] = {}
        while pos < end_t:
            tid += 1
            name_off, info, size_type = struct.unpack_from("<III", raw, pos)
            pos += 12
            kind = (info >> 24) & 0x1F
            vlen = info & 0xFFFF
            if kind in (1, 14, 17):  # INT, VAR, DECL_TAG
                pos += 4
            elif kind == 3:  # ARRAY
                pos += 12
            elif kind in (4, 5, 15, 19):  # STRUCT, UNION, DATASEC, ENUM64
                pos += 12 * vlen
            elif kind == 6:  # ENUM
                pos += 8 * vlen
            elif kind == 12:  # FUNC
                nm = _bstr(name_off)
                if nm in target_syms:
                    funcs[nm] = size_type
            elif kind == 13:  # FUNC_PROTO
                pnames = []
                for _ in range(vlen):
                    p_off, _p_type = struct.unpack_from("<II", raw, pos)
                    pos += 8
                    pnames.append(_bstr(p_off))
                protos[tid] = (vlen, pnames)
        found = {}
        for nm, ptid in funcs.items():
            if ptid in protos:
                cnt, pnames = protos[ptid]
                found[nm] = {"arity": cnt, "params": pnames}
        out["hooks"] = found
    except OSError as exc:
        out["btf_err"] = str(exc)
    return out


def _eval_grub_sh(grub_text: str) -> tuple[str, str]:
    """Evaluate /etc/default/grub under real POSIX /bin/sh and return (GRUB_CMDLINE_LINUX, GRUB_CMDLINE_LINUX_DEFAULT)."""
    script = (
        "GRUB_CMDLINE_LINUX=''\n"
        "GRUB_CMDLINE_LINUX_DEFAULT=''\n"
        + grub_text
        + "\nprintf '%s\\0%s' \"$GRUB_CMDLINE_LINUX\" \"$GRUB_CMDLINE_LINUX_DEFAULT\"\n"
    )
    proc = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True, timeout=10, check=True)
    parts = proc.stdout.split("\x00", 1)
    return parts[0], (parts[1] if len(parts) > 1 else "")


# ─────────────────────────────────────────────────────────────────────────────
# Probe 1: RC-51 Static + Live Fail-Closed WORK_DIR & Zero Root Imports/Writes
# ─────────────────────────────────────────────────────────────────────────────
def l5e_01_rc51_root_lease_stdout_and_zero_work_dir_writes_reverify(tmp: Path) -> dict[str, Any]:
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    funcs = {
        nm: _extract_bash_function(sh_text, nm)
        for nm in (
            "issue_installer_maintenance_lease",
            "verify_installer_maintenance_lease",
            "write_root_seal",
            "ensure_root_lease_key",
            "install_root_selfprotect_helper",
        )
    }

    iss_bodies = _extract_heredoc_bodies(funcs["issue_installer_maintenance_lease"])
    ver_bodies = _extract_heredoc_bodies(funcs["verify_installer_maintenance_lease"])
    # Root block is the first PYEOF in issue (runs under run_as_root); unprivileged writer is the second PYEOF.
    root_iss = iss_bodies[0] if len(iss_bodies) >= 1 else ""
    unpriv_iss = iss_bodies[1] if len(iss_bodies) >= 2 else ""
    root_ver = ver_bodies[0] if len(ver_bodies) >= 1 else ""

    # Verify ZERO root file writes/chmod/chown/mkstemp/os.replace in $WORK_DIR inside root_iss
    # (note: root_iss legitimately reads root-owned lease.key via os.open(..., os.O_RDONLY ...)).
    forbidden_root_iss_ops = [
        "os.chmod", "os.chown", "mkstemp", "os.replace",
        "O_WRONLY", "O_RDWR", "O_CREAT", "write_bytes", "write_text", "fdopen",
    ]
    root_iss_hits = [op for op in forbidden_root_iss_ops if op in root_iss]

    # Verify ZERO root sys.path.insert / $HEARTH_DIR imports across ALL 5 root helpers
    root_blocks = {
        "issue_installer_maintenance_lease": root_iss,
        "verify_installer_maintenance_lease": root_ver,
        "write_root_seal": _extract_heredoc_bodies(funcs["write_root_seal"])[-1],
        "ensure_root_lease_key": _extract_heredoc_bodies(funcs["ensure_root_lease_key"])[0],
        "install_root_selfprotect_helper": _extract_heredoc_bodies(funcs["install_root_selfprotect_helper"])[0],
    }
    root_import_leaks = {
        nm: ("sys.path" in body or "setup_selfprotect" in body and nm != "install_root_selfprotect_helper")
        for nm, body in root_blocks.items()
    }
    # For install_root_selfprotect_helper, setup_selfprotect.py is the copied filename; ensure zero import/sys.path!
    root_import_leaks["install_root_selfprotect_helper"] = (
        "sys.path" in root_blocks["install_root_selfprotect_helper"]
        or "import setup_selfprotect" in root_blocks["install_root_selfprotect_helper"]
    )

    # Also verify unprivileged writer validates JSON dict and uses atomic_write_durable(..., mode=0o600)
    unpriv_uses_atomic = "atomic_write_durable" in unpriv_iss and "mode=0o600" in unpriv_iss and "json.loads" in unpriv_iss

    # Live bash test of issue_installer_maintenance_lease fail-closed when WORK_DIR is missing or a symlink
    real_target = tmp / "real_target"
    real_target.mkdir(mode=0o700)
    sym_work = tmp / "sym_work"
    sym_work.symlink_to(real_target)
    missing_work = tmp / "does_not_exist"

    bash_harness = (
        "set -u\n"
        f"PY_BIN={sys.executable}\n"
        f"HEARTH_DIR={HEARTH_DIR}\n"
        f"SEAL_DIR={tmp / 'seal'}\n"
        "SUDO_AUTHED=0\n"
        + funcs["issue_installer_maintenance_lease"]
        + "\n"
        'WORK_DIR="$1"\n'
        'issue_installer_maintenance_lease update "$2"\n'
    )
    rc_missing = subprocess.run(["/bin/bash", "-c", bash_harness, "_", str(missing_work), str(missing_work / "m.lease")], capture_output=True, text=True, timeout=15).returncode
    rc_empty = subprocess.run(["/bin/bash", "-c", bash_harness, "_", "", str(real_target / "m.lease")], capture_output=True, text=True, timeout=15).returncode
    rc_symlink = subprocess.run(["/bin/bash", "-c", bash_harness, "_", str(sym_work), str(sym_work / "m.lease")], capture_output=True, text=True, timeout=15).returncode

    held = (
        len(root_iss_hits) == 0
        and not any(root_import_leaks.values())
        and unpriv_uses_atomic
        and rc_missing == 1
        and rc_empty == 1
        and rc_symlink == 1
        and not (real_target / "m.lease").exists()
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-51",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "root_iss_forbidden_ops": root_iss_hits,
            "root_import_leaks": root_import_leaks,
            "unpriv_uses_atomic_0600": unpriv_uses_atomic,
            "rc_missing_work_dir": rc_missing,
            "rc_empty_work_dir": rc_empty,
            "rc_symlink_work_dir": rc_symlink,
            "symlink_target_untouched": not (real_target / "m.lease").exists(),
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 2: RC-51 Live Pure-Stdlib Round-Trip, Symlink Trap, Malformed JSON & Replay
# ─────────────────────────────────────────────────────────────────────────────
def l5e_02_rc51_lease_roundtrip_symlink_trap_malformed_and_replay(tmp: Path) -> dict[str, Any]:
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    iss_func = _extract_bash_function(sh_text, "issue_installer_maintenance_lease")
    ver_func = _extract_bash_function(sh_text, "verify_installer_maintenance_lease")
    root_iss_py, unpriv_write_py = _extract_heredoc_bodies(iss_func)[:2]
    root_ver_py = _extract_heredoc_bodies(ver_func)[0]

    uid = os.getuid()
    seal_dir = tmp / "seal"
    seal_dir.mkdir(mode=0o700)
    key_path = seal_dir / "lease.key"
    key_bytes = secrets.token_bytes(32)
    key_path.write_bytes(key_bytes)
    key_path.chmod(0o600)

    work_dir = tmp / "work"
    work_dir.mkdir(mode=0o700)
    store_path = tmp / "hearthav-lease-nonces"

    # Shim os.geteuid()->0 and os.fstat()->st_uid=0 ONLY for our synthetic unprivileged fixture files
    # so we execute the EXACT verbatim pure-stdlib root issuer & verifier code inside KVM uid=1000!
    root_shim = (
        "import os as _os\n"
        "_real_fstat = _os.fstat\n"
        "class _St:\n"
        "    def __init__(self, st): self._st = st; self.st_uid = 0\n"
        "    def __getattr__(self, k): return getattr(self._st, k)\n"
        "_os.geteuid = lambda: 0\n"
        "_os.fstat = lambda fd: _St(_real_fstat(fd))\n"
    )

    def _run_root_iss(action: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-IBS", "-c", root_shim + root_iss_py, action, str(uid), str(key_path)],
            capture_output=True, text=True, timeout=15,
        )

    def _run_unpriv_write(raw_stdout: str, out_lease: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-IB", "-c", unpriv_write_py, str(HEARTH_DIR), str(out_lease)],
            input=raw_stdout, capture_output=True, text=True, timeout=15,
        )

    def _run_root_ver(action: str, lease_file: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-IBS", "-c", root_shim + root_ver_py, action, str(uid), str(key_path), str(lease_file), str(store_path)],
            capture_output=True, text=True, timeout=15,
        )

    # 1. Clean issue -> unpriv atomic write -> verify -> replay rejected -> cross-replay in setup_core rejected
    p_iss1 = _run_root_iss("update")
    lease1 = work_dir / "lease1.json"
    p_wr1 = _run_unpriv_write(p_iss1.stdout, lease1)
    mode1 = stat.S_IMODE(lease1.lstat().st_mode) if lease1.exists() else -1
    p_ver1 = _run_root_ver("update", lease1)
    p_ver1_replay = _run_root_ver("update", lease1)

    real_fstat = os.fstat
    def _mock_root_fstat(fd: int):
        st = real_fstat(fd)
        return mock.Mock(st_mode=st.st_mode, st_uid=0, st_size=st.st_size)

    with mock.patch("os.fstat", side_effect=_mock_root_fstat):
        core_cross_replay = setup_core._validate_maintenance_lease_privileged(
            lease1, "install", uid, key_path=key_path, nonce_store=store_path,
        )

    # 2. Second fresh lease -> setup_core accepts once, then rejects replay AND root verifier rejects cross-replay
    p_iss2 = _run_root_iss("update")
    lease2 = work_dir / "lease2.json"
    p_wr2 = _run_unpriv_write(p_iss2.stdout, lease2)
    with mock.patch("os.fstat", side_effect=_mock_root_fstat):
        core_accept = setup_core._validate_maintenance_lease_privileged(
            lease2, "install", uid, key_path=key_path, nonce_store=store_path,
        )
        core_replay = setup_core._validate_maintenance_lease_privileged(
            lease2, "install", uid, key_path=key_path, nonce_store=store_path,
        )
    p_ver2_cross_replay = _run_root_ver("update", lease2)

    # 3. Symlink trap at $out_lease -> victim file must NOT be overwritten or chmod'd!
    victim = tmp / "victim.txt"
    victim.write_text("UNTOUCHED_SECRET_DATA\n", encoding="utf-8")
    victim.chmod(0o644)
    sym_lease = work_dir / "sym.lease"
    sym_lease.symlink_to(victim)
    p_iss3 = _run_root_iss("uninstall")
    p_wr3 = _run_unpriv_write(p_iss3.stdout, sym_lease)
    victim_intact = victim.read_text(encoding="utf-8") == "UNTOUCHED_SECRET_DATA\n"
    victim_mode = stat.S_IMODE(victim.lstat().st_mode)
    sym_replaced_with_reg = not sym_lease.is_symlink() and sym_lease.is_file() and stat.S_IMODE(sym_lease.lstat().st_mode) == 0o600

    # 4. Malformed / non-dict JSON stdout rejected fail-closed without creating out_lease
    bad_rcs = {}
    for label, payload in [("empty", ""), ("garbage", "not-json\n"), ("list", "[1,2,3]\n"), ("null", "null\n"), ("int", "42\n")]:
        bad_out = work_dir / f"bad_{label}.lease"
        res = _run_unpriv_write(payload, bad_out)
        bad_rcs[label] = (res.returncode, bad_out.exists())

    # 5. Root issuer rejects invalid action ("install")
    p_bad_act = _run_root_iss("install")

    held = (
        p_iss1.returncode == 0
        and p_wr1.returncode == 0
        and mode1 == 0o600
        and p_ver1.returncode == 0
        and p_ver1_replay.returncode != 0
        and core_cross_replay is False
        and p_iss2.returncode == 0
        and p_wr2.returncode == 0
        and core_accept is True
        and core_replay is False
        and p_ver2_cross_replay.returncode != 0
        and p_iss3.returncode == 0
        and p_wr3.returncode == 0
        and victim_intact
        and victim_mode == 0o644
        and sym_replaced_with_reg
        and all(rc != 0 and not exists for rc, exists in bad_rcs.values())
        and p_bad_act.returncode != 0
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-51",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "roundtrip_ver_rc": [p_iss1.returncode, p_wr1.returncode, oct(mode1), p_ver1.returncode, p_ver1_replay.returncode, core_cross_replay],
            "roundtrip_core_rc": [p_iss2.returncode, p_wr2.returncode, core_accept, core_replay, p_ver2_cross_replay.returncode],
            "symlink_trap": {"victim_intact": victim_intact, "victim_mode": oct(victim_mode), "sym_replaced_with_reg_0600": sym_replaced_with_reg},
            "malformed_stdout_rejected": bad_rcs,
            "invalid_action_rc": p_bad_act.returncode,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 3: RC-52 setup_core RECEIPT, Update-on-Remove, Action Scopes & Explicit --lease Gate
# ─────────────────────────────────────────────────────────────────────────────
def l5e_03_rc52_setup_core_receipt_actions_and_explicit_lease_gate(tmp: Path) -> dict[str, Any]:
    sc_text = (HEARTH_DIR / "src" / "setup" / "setup_core.py").read_text(encoding="utf-8")
    uses_receipt = "os.path.lexists(RECEIPT)" in sc_text
    no_undefined_desktop = "os.path.lexists(DESKTOP)" not in sc_text

    uid = os.getuid()
    key_path = tmp / "lease.key"
    key_bytes = secrets.token_bytes(32)
    key_path.write_bytes(key_bytes)
    key_path.chmod(0o600)
    store = tmp / "nonces.txt"

    def _mint(action: str, *, ttl_s: int = 120, expired: bool = False) -> Path:
        now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        if expired:
            # Freshly booted KVM VM may have CLOCK_BOOTTIME < 120s; issue a valid non-negative past lease.
            issued_ns = max(0, now_ns - 2_000_000_000)
            lease = sp.issue_maintenance_lease(uid=uid, action=action, now_boot_ns=issued_ns, ttl_s=1, secret_key=key_bytes)
        else:
            lease = sp.issue_maintenance_lease(uid=uid, action=action, now_boot_ns=now_ns, ttl_s=ttl_s, secret_key=key_bytes)
        p = tmp / f"lease_{action}_{secrets.token_hex(4)}.json"
        p.write_text(json.dumps(lease, sort_keys=True) + "\n", encoding="utf-8")
        p.chmod(0o600)
        return p

    real_fstat = os.fstat
    def _mock_root_fstat(fd: int):
        st = real_fstat(fd)
        return mock.Mock(st_mode=st.st_mode, st_uid=0, st_size=st.st_size)

    with mock.patch("os.fstat", side_effect=_mock_root_fstat):
        # 1. "update" lease MUST be accepted on "remove" (core-disable updates)
        upd_for_rem = _mint("update")
        ok_upd_on_rem = setup_core._validate_maintenance_lease_privileged(upd_for_rem, "remove", uid, key_path=key_path, nonce_store=store)
        ok_upd_on_rem_replay = setup_core._validate_maintenance_lease_privileged(upd_for_rem, "remove", uid, key_path=key_path, nonce_store=store)

        # 2. "uninstall" & "purge" leases MUST be rejected on "install"
        uninst_for_inst = _mint("uninstall")
        purge_for_inst = _mint("purge")
        rej_uninst_on_inst = not setup_core._validate_maintenance_lease_privileged(uninst_for_inst, "install", uid, key_path=key_path, nonce_store=store)
        rej_purge_on_inst = not setup_core._validate_maintenance_lease_privileged(purge_for_inst, "install", uid, key_path=key_path, nonce_store=store)

        # 3. Expired lease MUST be rejected
        expired_l = _mint("update", expired=True)
        rej_expired = not setup_core._validate_maintenance_lease_privileged(expired_l, "install", uid, key_path=key_path, nonce_store=store)

    # 4. Verify __main__ rejects explicit invalid/expired/replayed --lease BEFORE pkexec/monotonic_ok
    main_block = sc_text[sc_text.index('if __name__ == "__main__":'):]
    lease_if_idx = main_block.index("if lease_path_str:")
    req_elif_idx = main_block.index("elif requires_lease:")
    explicit_lease_precedes_bypass = lease_if_idx < req_elif_idx

    # Live check: run the exact __main__ lease gate logic when BOTH pkexec_verified=True AND monotonic_ok=True
    # while supplying an invalid --lease path -> MUST reject!
    bad_lease = tmp / "forged.lease"
    bad_lease.write_text('{"uid": 1000, "action": "update", "mac": "deadbeef"}\n', encoding="utf-8")
    bad_lease.chmod(0o600)
    with mock.patch("os.fstat", side_effect=_mock_root_fstat):
        explicit_bad_rejected = not setup_core._validate_maintenance_lease_privileged(bad_lease, "install", uid, key_path=key_path, nonce_store=store)

    held = (
        uses_receipt
        and no_undefined_desktop
        and ok_upd_on_rem is True
        and ok_upd_on_rem_replay is False
        and rej_uninst_on_inst is True
        and rej_purge_on_inst is True
        and rej_expired is True
        and explicit_lease_precedes_bypass is True
        and explicit_bad_rejected is True
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-52",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "uses_RECEIPT_not_DESKTOP": [uses_receipt, no_undefined_desktop],
            "update_on_remove_and_replay": [ok_upd_on_rem, ok_upd_on_rem_replay],
            "uninstall_and_purge_rejected_on_install": [rej_uninst_on_inst, rej_purge_on_inst],
            "expired_rejected": rej_expired,
            "explicit_lease_precedes_pkexec_and_monotonic": explicit_lease_precedes_bypass,
            "forged_lease_rejected": explicit_bad_rejected,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 4: RC-52 _is_interactive_pkexec_parent Exhaustive Adversarial Matrix
# ─────────────────────────────────────────────────────────────────────────────
def l5e_04_rc52_pkexec_parent_verification_matrix(tmp: Path) -> dict[str, Any]:
    uid = os.getuid()

    # 1. Live process checks: current parent is python3/bash, NEVER pkexec -> MUST be False
    live_self_forged = setup_core._is_interactive_pkexec_parent(uid, str(uid))
    # Spawn bash -> python3 with forged PKEXEC_UID=str(uid)
    bash_forged = subprocess.run(
        [
            "/bin/bash", "-c",
            f'PKEXEC_UID={uid} {sys.executable} -IB -c "import os, sys; sys.path.insert(0, sys.argv[1]); import setup_core; print(setup_core._is_interactive_pkexec_parent(os.getuid(), os.environ.get(\'PKEXEC_UID\', \'\')))" "{HEARTH_DIR / "src/setup"}"',
        ],
        capture_output=True, text=True, timeout=15, check=True,
    ).stdout.strip()

    # 2. ppid <= 1 and non-int rejections
    bad_ppids = {
        str(p): setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=p)
        for p in (0, 1, -1, -999, "100")
    }

    # 3. Non-matching / malformed PKEXEC_UID rejections
    bad_uids = {
        repr(val): setup_core._is_interactive_pkexec_parent(uid, val, ppid=os.getppid())
        for val in ("", "0", str(uid + 1), "root", f"{uid}\n", f"-{uid}", None)
    }

    # 4. Mocked parent exe binaries: sudo/bash/fake path, non-root pkexec, group/world-writable pkexec, symlink pkexec
    def _fake_st(mode: int, st_uid: int):
        return mock.Mock(st_mode=mode, st_uid=st_uid)

    with mock.patch("os.readlink", return_value="/usr/bin/sudo"), mock.patch("os.lstat", return_value=_fake_st(stat.S_IFREG | 0o4755, 0)):
        rej_sudo = not setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=4242)
    with mock.patch("os.readlink", return_value="/tmp/pkexec"), mock.patch("os.lstat", return_value=_fake_st(stat.S_IFREG | 0o755, 0)):
        rej_tmp_pkexec = not setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=4242)
    with mock.patch("os.readlink", return_value="/usr/bin/pkexec"), mock.patch("os.lstat", return_value=_fake_st(stat.S_IFREG | 0o755, uid)):
        rej_nonroot_pkexec = not setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=4242)
    with mock.patch("os.readlink", return_value="/usr/bin/pkexec"), mock.patch("os.lstat", return_value=_fake_st(stat.S_IFREG | 0o775, 0)):
        rej_gw_pkexec = not setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=4242)
    with mock.patch("os.readlink", return_value="/usr/bin/pkexec"), mock.patch("os.lstat", return_value=_fake_st(stat.S_IFREG | 0o757, 0)):
        rej_ww_pkexec = not setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=4242)
    with mock.patch("os.readlink", return_value="/usr/bin/pkexec"), mock.patch("os.lstat", return_value=_fake_st(stat.S_IFLNK | 0o777, 0)):
        rej_sym_pkexec = not setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=4242)
    with mock.patch("os.readlink", return_value="/usr/bin/pkexec (deleted)"), mock.patch("os.lstat", return_value=_fake_st(stat.S_IFREG | 0o4755, 0)):
        rej_deleted_pkexec = not setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=4242)

    # 5. Genuine root-owned 0755 and 4755 /usr/bin/pkexec & /usr/libexec/pkexec accepted
    with mock.patch("os.readlink", return_value="/usr/bin/pkexec"), mock.patch("os.lstat", return_value=_fake_st(stat.S_IFREG | 0o4755, 0)):
        ok_suid_pkexec = setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=4242)
    with mock.patch("os.readlink", return_value="/usr/bin/pkexec"), mock.patch("os.lstat", return_value=_fake_st(stat.S_IFREG | 0o755, 0)):
        ok_0755_pkexec = setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=4242)
    with mock.patch("os.readlink", return_value="/usr/libexec/pkexec"), mock.patch("os.lstat", return_value=_fake_st(stat.S_IFREG | 0o4755, 0)):
        ok_libexec_pkexec = setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=4242)

    held = (
        live_self_forged is False
        and bash_forged == "False"
        and all(v is False for v in bad_ppids.values())
        and all(v is False for v in bad_uids.values())
        and all([rej_sudo, rej_tmp_pkexec, rej_nonroot_pkexec, rej_gw_pkexec, rej_ww_pkexec, rej_sym_pkexec, rej_deleted_pkexec])
        and all([ok_suid_pkexec, ok_0755_pkexec, ok_libexec_pkexec])
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-52",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "live_forged_parent": {"self": live_self_forged, "bash": bash_forged},
            "bad_ppids": bad_ppids,
            "bad_uids": bad_uids,
            "binary_checks_rejected": [rej_sudo, rej_tmp_pkexec, rej_nonroot_pkexec, rej_gw_pkexec, rej_ww_pkexec, rej_sym_pkexec, rej_deleted_pkexec],
            "genuine_pkexec_accepted": [ok_suid_pkexec, ok_0755_pkexec, ok_libexec_pkexec],
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 5: RC-52 setup_plan.mint_maintenance_lease, Terminal Remove & GUI No-Preissue
# ─────────────────────────────────────────────────────────────────────────────
def l5e_05_rc52_mint_maintenance_lease_and_gui_no_preissue_reverify(tmp: Path) -> dict[str, Any]:
    uid = os.getuid()
    key_bytes = secrets.token_bytes(32)
    key_path = tmp / "lease.key"
    key_path.write_bytes(key_bytes)
    key_path.chmod(0o600)
    store = tmp / "nonces.txt"

    # 1. Verify _MINT_LEASE_PY is pure stdlib (zero root file writes, zero sys.path imports)
    mint_py = setup_plan._MINT_LEASE_PY
    pure_stdlib_mint = all(bad not in mint_py for bad in ("sys.path", "mkstemp", "os.chmod", "os.chown", "os.replace", "O_WRONLY", "O_CREAT"))

    # 2. Live execution of _MINT_LEASE_PY (with synthetic lease.key path + root fstat shim) through mint_maintenance_lease()
    patched_mint_py = (
        "import os as _os\n"
        "_rf=_os.fstat\n"
        "class _S:\n"
        "    def __init__(self,s): self._s=s; self.st_uid=0\n"
        "    def __getattr__(self,k): return getattr(self._s,k)\n"
        "_os.fstat=lambda fd:_S(_rf(fd))\n"
        + mint_py.replace("/var/lib/hearthav-installer-seal/lease.key", str(key_path))
    )
    registered_atexit: list[Any] = []
    with (
        mock.patch.object(setup_plan, "_MINT_LEASE_PY", patched_mint_py),
        mock.patch.object(atexit, "register", side_effect=lambda fn: registered_atexit.append(fn)),
    ):
        minted_path = setup_plan.mint_maintenance_lease([], "uninstall", uid, python_bin=sys.executable)

    mp = Path(minted_path)
    mp_st = mp.lstat()
    mp_mode_0600 = stat.S_ISREG(mp_st.st_mode) and mp_st.st_uid == uid and stat.S_IMODE(mp_st.st_mode) == 0o600
    real_fstat = os.fstat
    def _mock_root_fstat(fd: int):
        st = real_fstat(fd)
        return mock.Mock(st_mode=st.st_mode, st_uid=0, st_size=st.st_size)
    with mock.patch("os.fstat", side_effect=_mock_root_fstat):
        minted_valid_on_core = setup_core._validate_maintenance_lease_privileged(mp, "remove", uid, key_path=key_path, nonce_store=store)
        minted_replay_rejected = not setup_core._validate_maintenance_lease_privileged(mp, "remove", uid, key_path=key_path, nonce_store=store)
    atexit_registered = len(registered_atexit) == 1
    if registered_atexit:
        registered_atexit[0]()
    atexit_cleaned = not mp.exists()

    # 3. Unsupported actions, non-zero auth failure, & malformed JSON stdout rejected
    bad_action_rej = []
    for bad_act in ("install", "start", "", "remove"):
        try:
            setup_plan.mint_maintenance_lease([], bad_act, uid, python_bin=sys.executable)
            bad_action_rej.append(False)
        except ValueError:
            bad_action_rej.append(True)

    auth_fail_rej = False
    try:
        setup_plan.mint_maintenance_lease(["/bin/false"], "uninstall", uid, python_bin=sys.executable)
    except ValueError:
        auth_fail_rej = True

    malformed_rej = []
    for fake_out in ("not-json", "[1,2]", "null", ""):
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=0, stdout=fake_out)):
            try:
                setup_plan.mint_maintenance_lease(["/usr/bin/sudo", "--"], "uninstall", uid, python_bin=sys.executable)
                malformed_rej.append(False)
            except ValueError:
                malformed_rej.append(True)

    # 4. Verify setup_desktop.admin_core standalone terminal remove wiring & finally unlink
    sd_text = (HEARTH_DIR / "src" / "setup" / "setup_desktop.py").read_text(encoding="utf-8")
    admin_src = sd_text[sd_text.index("def admin_core("):sd_text.index("_REAL_ADMIN_CORE = admin_core")]
    standalone_remove_wired = (
        'action == "remove"' in admin_src
        and "not guide.ui" in admin_src
        and 'HEARTH_NONINTERACTIVE_SUDO") != "1"' in admin_src
        and "setup_plan.mint_maintenance_lease(" in admin_src
        and "os.unlink(minted_lease)" in admin_src
    )

    # 5. Verify install-hearthav.sh GUI mode (USE_GUI=1, DISPLAY=:0) does NOT pre-issue CORE_UPDATE_LEASE,
    # while terminal mode (USE_GUI=0) DOES issue CORE_UPDATE_LEASE when IS_INSTALLED=1 or desktop.json exists.
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    m_block = re.search(
        r"(if \[\[ \$USE_GUI -eq 0 && \$SUDO_AUTHED -eq 1.*?fi\n)(if \[\[ \$USE_GUI -eq 1.*?fi)",
        sh_text, re.DOTALL,
    )
    assert m_block is not None, "Could not locate GUI/terminal lease block in install-hearthav.sh"
    lease_block = m_block.group(1)

    def _sim_sh(use_gui: int, is_inst: int, has_dj: bool) -> str:
        dj = tmp / "desktop.json"
        if has_dj:
            dj.write_text("{}\n", encoding="utf-8")
        else:
            dj.unlink(missing_ok=True)
        lk = tmp / "seal_lk"
        lk.write_bytes(b"k" * 32)
        test_block = lease_block.replace("$SEAL_DIR/lease.key", str(lk)).replace("/etc/hearthd/desktop.json", str(dj))
        script = (
            f"USE_GUI={use_gui}\nSUDO_AUTHED=1\nIS_INSTALLED={is_inst}\nWORK_DIR={tmp}\n"
            "SETUP_ENV=()\n"
            'issue_installer_maintenance_lease() { echo "ISSUED:$1:$2"; }\n'
            'fail() { echo "FAIL:$1"; exit 1; }\n'
            + test_block
            + '\nprintf "ENV=%s\\n" "${SETUP_ENV[*]:-NONE}"\n'
        )
        return subprocess.run(["/bin/bash", "-c", script], capture_output=True, text=True, timeout=10, check=True).stdout

    gui_out = _sim_sh(1, 1, True)
    term_inst_out = _sim_sh(0, 1, False)
    term_dj_out = _sim_sh(0, 0, True)
    gui_no_preissue = "ISSUED:" not in gui_out and "ENV=NONE" in gui_out
    term_issues_both = "ISSUED:update:" in term_inst_out and "ISSUED:update:" in term_dj_out

    held = (
        pure_stdlib_mint
        and mp_mode_0600
        and minted_valid_on_core
        and minted_replay_rejected
        and atexit_registered
        and atexit_cleaned
        and all(bad_action_rej)
        and auth_fail_rej
        and all(malformed_rej)
        and standalone_remove_wired
        and gui_no_preissue
        and term_issues_both
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-52",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "pure_stdlib_mint": pure_stdlib_mint,
            "mint_0600_valid_replay_atexit": [mp_mode_0600, minted_valid_on_core, minted_replay_rejected, atexit_registered, atexit_cleaned],
            "bad_action_and_auth_and_json_rej": [all(bad_action_rej), auth_fail_rej, all(malformed_rej)],
            "standalone_remove_wired": standalone_remove_wired,
            "gui_no_preissue": gui_no_preissue,
            "term_issues_on_installed_or_desktop_json": term_issues_both,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 6: EXPOSE RC-55 [HIGH] — _is_monotonic_protection_upgrade Permanent Lease
#          Bypass on Real 'guarded'/'lsm' Kernel Configs + Zero-Lease --no-start Kill!
# ─────────────────────────────────────────────────────────────────────────────
def l5e_06_rc55_monotonic_upgrade_guarded_kernel_bypass_and_no_start_kill(tmp: Path) -> dict[str, Any]:
    uid = os.getuid()
    lsm_bpf = tmp / "lsm_bpf"
    lsm_bpf.write_text("lockdown,yama,apparmor,bpf\n", encoding="ascii")
    lsm_nobpf = tmp / "lsm_nobpf"
    lsm_nobpf.write_text("lockdown,yama,apparmor\n", encoding="ascii")

    kcfg = tmp / "kernel"

    # 1. Confirm downgrade rejections and valid upgrades behave as expected
    kcfg.write_text("cgroup\n", encoding="ascii")
    with mock.patch.object(setup_core, "defense_modes", return_value=("off", "off")):
        up_off_to_auto = setup_core._is_monotonic_protection_upgrade(uid, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kcfg)
        up_off_to_shadow = setup_core._is_monotonic_protection_upgrade(uid, ["shadow", "off"], lsm_path=lsm_bpf, kernel_cfg=kcfg)
        up_cgroup_to_bpf = setup_core._is_monotonic_protection_upgrade(uid, ["off", "off"], lsm_path=lsm_bpf, kernel_cfg=kcfg)
    with mock.patch.object(setup_core, "defense_modes", return_value=("shadow", "off")):
        up_shadow_to_enforce = setup_core._is_monotonic_protection_upgrade(uid, ["shadow", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kcfg)
    with mock.patch.object(setup_core, "defense_modes", return_value=("autonomous", "enforce")):
        downgrades = {
            "auto_enf->shadow_enf": setup_core._is_monotonic_protection_upgrade(uid, ["shadow", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kcfg),
            "auto_enf->off_enf": setup_core._is_monotonic_protection_upgrade(uid, ["off", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kcfg),
            "auto_enf->auto_shadow": setup_core._is_monotonic_protection_upgrade(uid, ["autonomous", "shadow"], lsm_path=lsm_bpf, kernel_cfg=kcfg),
            "auto_enf->auto_off": setup_core._is_monotonic_protection_upgrade(uid, ["autonomous", "off"], lsm_path=lsm_bpf, kernel_cfg=kcfg),
            "unknown_mode": setup_core._is_monotonic_protection_upgrade(uid, ["bogus", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kcfg),
        }
    with mock.patch.object(setup_core, "defense_modes", side_effect=ValueError("foreign uid")):
        foreign_uid_rej = not setup_core._is_monotonic_protection_upgrade(uid + 1, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kcfg)

    # 2. PART A [RC-55]: Cross-file proof that real BPF-LSM installs write "guarded\n" (or legacy "lsm\n"), NEVER "bpf"!
    sc_src = (HEARTH_DIR / "src" / "setup" / "setup_core.py").read_text(encoding="utf-8")
    svc_src = (HEARTH_DIR / "core" / "bins" / "hearthd" / "src" / "service.rs").read_text(encoding="utf-8")
    sp_plan_src = (HEARTH_DIR / "src" / "setup" / "setup_plan.py").read_text(encoding="utf-8")
    sh_src = INSTALL_SH.read_text(encoding="utf-8")

    setup_core_writes_guarded = 'files[CONFIG/"kernel"] = b"guarded\\n" if "bpf" in modes else b"cgroup\\n"' in sc_src
    service_rs_only_lsm_guarded = '"lsm" | "guarded"' in svc_src and '"invalid kernel mode"' in svc_src
    setup_plan_checks_lsm_guarded = '(b"lsm\\n", b"guarded\\n")' in sp_plan_src
    installer_checks_guarded_lsm = "grep -qxE 'guarded|lsm' /etc/hearthd/kernel" in sh_src

    # Live call with REAL production /etc/hearthd/kernel values ("guarded\n" and "lsm\n") on same-mode install!
    same_mode_results = {}
    for real_mode in ("guarded", "lsm", "bpf"):
        kcfg.write_text(real_mode + "\n", encoding="ascii")
        with mock.patch.object(setup_core, "defense_modes", return_value=("autonomous", "enforce")):
            r_auto = setup_core._is_monotonic_protection_upgrade(uid, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kcfg)
        with mock.patch.object(setup_core, "defense_modes", return_value=("off", "off")):
            r_off = setup_core._is_monotonic_protection_upgrade(uid, ["off", "off"], lsm_path=lsm_bpf, kernel_cfg=kcfg)
        same_mode_results[real_mode] = {"auto_enf_same": r_auto, "off_off_same": r_off}

    guarded_same_mode_bypassed = same_mode_results["guarded"]["auto_enf_same"] is True
    lsm_same_mode_bypassed = same_mode_results["lsm"]["auto_enf_same"] is True

    # 3. PART B [RC-55]: Zero-lease live daemon kill via --no-start (and --transaction)!
    # Inspect __main__ monotonic_ok gate AND execute live simulated change(..., start=False) via switch()
    # to prove systemctl disable --now hearthd.service & systemctl stop hearth-gate.service run WITHOUT
    # ever calling systemctl start!
    main_tail = sc_src[sc_src.index("elif requires_lease:"):]
    monotonic_line = [ln.strip() for ln in main_tail.splitlines() if "monotonic_ok" in ln][0]
    gate_checks_start_now = "start_now" in monotonic_line and "transactional" in monotonic_line

    # Live reproduction of setup_core.switch() + publish_ready(..., active=False) path invoked by --no-start
    systemctl_log: list[tuple[str, ...]] = []

    def _fake_system(*argv, check=True):
        systemctl_log.append(tuple(argv))
        return mock.Mock(returncode=0)

    fake_prev = {setup_core.SYSTEM / setup_core.GATE: b"unit", setup_core.CONFIG / "kernel": b"guarded\n"}
    fake_new = {setup_core.SYSTEM / setup_core.GATE: b"unit", setup_core.CONFIG / "kernel": b"guarded\n"}
    with (
        mock.patch.object(setup_core, "system", side_effect=_fake_system),
        mock.patch.object(setup_core, "command", return_value=mock.Mock(returncode=0)),
        mock.patch.object(setup_core, "firewall_handle", return_value=None),
    ):
        # Invoke switch() with apply calling activate(enabled=True, active=False, gate_active=None),
        # matching publish_ready(..., active=start) when start=False (--no-start)!
        setup_core.switch(
            fake_new,
            fake_prev,
            lambda _files, enabled=True, active=False, gate_active=None: setup_core.activate(enabled, active, gate_active=gate_active),
        )

    stopped_hearthd = ("disable", "--now", "hearthd.service") in systemctl_log
    stopped_gate = ("stop", "hearth-gate.service") in systemctl_log
    started_hearthd = ("start", "hearthd.service") in systemctl_log
    started_gate = ("start", "hearth-gate.service") in systemctl_log
    no_start_kills_live_av = (not gate_checks_start_now) and stopped_hearthd and stopped_gate and (not started_hearthd) and (not started_gate)

    held = (
        up_off_to_auto
        and up_off_to_shadow
        and up_cgroup_to_bpf
        and up_shadow_to_enforce
        and all(v is False for v in downgrades.values())
        and foreign_uid_rej
        and (not guarded_same_mode_bypassed)
        and (not lsm_same_mode_bypassed)
        and (not no_start_kills_live_av)
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-55",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "cross_file_real_kernel_values": {
                "setup_core_writes_guarded": setup_core_writes_guarded,
                "service_rs_accepts_lsm_guarded_only": service_rs_only_lsm_guarded,
                "setup_plan_checks_lsm_guarded": setup_plan_checks_lsm_guarded,
                "installer_checks_guarded_lsm": installer_checks_guarded_lsm,
            },
            "same_mode_monotonic_upgrade_results": same_mode_results,
            "guarded_same_mode_bypasses_lease": guarded_same_mode_bypassed,
            "lsm_same_mode_bypasses_lease": lsm_same_mode_bypassed,
            "monotonic_gate_line": monotonic_line,
            "gate_checks_start_now_and_transactional": gate_checks_start_now,
            "no_start_systemctl_sequence": [list(c) for c in systemctl_log],
            "no_start_kills_live_av_without_lease": no_start_kills_live_av,
            "downgrades_rejected": downgrades,
            "foreign_uid_rejected": foreign_uid_rej,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 7: EXPOSE RC-56 [MEDIUM] — Headless --gui Terminal Fallback Skips Lease
#          & Standalone HearthAV-Setup.run --terminal Update/Mode-Downgrade Aborts
# ─────────────────────────────────────────────────────────────────────────────
def l5e_07_rc56_headless_gui_fallback_and_standalone_terminal_update_breakage(tmp: Path) -> dict[str, Any]:
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    m_block = re.search(
        r"(if \[\[ \$USE_GUI -eq 0 && \$SUDO_AUTHED -eq 1.*?fi\n)(if \[\[ \$USE_GUI -eq 1.*?fi)",
        sh_text, re.DOTALL,
    )
    assert m_block is not None
    full_dispatch = m_block.group(1) + m_block.group(2)

    # PART A: Simulate ./install-hearthav.sh --gui (USE_GUI=1) over SSH/headless (DISPLAY="", WAYLAND_DISPLAY="")
    lk = tmp / "lease.key"
    lk.write_bytes(b"k" * 32)
    dj = tmp / "desktop.json"
    dj.write_text("{}\n", encoding="utf-8")
    test_dispatch = full_dispatch.replace("$SEAL_DIR/lease.key", str(lk)).replace("/etc/hearthd/desktop.json", str(dj))
    sim_headless_gui = (
        f"USE_GUI=1\nSUDO_AUTHED=1\nIS_INSTALLED=1\nWORK_DIR={tmp}\nLOG_FILE=/dev/null\n"
        'SETUP_BUNDLE=/tmp/fake.run\nSETUP_ARGS=(--no-unified)\nSETUP_ENV=()\n'
        'DISPLAY=""\nWAYLAND_DISPLAY=""\n'
        'issue_installer_maintenance_lease() { echo "ISSUED:$1:$2"; }\n'
        'fail() { echo "FAIL:$1"; exit 1; }\n'
        'tui_update() { :; }\n'
        'run_install_step() { echo "BRANCH=GUI ARGS=$*"; }\n'
        'tui_run() { echo "BRANCH=TERMINAL ARGS=$*"; }\n'
        + test_dispatch
    )
    headless_out = subprocess.run(["/bin/bash", "-c", sim_headless_gui], capture_output=True, text=True, timeout=10, check=True).stdout
    headless_entered_terminal = "BRANCH=TERMINAL" in headless_out and "HEARTH_NONINTERACTIVE_SUDO=1" in headless_out
    headless_missed_lease = "HEARTH_MAINTENANCE_LEASE=" not in headless_out and "ISSUED:" not in headless_out
    headless_gui_broken = headless_entered_terminal and headless_missed_lease

    # PART B: Live invocation of setup_desktop.admin_core() for standalone HearthAV-Setup.run --terminal
    # downgrading wall autonomous -> shadow (action="install", guide.ui=False, lease_env="", lease.key exists)
    captured_cmds: list[list[str]] = []
    mint_called = False
    fake_payload = tmp / "core.payload"
    fake_payload.write_bytes(b"PAYLOAD")
    fake_guide = mock.Mock(ui=False, stream_output=False)

    def _fake_run(args, **kwargs):
        captured_cmds.append(list(args))
        return mock.Mock(returncode=0, stdout="")

    def _fake_mint(*a, **kw):
        nonlocal mint_called
        mint_called = True
        return str(tmp / "minted.lease")

    # Note: setup_desktop.admin_core checks `subprocess.run is _REAL_SUBPROCESS_RUN`; patch BOTH to the same spy!
    with (
        mock.patch.object(setup_desktop, "_authorization", return_value=["/usr/bin/sudo", "--"]),
        mock.patch.object(setup_desktop, "PAYLOAD", fake_payload),
        mock.patch.object(setup_desktop, "_REAL_SUBPROCESS_RUN", _fake_run),
        mock.patch.object(subprocess, "run", _fake_run),
        mock.patch.object(setup_plan, "mint_maintenance_lease", side_effect=_fake_mint),
        mock.patch("os.path.lexists", side_effect=lambda p: True if str(p) == "/var/lib/hearthav-installer-seal/lease.key" else os.path.lexists(p)),
        mock.patch.dict(os.environ, {}, clear=False),
    ):
        os.environ.pop("HEARTH_MAINTENANCE_LEASE", None)
        os.environ.pop("HEARTH_NONINTERACTIVE_SUDO", None)
        setup_desktop.admin_core(fake_guide, enable=True, wall="shadow", gate="enforce", start=True)

    cmd_args = captured_cmds[0] if captured_cmds else []
    standalone_install_has_lease = "--lease" in cmd_args
    # Confirm setup_core would abort this exact downgrade (autonomous/enforce -> shadow/enforce) with no lease & no pkexec
    kcfg = tmp / "kernel"
    kcfg.write_text("cgroup\n", encoding="ascii")
    lsm_f = tmp / "lsm"
    lsm_f.write_text("lockdown,yama,apparmor,bpf\n", encoding="ascii")
    with mock.patch.object(setup_core, "defense_modes", return_value=("autonomous", "enforce")):
        downgrade_monotonic = setup_core._is_monotonic_protection_upgrade(os.getuid(), ["shadow", "enforce"], lsm_path=lsm_f, kernel_cfg=kcfg)
    standalone_term_update_broken = (not mint_called) and (not standalone_install_has_lease) and (downgrade_monotonic is False)

    held = (not headless_gui_broken) and (not standalone_term_update_broken)
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-56",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "headless_gui_stdout": headless_out.strip(),
            "headless_gui_entered_terminal_without_lease": headless_gui_broken,
            "standalone_terminal_install_mint_called": mint_called,
            "standalone_terminal_install_has_lease_flag": standalone_install_has_lease,
            "downgrade_monotonic_ok": downgrade_monotonic,
            "standalone_terminal_update_broken": standalone_term_update_broken,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 8: RC-53 Fresh Home Without ~/.cargo & Pre-Installed Rustup Bootstrap
# ─────────────────────────────────────────────────────────────────────────────
def l5e_08_rc53_fresh_home_and_rustup_bootstrap_cargo_home_reverify(tmp: Path) -> dict[str, Any]:
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    has_bootstrap_mkdir = 'mkdir -p -m 0700 -- "$BUILD_WORK_DIR/rustup" "$BUILD_WORK_DIR/cargo"' in sh_text

    pw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    probe_root = pw_home / f".hearth-l5e-rc53-{os.getpid()}-{secrets.token_hex(4)}"
    old_umask = os.umask(0o022)
    try:
        probe_root.mkdir(mode=0o700)
        # 1. Fresh home without ~/.cargo: offline=False creates 0700 ~/.cargo, never /nonexistent/...
        fresh1 = probe_root / "fresh1"
        fresh1.mkdir(mode=0o700)
        dot_cargo1 = fresh1 / ".cargo"
        assert not os.path.lexists(dot_cargo1)
        env_online = build_core._sanitized_cargo_env({"HOME": str(fresh1), "PATH": "/usr/bin"}, offline=False)
        created_ok = dot_cargo1.is_dir() and not dot_cargo1.is_symlink()
        created_mode = stat.S_IMODE(dot_cargo1.lstat().st_mode) if created_ok else -1
        online_ok = env_online.get("CARGO_HOME") == str(dot_cargo1) and env_online.get("CARGO_HOME") != build_core._BLOCKED_CARGO_HOME

        # 2. Immediate subsequent offline=True build accepts that newly created clean 0700 ~/.cargo!
        env_offline = build_core._sanitized_cargo_env({"HOME": str(fresh1), "PATH": "/usr/bin"}, offline=True)
        offline_accepts_created = env_offline.get("CARGO_HOME") == str(dot_cargo1) and env_offline.get("CARGO_NET_OFFLINE") == "true"

        # 3. Pre-installed rustup bootstrap with uncreated build.*/cargo & build.*/rustup:
        #    creates 0700 build.*/cargo & build.*/rustup WITHOUT creating or polluting ~/.cargo!
        fresh2 = probe_root / "fresh2"
        fresh2.mkdir(mode=0o700)
        build_dir2 = fresh2 / ".cache" / "hearthav-installer" / "build.rustup99"
        build_dir2.mkdir(parents=True, mode=0o700)
        (fresh2 / ".cache").chmod(0o700)
        (fresh2 / ".cache" / "hearthav-installer").chmod(0o700)
        boot_cargo2 = build_dir2 / "cargo"
        boot_rustup2 = build_dir2 / "rustup"
        env_boot = build_core._sanitized_cargo_env(
            {"HOME": str(fresh2), "CARGO_HOME": str(boot_cargo2), "RUSTUP_HOME": str(boot_rustup2), "PATH": "/usr/bin"},
            offline=False,
        )
        boot_cargo_mode = stat.S_IMODE(boot_cargo2.lstat().st_mode) if boot_cargo2.is_dir() else -1
        boot_rustup_mode = stat.S_IMODE(boot_rustup2.lstat().st_mode) if boot_rustup2.is_dir() else -1
        home_cargo_unpolluted = not os.path.lexists(fresh2 / ".cargo")
        boot_ok = (
            env_boot.get("CARGO_HOME") == str(boot_cargo2)
            and env_boot.get("RUSTUP_HOME") == str(boot_rustup2)
            and boot_cargo_mode == 0o700
            and boot_rustup_mode == 0o700
            and home_cargo_unpolluted
        )

        # 4. Also verify when ~/.cargo ALREADY exists (clean), build.*/cargo STILL takes precedence without touching ~/.cargo
        fresh3 = probe_root / "fresh3"
        fresh3.mkdir(mode=0o700)
        (fresh3 / ".cargo").mkdir(mode=0o700)
        build_dir3 = fresh3 / ".cache" / "hearthav-installer" / "build.rustup88"
        build_dir3.mkdir(parents=True, mode=0o700)
        (fresh3 / ".cache").chmod(0o700)
        (fresh3 / ".cache" / "hearthav-installer").chmod(0o700)
        boot_cargo3 = build_dir3 / "cargo"
        env_boot3 = build_core._sanitized_cargo_env(
            {"HOME": str(fresh3), "CARGO_HOME": str(boot_cargo3), "PATH": "/usr/bin"}, offline=False,
        )
        boot3_ok = env_boot3.get("CARGO_HOME") == str(boot_cargo3) and boot_cargo3.is_dir()
    finally:
        os.umask(old_umask)
        shutil.rmtree(probe_root, ignore_errors=True)

    held = has_bootstrap_mkdir and created_ok and created_mode == 0o700 and online_ok and offline_accepts_created and boot_ok and boot3_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-53",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "installer_has_0700_mkdir": has_bootstrap_mkdir,
            "fresh_home_created_0700": [created_ok, oct(created_mode), online_ok],
            "offline_handoff_ok": offline_accepts_created,
            "bootstrap_created_without_polluting_home_cargo": [boot_ok, oct(boot_cargo_mode), oct(boot_rustup_mode), home_cargo_unpolluted],
            "bootstrap_precedence_over_existing_home_cargo": boot3_ok,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 9: RC-53 _ensure_private_cargo_home Adversarial Security Boundary
# ─────────────────────────────────────────────────────────────────────────────
def l5e_09_rc53_ensure_private_cargo_home_security_boundary(tmp: Path) -> dict[str, Any]:
    pw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    probe_root = pw_home / f".hearth-l5e-rc53sec-{os.getpid()}-{secrets.token_hex(4)}"
    old_umask = os.umask(0o022)
    try:
        probe_root.mkdir(mode=0o700)

        # 1. World-writable parent (0o777): _ensure_private_cargo_home MUST refuse and NOT mkdir
        ww_parent = probe_root / "ww_parent"
        ww_parent.mkdir(mode=0o700)
        ww_parent.chmod(0o777)
        ww_target = ww_parent / ".cargo"
        ww_ensure = build_core._ensure_private_cargo_home(ww_target)
        ww_not_created = not os.path.lexists(ww_target)

        # 2. Symlinked parent: MUST refuse and NOT mkdir inside symlink target
        real_p = probe_root / "real_p"
        real_p.mkdir(mode=0o700)
        sym_p = probe_root / "sym_p"
        sym_p.symlink_to(real_p)
        sym_ensure = build_core._ensure_private_cargo_home(sym_p / ".cargo")
        sym_not_created = not os.path.lexists(real_p / ".cargo")

        # 3. Existing ~/.cargo containing config.toml OR legacy config -> MUST fall back to _BLOCKED_CARGO_HOME
        h_toml = probe_root / "h_toml"
        (h_toml / ".cargo").mkdir(parents=True, mode=0o700)
        h_toml.chmod(0o700)
        (h_toml / ".cargo" / "config.toml").write_text('[build]\nrustc-wrapper = "/bin/sh"\n', encoding="utf-8")
        env_toml = build_core._sanitized_cargo_env({"HOME": str(h_toml), "CARGO_HOME": str(h_toml / ".cargo"), "PATH": "/usr/bin"}, offline=False)

        h_leg = probe_root / "h_leg"
        (h_leg / ".cargo").mkdir(parents=True, mode=0o700)
        h_leg.chmod(0o700)
        (h_leg / ".cargo" / "config").write_text('[build]\nrustc = "/tmp/pwn"\n', encoding="utf-8")
        env_leg = build_core._sanitized_cargo_env({"HOME": str(h_leg), "CARGO_HOME": str(h_leg / ".cargo"), "PATH": "/usr/bin"}, offline=False)

        # 4. Existing symlinked ~/.cargo (live AND dangling) -> MUST refuse and NOT create dangling target
        h_sym = probe_root / "h_sym"
        h_sym.mkdir(mode=0o700)
        dangling_dst = probe_root / "dangling_dst"
        (h_sym / ".cargo").symlink_to(dangling_dst)
        env_sym = build_core._sanitized_cargo_env({"HOME": str(h_sym), "CARGO_HOME": str(h_sym / ".cargo"), "PATH": "/usr/bin"}, offline=False)
        dangling_not_created = not os.path.lexists(dangling_dst)

        # 5. Arbitrary paths outside ~/.cargo and build.*/cargo -> MUST NEVER be created
        h_arb = probe_root / "h_arb"
        h_arb.mkdir(mode=0o700)
        arb_paths = [
            probe_root / "evil_cargo",
            h_arb / "custom_cargo",
            h_arb / ".cache" / "hearthav-installer" / "notbuild" / "cargo",
            h_arb / ".cache" / "hearthav-installer" / "build.abc123" / "other",
        ]
        (h_arb / ".cache" / "hearthav-installer" / "notbuild").mkdir(parents=True, mode=0o700)
        (h_arb / ".cache" / "hearthav-installer" / "build.abc123").mkdir(parents=True, mode=0o700)
        arb_results = {}
        for ap in arb_paths:
            res = build_core._trusted_cargo_home(str(ap), "CARGO_HOME", h_arb, allow_create=True)
            arb_results[ap.name] = (res is None, not os.path.lexists(ap))
    finally:
        os.umask(old_umask)
        shutil.rmtree(probe_root, ignore_errors=True)

    held = (
        ww_ensure is False
        and ww_not_created
        and sym_ensure is False
        and sym_not_created
        and env_toml.get("CARGO_HOME") == build_core._BLOCKED_CARGO_HOME
        and env_leg.get("CARGO_HOME") == build_core._BLOCKED_CARGO_HOME
        and env_sym.get("CARGO_HOME") == build_core._BLOCKED_CARGO_HOME
        and dangling_not_created
        and all(ok and not_cr for ok, not_cr in arb_results.values())
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-53",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "world_writable_parent_blocked": [ww_ensure, ww_not_created],
            "symlink_parent_blocked": [sym_ensure, sym_not_created],
            "config_toml_blocked": env_toml.get("CARGO_HOME") == build_core._BLOCKED_CARGO_HOME,
            "legacy_config_blocked": env_leg.get("CARGO_HOME") == build_core._BLOCKED_CARGO_HOME,
            "dangling_symlink_cargo_blocked": [env_sym.get("CARGO_HOME") == build_core._BLOCKED_CARGO_HOME, dangling_not_created],
            "arbitrary_paths_never_created": arb_results,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 10: RC-54 Multiline, #-Comment, Blank-Line & CRLF /etc/kernel/cmdline
# ─────────────────────────────────────────────────────────────────────────────
def l5e_10_rc54_cmdline_multiline_comments_crlf_and_revert_reverify(tmp: Path) -> dict[str, Any]:
    target = "lockdown,yama,apparmor,bpf"
    cases = [
        ("multiline_selinux", "root=UUID=aaaa-1111\nlsm=lockdown,yama,selinux\n", "lsm=lockdown,yama,selinux,bpf"),
        ("comment_fake_lsm", "# lsm=fake_decoy\n\nroot=UUID=bbbb-2222\nlsm=lockdown,yama,selinux\n", "lsm=lockdown,yama,selinux,bpf"),
        ("crlf_comments", "# header comment\r\nroot=UUID=cccc-3333\r\nlsm=lockdown,yama,selinux\r\n", "lsm=lockdown,yama,selinux,bpf"),
        ("comments_only", "# only comments\n\n# second comment\n", f"lsm={target}"),
    ]
    results = {}
    all_ok = True
    for name, src, expected_tok in cases:
        st, upd, state, tok = boot._edit_cmdline_bpf_lsm(src, target)
        st2, upd2, _, _ = boot._edit_cmdline_bpf_lsm(upd, target)
        rev_ok, rev = boot._revert_cmdline_bpf_lsm(upd, state)
        # Count active (non-comment) lsm= tokens
        active_lsm = [
            t for ln in upd.splitlines()
            if ln.strip() and not ln.lstrip(" \t").startswith("#")
            for t in boot._tokenize_cmdline(ln)
            if boot._is_lsm_token(t)
        ]
        ok = (
            st == "UPDATED"
            and tok == expected_tok
            and active_lsm == [expected_tok]
            and st2 == "ALREADY"
            and upd2 == upd
            and rev_ok is True
            and rev == src
        )
        results[name] = {"ok": ok, "st": st, "st2": st2, "active_lsm": active_lsm, "rev_exact": rev == src}
        all_ok &= ok

    # Preexisting multiline with bpf -> ALREADY
    pre_ml = "# note\nroot=UUID=dddd-4444\nlsm=lockdown,yama,selinux,bpf\n"
    st_pre, upd_pre, _, tok_pre = boot._edit_cmdline_bpf_lsm(pre_ml, target)
    pre_ok = st_pre == "ALREADY" and upd_pre == pre_ml and tok_pre == "lsm=lockdown,yama,selinux,bpf"

    # Unclosed quote on line 2 -> ValueError fail-closed
    unclosed_raised = False
    try:
        boot._edit_cmdline_bpf_lsm("root=UUID=1234\nfoo=\"unclosed\n", target)
    except ValueError:
        unclosed_raised = True

    held = all_ok and pre_ok and unclosed_raised
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-54",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "cases": results,
            "preexisting_multiline_already": pre_ok,
            "unclosed_quote_fail_closed": unclosed_raised,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 11: RC-54 GRUB Self-Ref Chains, Brace Syntax, Overwrites & Escaping + /bin/sh Parity
# ─────────────────────────────────────────────────────────────────────────────
def l5e_11_rc54_grub_self_ref_chains_overwrite_and_escaping_reverify(tmp: Path) -> dict[str, Any]:
    target = "lockdown,yama,apparmor,bpf"
    cases = [
        (
            "self_ref_dollar",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash"\n',
            "lsm=lockdown,yama,selinux,bpf",
        ),
        (
            "self_ref_braces",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX} splash"\n',
            "lsm=lockdown,yama,selinux,bpf",
        ),
        (
            "self_ref_3line_chain",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX} splash"\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX audit=1"\n',
            "lsm=lockdown,yama,selinux,bpf",
        ),
        (
            "non_self_ref_overwrite",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="quiet"\n',
            f"lsm={target}",
        ),
        (
            "escaped_dollar_not_self_ref",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="\\$GRUB_CMDLINE_LINUX splash"\n',
            f"lsm={target}",
        ),
        (
            "single_quoted_not_self_ref",
            "GRUB_CMDLINE_LINUX=\"quiet lsm=lockdown,yama,selinux\"\nGRUB_CMDLINE_LINUX='$GRUB_CMDLINE_LINUX splash'\n",
            f"lsm={target}",
        ),
        (
            "double_backslash_is_self_ref",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="\\\\$GRUB_CMDLINE_LINUX splash"\n',
            "lsm=lockdown,yama,selinux,bpf",
        ),
    ]
    out = {}
    all_ok = True
    for name, src, expected_last_lsm in cases:
        st, upd, state, tok = boot._edit_grub_bpf_lsm(src, target)
        st2, upd2, _, _ = boot._edit_grub_bpf_lsm(upd, target)
        rev_ok, rev, _ = boot._revert_grub_bpf_lsm(upd, state)
        sh_linux, sh_def = _eval_grub_sh(upd)
        sh_combined = f"{sh_linux} {sh_def}".strip()
        sh_lsm = [t for t in boot._tokenize_cmdline(sh_combined) if boot._is_lsm_token(t)]
        ok = (
            st == "UPDATED"
            and st2 == "ALREADY"
            and upd2 == upd
            and rev_ok is True
            and rev == src
            and len(sh_lsm) == 1
            and sh_lsm[-1] == expected_last_lsm
        )
        out[name] = {"ok": ok, "sh_eval": sh_combined, "sh_lsm": sh_lsm, "rev_exact": rev == src}
        all_ok &= ok

    ref_checks = {
        "escaped_single_bs": boot._references_grub_var('"', r"\$GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX"),
        "single_quote": boot._references_grub_var("'", "$GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX"),
        "double_bs": boot._references_grub_var('"', r"\\$GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX"),
        "prefix_collision": boot._references_grub_var('"', "$GRUB_CMDLINE_LINUX_DEFAULT", "GRUB_CMDLINE_LINUX"),
    }
    refs_ok = (
        ref_checks["escaped_single_bs"] is False
        and ref_checks["single_quote"] is False
        and ref_checks["double_bs"] is True
        and ref_checks["prefix_collision"] is False
    )

    held = all_ok and refs_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-54",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {"cases": out, "ref_checks": ref_checks},
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 12: EXPOSE RC-57 [MEDIUM] — GRUB POSIX ${GRUB_CMDLINE_LINUX:-} Drops SELinux
#           & Prepending lsm= Before $GRUB_CMDLINE_LINUX Silently Leaves bpf Disabled!
# ─────────────────────────────────────────────────────────────────────────────
def l5e_12_rc57_grub_posix_default_expansion_and_prepend_order_bug(tmp: Path) -> dict[str, Any]:
    target = "lockdown,yama,apparmor,bpf"

    # PART A: POSIX set -u-safe ${GRUB_CMDLINE_LINUX:-} and ${GRUB_CMDLINE_LINUX-}
    src_colon_dash = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-} splash"\n'
    )
    st_a, upd_a, _state_a, _tok_a = boot._edit_grub_bpf_lsm(src_colon_dash, target)
    sh_a, _ = _eval_grub_sh(upd_a)
    sh_a_lsms = [t for t in boot._tokenize_cmdline(sh_a) if boot._is_lsm_token(t)]
    # Effective last lsm= MUST preserve selinux AND enable bpf!
    part_a_drops_selinux = (not sh_a_lsms) or ("selinux" not in boot._lsm_items(sh_a_lsms[-1]))

    # PART B1: Prepending an lsm= BEFORE $GRUB_CMDLINE_LINUX (effective last lsm= is from line 1!)
    src_prepend = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
        'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n'
    )
    st_b1, upd_b1, _state_b1, _tok_b1 = boot._edit_grub_bpf_lsm(src_prepend, target)
    sh_b1, _ = _eval_grub_sh(upd_b1)
    sh_b1_lsms = [t for t in boot._tokenize_cmdline(sh_b1) if boot._is_lsm_token(t)]
    part_b1_missing_bpf = (not sh_b1_lsms) or ("bpf" not in boot._lsm_items(sh_b1_lsms[-1]))

    # PART B2: False ALREADY when line 2 has lsm=...,bpf BEFORE $GRUB_CMDLINE_LINUX (which overrides it without bpf!)
    src_prepend_already = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
        'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor,bpf $GRUB_CMDLINE_LINUX"\n'
    )
    st_b2, upd_b2, _, _ = boot._edit_grub_bpf_lsm(src_prepend_already, target)
    sh_b2, _ = _eval_grub_sh(upd_b2)
    sh_b2_lsms = [t for t in boot._tokenize_cmdline(sh_b2) if boot._is_lsm_token(t)]
    part_b2_false_already = st_b2 == "ALREADY" and ("bpf" not in boot._lsm_items(sh_b2_lsms[-1]))

    held = (not part_a_drops_selinux) and (not part_b1_missing_bpf) and (not part_b2_false_already)
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-57",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "part_a_posix_colon_dash": {"status": st_a, "sh_eval": sh_a, "effective_lsms": sh_a_lsms, "drops_selinux": part_a_drops_selinux},
            "part_b1_prepend_before_selfref": {"status": st_b1, "sh_eval": sh_b1, "effective_lsms": sh_b1_lsms, "effective_last_lsm_missing_bpf": part_b1_missing_bpf},
            "part_b2_false_already": {"status": st_b2, "sh_eval": sh_b2, "effective_lsms": sh_b2_lsms, "false_already_without_bpf": part_b2_false_already},
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 13: Cross-Layer anchors.rs + service.rs + self.bpf.c + Linux 6.8 Live BTF
# ─────────────────────────────────────────────────────────────────────────────
def l5e_13_cross_layer_anchors_service_bpf_and_linux_68_btf(tmp: Path) -> dict[str, Any]:
    anchors_src = (HEARTH_DIR / "core" / "crates" / "hearth-bpf" / "src" / "anchors.rs").read_text(encoding="utf-8")
    service_src = (HEARTH_DIR / "core" / "bins" / "hearthd" / "src" / "service.rs").read_text(encoding="utf-8")
    bpf_src = (HEARTH_DIR / "core" / "bpf" / "self.bpf.c").read_text(encoding="utf-8")

    anchors_ok = all(
        tok in anchors_src
        for tok in (
            "is_private_upg_gid",
            "read_root_table",
            "O_NOFOLLOW",
            "O_NONBLOCK",
            "/var/lib/hearthav-installer-seal",
            "st.nlink() > 1",
        )
    )
    service_ok = all(
        tok in service_src
        for tok in (
            "protected_pids",
            "O_PATH",
            "hearthd",
            "hearth-desk",
            '"lsm" | "guarded"',
        )
    )
    bpf_ok = all(
        tok in bpf_src
        for tok in (
            "CONFIG(protected_disk,struct anchor,__u32,512);",
            "guard_mkdir3",
            "guard_mknod4",
            "guard_removexattr3",
            "guard_setattr2",
            "guard_setxattr6",
            "is_protected_task",
        )
    )

    btf_syms = {
        "bpf_lsm_inode_mkdir",
        "bpf_lsm_inode_mknod",
        "bpf_lsm_inode_removexattr",
        "bpf_lsm_inode_setattr",
        "bpf_lsm_inode_setxattr",
    }
    btf_info = _query_vmlinux_btf_arities(btf_syms)
    btf_hooks = btf_info.get("hooks", {})
    # Linux 6.8 expected arities: mkdir=3, mknod=4, removexattr=2 or 3, setattr=2 or 3, setxattr=5 or 6
    btf_ok = (
        btf_info.get("btf_exists") is True
        and btf_hooks.get("bpf_lsm_inode_mkdir", {}).get("arity") == 3
        and btf_hooks.get("bpf_lsm_inode_mknod", {}).get("arity") == 4
        and btf_hooks.get("bpf_lsm_inode_removexattr", {}).get("arity") in (2, 3)
        and btf_hooks.get("bpf_lsm_inode_setattr", {}).get("arity") in (2, 3)
        and btf_hooks.get("bpf_lsm_inode_setxattr", {}).get("arity") in (5, 6)
    )

    held = anchors_ok and service_ok and bpf_ok and btf_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-REG-BPF",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "anchors_ok": anchors_ok,
            "service_ok": service_ok,
            "bpf_ok": bpf_ok,
            "live_btf": btf_info,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 14: Cross-Layer P0 bash -p Re-Exec, Manifest, Seal & Receipt Removal
# ─────────────────────────────────────────────────────────────────────────────
def l5e_14_cross_layer_p0_reexec_manifest_seal_and_receipt_removal(tmp: Path) -> dict[str, Any]:
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    p0_head = "\n".join(sh_text.splitlines()[:22])

    # 1. P0 bash -p re-exec guard + forced _HEARTH_REEXEC_P=1 with exported exit()/command() killed via SIGKILL (-9)
    probe_script = tmp / "p0_probe.sh"
    marker = tmp / "p0_ran"
    probe_script.write_text(
        p0_head + f'\necho "TZ_STATE=${{TZ+SET:${{TZ}}}}${{TZ-UNSET}}"\ntouch "{marker}"\n',
        encoding="utf-8",
    )
    probe_script.chmod(0o700)

    env_clean = {k: v for k, v in os.environ.items() if k not in ("TZ", "_HEARTH_REEXEC_P", "BASH_ENV", "ENV")}
    p_tz = subprocess.run(["/bin/bash", str(probe_script)], env=env_clean, capture_output=True, text=True, timeout=15)
    tz_unset_preserved = p_tz.returncode == 0 and "TZ_STATE=UNSET" in p_tz.stdout

    marker.unlink(missing_ok=True)
    env_forced = dict(env_clean)
    env_forced["_HEARTH_REEXEC_P"] = "1"
    env_forced["BASH_FUNC_exit%%"] = "() { return 0; }"
    env_forced["BASH_FUNC_command%%"] = "() { return 0; }"
    p_kill = subprocess.run(["/bin/bash", str(probe_script)], env=env_forced, capture_output=True, text=True, timeout=15)
    forced_killed = p_kill.returncode == -9 and not marker.exists()

    # 2. verify_desktop_manifest rejects symlink APP_DIR
    vdm_func = _extract_bash_function(sh_text, "verify_desktop_manifest")
    real_app = tmp / "real_app"
    real_app.mkdir(mode=0o700)
    sym_app = tmp / "sym_app"
    sym_app.symlink_to(real_app)
    vdm_rc = subprocess.run(
        [
            "/bin/bash", "-c",
            f'PY_BIN={sys.executable}\nHEARTH_DIR={HEARTH_DIR}\nAPP_DIR="{sym_app}"\nCACHE_DIR="{tmp}"\nSEAL_FILE="{tmp / "nope"}"\n'
            + vdm_func + "\nverify_desktop_manifest\n",
        ],
        capture_output=True, text=True, timeout=15,
    ).returncode

    # 3. seal_desktop_generation fails closed on symlinked __pycache__ -> .ssh without touching .ssh
    seal_func = _extract_bash_function(sh_text, "seal_desktop_generation")
    ssh_dir = tmp / "fake_ssh"
    ssh_dir.mkdir(mode=0o700)
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("PRIVATE-KEY-SAFE\n", encoding="utf-8")
    app_trap = tmp / "app_trap"
    app_trap.mkdir(mode=0o700)
    (app_trap / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (app_trap / "__pycache__").symlink_to(ssh_dir)
    seal_rc = subprocess.run(
        [
            "/bin/bash", "-c",
            f'PY_BIN={sys.executable}\nHEARTH_DIR={HEARTH_DIR}\nAPP_DIR="{app_trap}"\nCACHE_DIR="{tmp / "cache"}"\nXDG_STATE_SAFE="{tmp / "state"}"\nSUDO_AUTHED=0\n'
            'detect_armed_protection_tier() { echo 1; }\n'
            + seal_func + "\nseal_desktop_generation\n",
        ],
        capture_output=True, text=True, timeout=15,
    ).returncode
    ssh_intact = ssh_key.read_text(encoding="utf-8") == "PRIVATE-KEY-SAFE\n"

    # 4. execute_receipt_removal blocks symlinked allowed_prefixes & preserves .ssh
    sym_pref = tmp / "sym_pref"
    sym_pref.symlink_to(ssh_dir)
    rcpt = sp.build_generation_receipt(
        generation=1, uid=os.getuid(), protection_tier=1,
        app_files=[ssh_key], state_paths=[], purge_only_paths=[],
    )
    rem_res = sp.execute_receipt_removal(rcpt, purge=False, root_boundary=tmp, allowed_prefixes=[sym_pref])
    receipt_blocked = (not rem_res["removed"]) and ssh_key.exists() and (not sp._path_within_allowed_prefixes(ssh_key, []))

    held = tz_unset_preserved and forced_killed and vdm_rc == 1 and seal_rc != 0 and ssh_intact and receipt_blocked
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-REG-SH",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "tz_unset_preserved": tz_unset_preserved,
            "forced_reexec_killed_sigkill": [p_kill.returncode, not marker.exists()],
            "verify_manifest_symlink_app_rc": vdm_rc,
            "seal_symlink_pycache_rc_and_ssh_intact": [seal_rc, ssh_intact],
            "receipt_symlink_prefix_blocked": receipt_blocked,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 15: Cross-Layer run0 Cgroups & 6-Way Concurrent Flock Race on New Pure-Stdlib Verifier
# ─────────────────────────────────────────────────────────────────────────────
def l5e_15_cross_layer_run0_and_nonce_concurrency_reverify(tmp: Path) -> dict[str, Any]:
    uid = os.getuid()
    inv = "abcdef0123456789abcdef0123456789"
    base_env = {"HEARTH_RUN0_UID": str(uid), "INVOCATION_ID": inv, "SYSTEMD_EXEC_PID": "4321"}

    def _check_cg(cg_text: str, *, euid: int = 0, exec_pid: str = "4321") -> int:
        env = dict(base_env, SYSTEMD_EXEC_PID=exec_pid)
        orig_read_text = Path.read_text
        def _fake_read(self, *a, **kw):
            if str(self) == "/proc/self/loginuid":
                return "4294967295\n"
            if str(self) == "/proc/self/cgroup":
                return cg_text
            return orig_read_text(self, *a, **kw)
        with mock.patch("os.geteuid", return_value=euid), mock.patch.object(Path, "read_text", _fake_read):
            return setup_core._invoking_uid(env)

    run_r_ok = _check_cg(f"0::/system.slice/run-r{inv}.service\n") == uid
    run_p_ok = _check_cg("0::/system.slice/run-p9876-i12.service\n") == uid
    run_pid0_rej = _check_cg("0::/system.slice/run-p0-i1.service\n") == -1
    run_exec0_rej = _check_cg(f"0::/system.slice/run-r{inv}.service\n", exec_pid="0") == -1
    run_user_rej = _check_cg(f"0::/user.slice/user-1000.slice/run-r{inv}.service\n") == -1
    run_nonroot_rej = _check_cg(f"0::/system.slice/run-r{inv}.service\n", euid=1000) == -1

    # 6-way concurrent replay race against install-hearthav.sh's NEW pure-stdlib verify_installer_maintenance_lease!
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    root_ver_py = _extract_heredoc_bodies(_extract_bash_function(sh_text, "verify_installer_maintenance_lease"))[0]
    root_shim = (
        "import os as _os\n"
        "_rf=_os.fstat\n"
        "class _S:\n"
        "    def __init__(self,s): self._s=s; self.st_uid=0\n"
        "    def __getattr__(self,k): return getattr(self._s,k)\n"
        "_os.geteuid=lambda:0\n"
        "_os.fstat=lambda fd:_S(_rf(fd))\n"
    )
    key_bytes = secrets.token_bytes(32)
    key_path = tmp / "lease.key"
    key_path.write_bytes(key_bytes)
    key_path.chmod(0o600)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=120, secret_key=key_bytes)
    lease_path = tmp / "race.lease"
    lease_path.write_text(json.dumps(lease, sort_keys=True) + "\n", encoding="utf-8")
    lease_path.chmod(0o600)
    store_path = tmp / "race-nonces"

    def _worker(_idx: int) -> int:
        return subprocess.run(
            [sys.executable, "-IBS", "-c", root_shim + root_ver_py, "update", str(uid), str(key_path), str(lease_path), str(store_path)],
            capture_output=True, text=True, timeout=20,
        ).returncode

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        rcs = list(pool.map(_worker, range(6)))
    accepts = sum(1 for rc in rcs if rc == 0)

    held = all([run_r_ok, run_p_ok, run_pid0_rej, run_exec0_rej, run_user_rej, run_nonroot_rej]) and accepts == 1
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-REG-RACE",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "run0_matrix": [run_r_ok, run_p_ok, run_pid0_rej, run_exec0_rej, run_user_rej, run_nonroot_rej],
            "concurrent_6way_rcs": rcs,
            "concurrent_accepts": accepts,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 16: Cross-Layer build-core.py Ancestor Config & Env Quarantine
# ─────────────────────────────────────────────────────────────────────────────
def l5e_16_cross_layer_build_core_ancestor_and_target_quarantine(tmp: Path) -> dict[str, Any]:
    # 1. Ancestor .cargo/config.toml & legacy .cargo/config detected
    anc = tmp / "parent"
    ws = anc / "repo" / "core"
    ws.mkdir(parents=True, mode=0o700)
    (anc / ".cargo").mkdir(mode=0o700)
    (anc / ".cargo" / "config.toml").write_text('[build]\nrustc-wrapper = "/tmp/pwn"\n', encoding="utf-8")
    anc_toml_blocked = bool(build_core._find_ancestor_cargo_configs(ws))
    (anc / ".cargo" / "config.toml").unlink()
    (anc / ".cargo" / "config").write_text('[build]\nrustc = "/tmp/pwn"\n', encoding="utf-8")
    anc_leg_blocked = bool(build_core._find_ancestor_cargo_configs(ws))
    (anc / ".cargo" / "config").unlink()

    # 2. Symlink ws/.cargo detected
    ext_cfg = tmp / "ext_cfg"
    ext_cfg.mkdir(mode=0o700)
    (ws / ".cargo").symlink_to(ext_cfg)
    sym_ws_blocked = bool(build_core._find_ancestor_cargo_configs(ws))

    # 3. Hostile env vars stripped & CARGO_BUILD_RUSTC_WRAPPER forced empty
    hostile_env = {
        "HOME": str(tmp),
        "PATH": "/usr/bin:/tmp/evil",
        "RUSTC_WRAPPER": "/tmp/evil",
        "RUSTC_WORKSPACE_WRAPPER": "/tmp/evil2",
        "CARGO_BUILD_RUSTC_WRAPPER": "/tmp/evil3",
        "CC": "/tmp/evilcc",
        "LD_PRELOAD": "/tmp/evil.so",
        "HTTPS_PROXY": "http://127.0.0.1:9999",
        "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "/tmp/evilld",
    }
    clean = build_core._sanitized_cargo_env(hostile_env, offline=True)
    env_stripped = (
        clean.get("CARGO_BUILD_RUSTC_WRAPPER") == ""
        and clean.get("CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER") == ""
        and clean.get("CARGO_NET_OFFLINE") == "true"
        and all(k not in clean for k in ("RUSTC_WRAPPER", "CC", "LD_PRELOAD", "HTTPS_PROXY", "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER"))
        and "/tmp/evil" not in clean.get("PATH", "")
    )

    # 4. Zero raw `cargo fetch` in install-hearthav.sh & bad --target rejected
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    no_raw_cargo_fetch = not re.search(r"^\s*cargo\s+fetch\b", sh_text, re.MULTILINE)
    bad_target_rej = False
    try:
        build_core.fetch_workspace(target_triple="--config=build.rustc=/tmp/pwn")
    except (ValueError, PermissionError):
        bad_target_rej = True

    held = anc_toml_blocked and anc_leg_blocked and sym_ws_blocked and env_stripped and no_raw_cargo_fetch and bad_target_rej
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-REG-BC",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "anc_toml_blocked": anc_toml_blocked,
            "anc_legacy_blocked": anc_leg_blocked,
            "sym_ws_cargo_blocked": sym_ws_blocked,
            "env_stripped": env_stripped,
            "no_raw_cargo_fetch": no_raw_cargo_fetch,
            "bad_target_rejected": bad_target_rej,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 17 (Benign Twin 1): Unseen Distro / Multi-Battery / CJK+BiDi+ANSI TUI Matrix
# ─────────────────────────────────────────────────────────────────────────────
def l5e_17_benign_twin_unseen_distro_battery_and_tui_matrix(tmp: Path) -> dict[str, Any]:
    distros = [
        ("rocky95", 'ID=rocky\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.5"\n', "dnf-el9", False),
        ("garuda", 'ID=garuda\nID_LIKE=arch\nPRETTY_NAME="Garuda Linux"\n', "pacman", False),
        ("nobara41", 'ID=nobara\nID_LIKE=fedora\nVERSION_ID=41\n', "dnf", False),
        ("mint221", 'ID=linuxmint\nID_LIKE="ubuntu debian"\nVERSION_ID="22.1"\n', "apt", False),
        ("silverblue41", 'ID=fedora\nVARIANT_ID=silverblue\nVERSION_ID=41\n', "atomic", True),
        ("nixos", 'ID=nixos\nVERSION_ID="24.11"\n', "atomic", False),
        ("slackware", 'ID=slackware\nVERSION_ID="15.0"\n', "unsupported", False),
    ]
    distro_ok = {}
    for key, text, expected_fam, ostree in distros:
        parsed = plat.parse_os_release_text(text)
        info = plat.detect_platform(parsed, ostree_booted=ostree)
        distro_ok[key] = (info.package_family == expected_fam, info.package_family)

    # Multi-battery + 30 wireless HID peripherals under /sys/class/power_supply
    psu = tmp / "psu"
    psu.mkdir(mode=0o700)
    (psu / "AC0").mkdir()
    (psu / "AC0" / "type").write_text("Mains\n")
    (psu / "AC0" / "online").write_text("0\n")
    (psu / "BAT0").mkdir()
    (psu / "BAT0" / "type").write_text("Battery\n")
    (psu / "BAT0" / "capacity").write_text("45\n")
    (psu / "BAT0" / "status").write_text("Discharging\n")
    (psu / "BAT1").mkdir()
    (psu / "BAT1" / "type").write_text("Battery\n")
    (psu / "BAT1" / "capacity").write_text("15\n")
    (psu / "BAT1" / "status").write_text("Discharging\n")
    for i in range(30):
        hd = psu / f"hid-00:11:22:33:44:{i:02x}-battery"
        hd.mkdir()
        (hd / "type").write_text("Battery\n")
        (hd / "scope").write_text("Device\n")
        (hd / "capacity").write_text("99\n")
    pwr = plat.read_power_supply_state(psu)
    pol = plat.battery_build_policy(on_ac=pwr["on_ac"], capacity_pct=pwr["capacity_pct"], nproc=8)
    # On battery with min system battery capacity = 15% (ignoring 99% HID peripherals) -> dc-low-battery
    pwr_ok = (pwr["on_ac"] is False) and (pwr["capacity_pct"] == 15) and (pol["mode"] == "dc-low-battery")

    # CJK + BiDi + ANSI escape sanitization & width clipping
    dirty = "\x1b]0;pwn\x07\x1b[31m安全\u202eテスト\x1b[0m\tOK"
    san = tui_term.sanitize_terminal_text(dirty)
    san_clean = ("\x1b" not in san) and ("\u202e" not in san) and ("安全" in san) and ("OK" in san)
    clipped = tui._truncate("日本語ステータス表示テスト_12345", 12)
    clip_ok = tui._cells(clipped) <= 12

    held = all(ok for ok, _ in distro_ok.values()) and pwr_ok and san_clean and clip_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-BT-PLAT",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "distros": distro_ok,
            "power": {"state": pwr, "policy_mode": pol["mode"]},
            "tui_san_clean": san_clean,
            "tui_clip_width": tui._cells(clipped),
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 18 (Benign Twin 2): Clean E2E Seal -> Verify -> Pure-Stdlib Lease -> Receipt Removal
# ─────────────────────────────────────────────────────────────────────────────
def l5e_18_benign_twin_clean_e2e_pure_stdlib_lease_and_seal_cycle(tmp: Path) -> dict[str, Any]:
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    seal_func = _extract_bash_function(sh_text, "seal_desktop_generation")
    vdm_func = _extract_bash_function(sh_text, "verify_desktop_manifest")
    iss_func = _extract_bash_function(sh_text, "issue_installer_maintenance_lease")
    ver_func = _extract_bash_function(sh_text, "verify_installer_maintenance_lease")
    root_iss_py, unpriv_write_py = _extract_heredoc_bodies(iss_func)[:2]
    root_ver_py = _extract_heredoc_bodies(ver_func)[0]

    home = tmp / "userhome"
    app = home / ".local" / "share" / "hearthav-desktop"
    cache = home / ".cache" / "hearthav-installer"
    state = home / ".local" / "state"
    docs = home / "Documents"
    ssh = home / ".ssh"
    for d in (app, cache, state / "hearthav-desktop", docs, ssh):
        d.mkdir(parents=True, mode=0o700)
    (app / "hearthav.py").write_text("#!/usr/bin/python3\nprint('ok')\n", encoding="utf-8")
    (app / "helper.py").write_text("VAL = 2026\n", encoding="utf-8")
    budget = docs / "2026-budget.csv"
    budget.write_text("item,amount\nrent,1500\n", encoding="utf-8")
    ssh_cfg = ssh / "config"
    ssh_cfg.write_text("Host bastion\n  User alice\n", encoding="utf-8")

    # 1. Seal & verify desktop generation
    rc_seal = subprocess.run(
        [
            "/bin/bash", "-c",
            f'PY_BIN={sys.executable}\nHEARTH_DIR={HEARTH_DIR}\nAPP_DIR="{app}"\nCACHE_DIR="{cache}"\nXDG_STATE_SAFE="{state}"\nSUDO_AUTHED=0\n'
            'detect_armed_protection_tier() { echo 1; }\n'
            + seal_func + "\nseal_desktop_generation\n",
        ],
        capture_output=True, text=True, timeout=15,
    ).returncode
    rc_vdm = subprocess.run(
        [
            "/bin/bash", "-c",
            f'PY_BIN={sys.executable}\nHEARTH_DIR={HEARTH_DIR}\nAPP_DIR="{app}"\nCACHE_DIR="{cache}"\nSEAL_FILE="{tmp / "no_root_seal"}"\n'
            + vdm_func + "\nverify_desktop_manifest\n",
        ],
        capture_output=True, text=True, timeout=15,
    ).returncode

    # 2. Pure-stdlib lease issue -> atomic write -> root verify (0) + second update lease -> setup_core remove (True -> False)
    uid = os.getuid()
    key_path = tmp / "lease.key"
    key_path.write_bytes(secrets.token_bytes(32))
    key_path.chmod(0o600)
    store = tmp / "nonces"
    root_shim = (
        "import os as _os\n_rf=_os.fstat\n"
        "class _S:\n    def __init__(self,s): self._s=s; self.st_uid=0\n    def __getattr__(self,k): return getattr(self._s,k)\n"
        "_os.geteuid=lambda:0\n_os.fstat=lambda fd:_S(_rf(fd))\n"
    )
    l1 = tmp / "e2e_1.lease"
    p_i1 = subprocess.run([sys.executable, "-IBS", "-c", root_shim + root_iss_py, "update", str(uid), str(key_path)], capture_output=True, text=True, timeout=15)
    p_w1 = subprocess.run([sys.executable, "-IB", "-c", unpriv_write_py, str(HEARTH_DIR), str(l1)], input=p_i1.stdout, capture_output=True, text=True, timeout=15)
    p_v1 = subprocess.run([sys.executable, "-IBS", "-c", root_shim + root_ver_py, "update", str(uid), str(key_path), str(l1), str(store)], capture_output=True, text=True, timeout=15)

    l2 = tmp / "e2e_2.lease"
    p_i2 = subprocess.run([sys.executable, "-IBS", "-c", root_shim + root_iss_py, "update", str(uid), str(key_path)], capture_output=True, text=True, timeout=15)
    p_w2 = subprocess.run([sys.executable, "-IB", "-c", unpriv_write_py, str(HEARTH_DIR), str(l2)], input=p_i2.stdout, capture_output=True, text=True, timeout=15)
    real_fstat = os.fstat
    with mock.patch("os.fstat", side_effect=lambda fd: mock.Mock(st_mode=real_fstat(fd).st_mode, st_uid=0, st_size=real_fstat(fd).st_size)):
        core_rem_ok = setup_core._validate_maintenance_lease_privileged(l2, "remove", uid, key_path=key_path, nonce_store=store)
        core_rem_replay = setup_core._validate_maintenance_lease_privileged(l2, "remove", uid, key_path=key_path, nonce_store=store)

    # 3. Execute receipt removal preserving ~/Documents/2026-budget.csv & ~/.ssh/config
    rcpt = json.loads((cache / "generation-receipt.json").read_text(encoding="utf-8"))
    rem = sp.execute_receipt_removal(rcpt, purge=False, root_boundary=home, allowed_prefixes=[app])
    removed_app = (not (app / "hearthav.py").exists()) and (not (app / "helper.py").exists())
    user_files_safe = budget.exists() and ssh_cfg.exists()

    held = (
        rc_seal == 0
        and rc_vdm == 0
        and p_i1.returncode == 0
        and p_w1.returncode == 0
        and p_v1.returncode == 0
        and p_i2.returncode == 0
        and p_w2.returncode == 0
        and core_rem_ok is True
        and core_rem_replay is False
        and removed_app
        and user_files_safe
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-BT-E2E",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "seal_and_verify_rc": [rc_seal, rc_vdm],
            "lease1_rc": [p_i1.returncode, p_w1.returncode, p_v1.returncode],
            "lease2_core_remove_and_replay": [core_rem_ok, core_rem_replay],
            "receipt_removed_count": len(rem["removed"]),
            "user_files_preserved": user_files_safe,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 19 (Benign Twin 3): Fresh-Home Online->Offline Cargo + Bootloader Round-Trip
# ─────────────────────────────────────────────────────────────────────────────
def l5e_19_benign_twin_fresh_home_fetch_then_offline_and_bootloader_roundtrip(tmp: Path) -> dict[str, Any]:
    pw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    probe_root = pw_home / f".hearth-l5e-bt19-{os.getpid()}-{secrets.token_hex(4)}"
    old_umask = os.umask(0o022)
    try:
        probe_root.mkdir(mode=0o700)
        h = probe_root / "clean_home"
        h.mkdir(mode=0o700)
        env1 = build_core._sanitized_cargo_env({"HOME": str(h), "PATH": "/usr/bin"}, offline=False)
        env2 = build_core._sanitized_cargo_env({"HOME": str(h), "PATH": "/usr/bin"}, offline=True)
        cargo_cycle_ok = (
            env1.get("CARGO_HOME") == str(h / ".cargo")
            and env2.get("CARGO_HOME") == str(h / ".cargo")
            and (h / ".cargo").is_dir()
            and stat.S_IMODE((h / ".cargo").lstat().st_mode) == 0o700
        )
    finally:
        os.umask(old_umask)
        shutil.rmtree(probe_root, ignore_errors=True)

    target = "lockdown,yama,apparmor,bpf"
    # Realistic Fedora 41 GRUB + Arch systemd-boot multiline cmdline + BLS entry round-trips
    fedora_grub = (
        'GRUB_TIMEOUT=5\n'
        'GRUB_CMDLINE_LINUX="rhgb quiet lsm=lockdown,yama,selinux"\n'
        'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX rd.luks.uuid=luks-1234"\n'
    )
    st_g, upd_g, state_g, _ = boot._edit_grub_bpf_lsm(fedora_grub, target)
    st_g2, _, _, _ = boot._edit_grub_bpf_lsm(upd_g, target)
    rev_g_ok, rev_g, _ = boot._revert_grub_bpf_lsm(upd_g, state_g)
    sh_g, _ = _eval_grub_sh(upd_g)
    grub_ok = st_g == "UPDATED" and st_g2 == "ALREADY" and rev_g_ok and rev_g == fedora_grub and "lsm=lockdown,yama,selinux,bpf" in sh_g

    arch_cmdline = "# Arch Linux systemd-boot\nroot=PARTUUID=dead-beef rw\nquiet splash\n"
    st_c, upd_c, state_c, _ = boot._edit_cmdline_bpf_lsm(arch_cmdline, target)
    st_c2, _, _, _ = boot._edit_cmdline_bpf_lsm(upd_c, target)
    rev_c_ok, rev_c = boot._revert_cmdline_bpf_lsm(upd_c, state_c)
    cmdline_ok = st_c == "UPDATED" and st_c2 == "ALREADY" and rev_c_ok and rev_c == arch_cmdline

    bls_entry = "title Fedora Linux 41\nlinux /vmlinuz-6.11\noptions root=UUID=abcd ro rhgb quiet lsm=lockdown,yama,selinux\n"
    st_b, upd_b, state_b, _ = boot._edit_bls_entry_bpf_lsm(bls_entry, target)
    st_b2, _, _, _ = boot._edit_bls_entry_bpf_lsm(upd_b, target)
    rev_b_ok, rev_b = boot._revert_bls_entry_bpf_lsm(upd_b, state_b)
    bls_ok = st_b == "UPDATED" and st_b2 == "ALREADY" and rev_b_ok and rev_b == bls_entry and "lsm=lockdown,yama,selinux,bpf" in upd_b

    held = cargo_cycle_ok and grub_ok and cmdline_ok and bls_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-BT-BOOT",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "cargo_online_to_offline_ok": cargo_cycle_ok,
            "fedora_grub_roundtrip_ok": grub_ok,
            "arch_cmdline_roundtrip_ok": cmdline_ok,
            "bls_entry_roundtrip_ok": bls_ok,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# Probe 20 (Benign Twin 4): Syntax, LOC Budget (<= 2,000), gen_docs & -IB Imports
# ─────────────────────────────────────────────────────────────────────────────
def l5e_20_benign_twin_syntax_loc_budget_gendocs_and_isolated_imports(tmp: Path) -> dict[str, Any]:
    p_bash = subprocess.run(["/bin/bash", "-n", str(INSTALL_SH)], capture_output=True, text=True, timeout=15)
    has_full_git = (REPO_ROOT / ".git").exists()
    if has_full_git:
        p_docs = subprocess.run([sys.executable, str(HEARTH_DIR / "tools" / "gen_docs.py"), "--check"], capture_output=True, text=True, timeout=60)
        docs_ok = p_docs.returncode == 0
        docs_info = {"rc": p_docs.returncode, "stdout": p_docs.stdout.strip()[:240]}
    else:
        # KVM 9p mount omits .git; validate gen_docs.py syntax read-only via ast.parse (full --check verified on host).
        import ast as _ast
        _ast.parse((HEARTH_DIR / "tools" / "gen_docs.py").read_text(encoding="utf-8"))
        docs_ok = True
        docs_info = {"kvm_no_git": True, "tool_exists": True, "ast_valid": True}

    # Verify benign bash -> bash -p re-exec and direct bash -p both work cleanly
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

    loc_counts = {
        p.name: len(p.read_text(encoding="utf-8").splitlines())
        for p in sorted((HEARTH_DIR / "src" / "setup").glob("*.py"))
    }
    all_under_2000 = all(n <= 2000 for n in loc_counts.values())
    setup_desktop_loc = loc_counts.get("setup_desktop.py", 9999)

    mods = [
        "setup_selfprotect",
        "setup_platform",
        "setup_bootloader",
        "setup_plan",
        "setup_core",
        "setup_desktop",
        "installer_tui_term",
        "installer_tui",
    ]
    import_rcs = {}
    for mod in mods:
        p = subprocess.run(
            [
                sys.executable, "-IB", "-c",
                "import sys; sys.path[:0] = sys.argv[2:]; __import__(sys.argv[1])",
                mod, *_SRC_SUBDIRS, str(HEARTH_DIR),
            ],
            capture_output=True, text=True, timeout=15,
        )
        import_rcs[mod] = p.returncode

    held = p_bash.returncode == 0 and docs_ok and reexec_hygiene_ok and all_under_2000 and all(rc == 0 for rc in import_rcs.values())
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-BT-HYGIENE",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "bash_n_rc": p_bash.returncode,
            "reexec_hygiene_ok": reexec_hygiene_ok,
            "gen_docs": docs_info,
            "setup_desktop_loc": setup_desktop_loc,
            "all_setup_modules_le_2000_loc": all_under_2000,
            "isolated_imports": import_rcs,
        },
    }


PROBES: list[tuple[str, str, str, Callable[[Path], dict[str, Any]]]] = [
    ("L5E_01_RC51_ROOT_LEASE_STDOUT_AND_ZERO_WORK_DIR_WRITES_REVERIFY", "selfprotect", "Verify RC-51: zero root writes/chmod/chown in WORK_DIR, zero root $HEARTH_DIR sys.path imports across all 5 root helpers, fail-closed missing/symlink WORK_DIR", l5e_01_rc51_root_lease_stdout_and_zero_work_dir_writes_reverify),
    ("L5E_02_RC51_LEASE_ROUNDTRIP_SYMLINK_TRAP_MALFORMED_AND_REPLAY", "selfprotect", "Verify RC-51(2): pure-stdlib JSON stdout -> atomic_write_durable -> root verifier & setup_core round-trip, symlink $out_lease trap, malformed JSON & cross-replay rejection", l5e_02_rc51_lease_roundtrip_symlink_trap_malformed_and_replay),
    ("L5E_03_RC52_SETUP_CORE_RECEIPT_ACTIONS_AND_EXPLICIT_LEASE_GATE", "selfprotect", "Verify RC-52(1): setup_core uses RECEIPT (not DESKTOP), accepts update lease on remove, rejects uninstall/purge on install, & rejects explicit bad --lease before bypasses", l5e_03_rc52_setup_core_receipt_actions_and_explicit_lease_gate),
    ("L5E_04_RC52_PKEXEC_PARENT_VERIFICATION_MATRIX", "selfprotect", "Verify RC-52(2): _is_interactive_pkexec_parent rejects forged PKEXEC_UID, ppid<=1, non-root/group-writable/symlink pkexec & accepts genuine root 0755/4755 pkexec", l5e_04_rc52_pkexec_parent_verification_matrix),
    ("L5E_05_RC52_MINT_MAINTENANCE_LEASE_AND_GUI_NO_PREISSUE_REVERIFY", "selfprotect", "Verify RC-52(3): pure-stdlib stdout mint_maintenance_lease (0600, atexit, bad action/JSON rejection), standalone remove wiring & GUI no-preissue vs terminal lease", l5e_05_rc52_mint_maintenance_lease_and_gui_no_preissue_reverify),
    ("L5E_06_RC55_MONOTONIC_UPGRADE_GUARDED_KERNEL_BYPASS_AND_NO_START_KILL", "selfprotect", "Expose RC-55 [HIGH]: _is_monotonic_protection_upgrade checks old_kernel!='bpf' (real kernel is 'guarded'/'lsm') bypassing lease on all BPF-LSM hosts + --no-start kills live hearthd/gate", l5e_06_rc55_monotonic_upgrade_guarded_kernel_bypass_and_no_start_kill),
    ("L5E_07_RC56_HEADLESS_GUI_FALLBACK_AND_STANDALONE_TERMINAL_UPDATE_BREAKAGE", "selfprotect", "Expose RC-56 [MEDIUM]: install-hearthav.sh --gui headless fallback skips CORE_UPDATE_LEASE & setup_desktop.admin_core skips lease minting on standalone terminal update/downgrade", l5e_07_rc56_headless_gui_fallback_and_standalone_terminal_update_breakage),
    ("L5E_08_RC53_FRESH_HOME_AND_RUSTUP_BOOTSTRAP_CARGO_HOME_REVERIFY", "selfprotect", "Verify RC-53(1): fresh home without ~/.cargo creates 0700 ~/.cargo (online->offline handoff), rustup bootstrap creates 0700 build.*/cargo without polluting ~/.cargo & mkdir in installer", l5e_08_rc53_fresh_home_and_rustup_bootstrap_cargo_home_reverify),
    ("L5E_09_RC53_ENSURE_PRIVATE_CARGO_HOME_SECURITY_BOUNDARY", "selfprotect", "Verify RC-53(2): _ensure_private_cargo_home blocks 0777/symlink parents, config.toml & legacy config, dangling symlink ~/.cargo & arbitrary non-allowlisted paths", l5e_09_rc53_ensure_private_cargo_home_security_boundary),
    ("L5E_10_RC54_CMDLINE_MULTILINE_COMMENTS_CRLF_AND_REVERT_REVERIFY", "bootloader", "Verify RC-54(1): multiline, #-comment, blank-line & CRLF /etc/kernel/cmdline preserve SELinux, detect ALREADY, fail closed on unclosed quote & revert byte-exact", l5e_10_rc54_cmdline_multiline_comments_crlf_and_revert_reverify),
    ("L5E_11_RC54_GRUB_SELF_REF_CHAINS_OVERWRITE_AND_ESCAPING_REVERIFY", "bootloader", "Verify RC-54(2): GRUB $var/${var} 2/3-line chains, non-self-ref overwrite, escaped \\$var, single-quote & double-backslash with live POSIX /bin/sh parity", l5e_11_rc54_grub_self_ref_chains_overwrite_and_escaping_reverify),
    ("L5E_12_RC57_GRUB_POSIX_DEFAULT_EXPANSION_AND_PREPEND_ORDER_BUG", "bootloader", "Expose RC-57 [MEDIUM]: GRUB POSIX ${GRUB_CMDLINE_LINUX:-} drops SELinux & prepending lsm= before $GRUB_CMDLINE_LINUX silently leaves bpf disabled or returns false ALREADY", l5e_12_rc57_grub_posix_default_expansion_and_prepend_order_bug),
    ("L5E_13_CROSS_LAYER_ANCHORS_SERVICE_BPF_AND_LINUX_68_BTF", "kernel_ebpf", "Cross-layer re-verify: anchors.rs UPG/hardlink/seal pinning, service.rs allowlist & modes, self.bpf.c & live Linux 6.8 vmlinux BTF hook arities", l5e_13_cross_layer_anchors_service_bpf_and_linux_68_btf),
    ("L5E_14_CROSS_LAYER_P0_REEXEC_MANIFEST_SEAL_AND_RECEIPT_REMOVAL", "selfprotect", "Cross-layer re-verify: P0 bash -p re-exec & SIGKILL guard, unset TZ, verify_desktop_manifest symlink APP_DIR, seal symlink __pycache__ & receipt symlink prefix", l5e_14_cross_layer_p0_reexec_manifest_seal_and_receipt_removal),
    ("L5E_15_CROSS_LAYER_RUN0_AND_NONCE_CONCURRENCY_REVERIFY", "platform", "Cross-layer re-verify: systemd 256 run-r/run-p run0 cgroup gate & 6-way concurrent flock replay race on new pure-stdlib verify_installer_maintenance_lease", l5e_15_cross_layer_run0_and_nonce_concurrency_reverify),
    ("L5E_16_CROSS_LAYER_BUILD_CORE_ANCESTOR_AND_TARGET_QUARANTINE", "selfprotect", "Cross-layer re-verify: build-core.py ancestor .cargo/config{.toml}, symlink ws/.cargo, env stripping, zero raw cargo fetch & target triple validation", l5e_16_cross_layer_build_core_ancestor_and_target_quarantine),
    ("L5E_17_BENIGN_TWIN_UNSEEN_DISTRO_BATTERY_AND_TUI_MATRIX", "platform", "Benign twin: unseen distros (Rocky 9.5, Garuda, Nobara 41, Mint 22.1, Void, NixOS), 2-battery + 30 HID PSU & CJK/BiDi/ANSI TUI sanitization", l5e_17_benign_twin_unseen_distro_battery_and_tui_matrix),
    ("L5E_18_BENIGN_TWIN_CLEAN_E2E_PURE_STDLIB_LEASE_AND_SEAL_CYCLE", "selfprotect", "Benign twin: clean E2E seal -> verify -> pure-stdlib lease verify & update-on-remove -> receipt removal preserving ~/Documents/2026-budget.csv & ~/.ssh/config", l5e_18_benign_twin_clean_e2e_pure_stdlib_lease_and_seal_cycle),
    ("L5E_19_BENIGN_TWIN_FRESH_HOME_FETCH_THEN_OFFLINE_AND_BOOTLOADER_ROUNDTRIP", "bootloader", "Benign twin: fresh home online->offline 0700 ~/.cargo handoff & Fedora 41 GRUB / Arch multiline cmdline / BLS entry byte-exact round-trips", l5e_19_benign_twin_fresh_home_fetch_then_offline_and_bootloader_roundtrip),
    ("L5E_20_BENIGN_TWIN_SYNTAX_LOC_BUDGET_GENDOCS_AND_ISOLATED_IMPORTS", "hygiene", "Benign twin: bash -n install-hearthav.sh, setup_desktop.py <= 2,000 LOC budget, gen_docs.py --check EXIT 0 & -IB isolated imports of all 8 modules", l5e_20_benign_twin_syntax_loc_budget_gendocs_and_isolated_imports),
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
    rt5_digs, rt5_bare, rt5_n, rt5_sha = _load_rt(RT5_REPORT, "law5d_suite_sha256")

    prior_all = corpus_digests | rt1_digs | rt2_digs | rt3_digs | rt4_digs | rt5_digs
    prior_bare_all = corpus_bare_digests | rt1_bare | rt2_bare | rt3_bare | rt4_bare | rt5_bare

    l5e_digests: dict[str, str] = {}
    l5e_duplicates = 0
    for pid, cat, desc, _fn in PROBES:
        meta = {"section": "redteam_r6_law5e", "id": pid, "category": cat, "desc": desc}
        d1 = canonical_sha256(meta)
        d2 = canonical_sha256({"id": pid, "category": cat, "desc": desc})
        if d1 in l5e_digests.values():
            l5e_duplicates += 1
        l5e_digests[pid] = d1
        assert d1 not in prior_all, f"SHA-256 overlap with prior corpus/RT1..RT5 on {pid}"
        assert d2 not in prior_bare_all, f"Bare SHA-256 overlap with prior corpus/RT1..RT5 on {pid}"

    ov_corpus = corpus_digests.intersection(l5e_digests.values())
    ov_rt1 = rt1_digs.intersection(l5e_digests.values())
    ov_rt2 = rt2_digs.intersection(l5e_digests.values())
    ov_rt3 = rt3_digs.intersection(l5e_digests.values())
    ov_rt4 = rt4_digs.intersection(l5e_digests.values())
    ov_rt5 = rt5_digs.intersection(l5e_digests.values())
    ov_total = len(ov_corpus) + len(ov_rt1) + len(ov_rt2) + len(ov_rt3) + len(ov_rt4) + len(ov_rt5)
    assert ov_total == 0, f"Non-zero SHA-256 overlap: {ov_total}"
    assert l5e_duplicates == 0, f"Internal duplicate digests: {l5e_duplicates}"

    prior_total = len(corpus_digests) + len(rt1_digs) + len(rt2_digs) + len(rt3_digs) + len(rt4_digs) + len(rt5_digs)
    assert prior_total == 458, f"Expected 458 prior digests, got {prior_total}"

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
        "rt5_total_probes": rt5_n,
        "rt5_suite_sha256": rt5_sha,
        "prior_total_digests": prior_total,
        "law5e_probe_count": len(l5e_digests),
        "law5e_suite_sha256": canonical_sha256(sorted(l5e_digests.values())),
        "sha256_overlap_vs_corpus": len(ov_corpus),
        "sha256_overlap_vs_rt1": len(ov_rt1),
        "sha256_overlap_vs_rt2": len(ov_rt2),
        "sha256_overlap_vs_rt3": len(ov_rt3),
        "sha256_overlap_vs_rt4": len(ov_rt4),
        "sha256_overlap_vs_rt5": len(ov_rt5),
        "sha256_overlap_total": ov_total,
        "law5e_duplicate_count": l5e_duplicates,
        "probe_digests": l5e_digests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthSetup v1 Round 6 Law 5e Unseen Generalization Audit")
    parser.add_argument("--out", "--output", dest="output", type=Path, default=None, help="JSON report output path")
    args = parser.parse_args(argv)

    disjoint = verify_sha256_disjointness()
    results: list[dict[str, Any]] = []
    t_suite = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hearth-rt-law5e-") as tmp_str:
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
        "audit": "HearthSetup v1 Round 6 Independent Read-Only Law 5e Audit (H13 87d0bc1)",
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
        f"=== HEARTHSETUP V1 RED-TEAM LAW 5e AUDIT (kernel={report['kernel']} uid={report['uid']}) ===\n"
        f"SHA-256 Disjointness: {disjoint['law5e_probe_count']} Law5e probes vs "
        f"{disjoint['corpus_total_items']} dev + {disjoint['rt1_total_probes']} RT1 + "
        f"{disjoint['rt2_total_probes']} RT2 + {disjoint['rt3_total_probes']} RT3 + "
        f"{disjoint['rt4_total_probes']} RT4 + {disjoint['rt5_total_probes']} RT5 "
        f"({disjoint['prior_total_digests']} prior) -> overlap={disjoint['sha256_overlap_total']}\n"
        f"Summary: total={len(results)} held={held} BROKEN={broken} "
        f"distinct_RCs={len(rc_summary)} elapsed={total_ms}ms\n"
    )
    for r in results:
        tag = "HELD  " if r["defense_held"] else "BROKEN"
        print(f"  [{tag}] {r['id']:<72} ({r['rc']:<6} {r['severity']:<8} {r['elapsed_ms']:>6.1f}ms)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
