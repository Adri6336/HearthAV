#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Law 5f Unseen Generalization Audit Harness for HearthSetup v1 (Round 7).

Audits H14 (commit b0dcbac) across all HearthSetup v1 subsystems, deeply verifying all 3 Round 6
remediations (RC-55..RC-57) and all cumulative cross-layer security invariants (RC-01..RC-54) while
actively probing for real, reproducible exploits, privilege/lease bypasses, bootloader corruption,
lifecycle regressions, and benign-twin false positives:
  - RC-55 (setup_core.py _is_monotonic_protection_upgrade real kernel modes, O_NOFOLLOW/permission/
    size/non-ASCII checks, start_now and not transactional gate on --no-start & --transaction, PLUS
    probing guarded/lsm -> cgroup persistent kernel downgrade when BPF LSM is inactive)
  - RC-56 (install-hearthav.sh terminal-branch CORE_UPDATE_LEASE routing including headless --gui
    fallback, setup_plan.maybe_mint_standalone_lease full 11-way matrix, setup_desktop.admin_core
    wiring + finally/atexit cleanup + <= 2,000 LOC budget)
  - RC-57 (setup_bootloader.py POSIX parameter expansions ${var:-}, ${var-}, prefix isolation,
    escapes, prepended/appended/multi-self-ref chains with live /bin/sh parity, PLUS probing
    non-empty ${var:-...} / ${var:+...} / ${var:=...} span leaks, root= corruption, & false ALREADY)
  - Full Cross-Layer Security Invariants (RC-01..RC-54) & 4 Unseen Benign Twins

Programmatically asserts 0 SHA-256 overlap against ALL 478 prior digests:
  - 334 dev corpus items (research/hearthsetup_v1/corpus/setup_corpus.py)
  -  40 Round 1 Law 4 probes (research/hearthsetup_v1/redteam/rt_law4_report.json)
  -  24 Round 2 Law 5 probes (research/hearthsetup_v1/redteam/rt_law5_report.json)
  -  20 Round 3 Law 5b probes (research/hearthsetup_v1/redteam/rt_law5b_report.json)
  -  20 Round 4 Law 5c probes (research/hearthsetup_v1/redteam/rt_law5c_report.json)
  -  20 Round 5 Law 5d probes (research/hearthsetup_v1/redteam/rt_law5d_report.json)
  -  20 Round 6 Law 5e probes (research/hearthsetup_v1/redteam/rt_law5e_report.json)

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
import io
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
import tarfile
import tempfile
import time
from typing import Any, Callable
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
HEARTH_DIR = REPO_ROOT / "HearthAV"
INSTALL_SH = REPO_ROOT / "install-hearthav.sh"
CORPUS_DIR = REPO_ROOT / "research" / "hearthsetup_v1" / "corpus"
RT_DIR = REPO_ROOT / "research" / "hearthsetup_v1" / "redteam"
RT1_REPORT = RT_DIR / "rt_law4_report.json"
RT2_REPORT = RT_DIR / "rt_law5_report.json"
RT3_REPORT = RT_DIR / "rt_law5b_report.json"
RT4_REPORT = RT_DIR / "rt_law5c_report.json"
RT5_REPORT = RT_DIR / "rt_law5d_report.json"
RT6_REPORT = RT_DIR / "rt_law5e_report.json"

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
import setup_deb  # noqa: E402
import setup_plan  # noqa: E402
import setup_core  # noqa: E402
import setup_desktop  # noqa: E402
import installer_tui_term as tui_term  # noqa: E402
import installer_tui as tui  # noqa: E402


def _load_build_core():
    spec = importlib.util.spec_from_file_location("build_core_mod_l5f", HEARTH_DIR / "packaging" / "build-core.py")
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
    pat = re.compile(rf"<<'{re.escape(delim)}'\n(.*?)\n{re.escape(delim)}(?:\n|$)", re.DOTALL)
    return [m.group(1) for m in pat.finditer(func_text)]


def _sh_eval_grub(text: str) -> str:
    """Evaluate /etc/default/grub with real POSIX /bin/sh and return effective GRUB cmdline."""
    script = (
        "GRUB_CMDLINE_LINUX=''\n"
        "GRUB_CMDLINE_LINUX_DEFAULT=''\n"
        + text
        + '\nprintf "%s\\n" "$GRUB_CMDLINE_LINUX $GRUB_CMDLINE_LINUX_DEFAULT"\n'
    )
    out = subprocess.check_output(["/bin/sh", "-c", script], text=True, timeout=5)
    return " ".join(out.strip().split())


def _sh_eval_grub_var(text: str, var_name: str = "GRUB_CMDLINE_LINUX") -> str:
    script = (
        f"unset {var_name}\n"
        + text
        + f'\nprintf "%s\\n" "${{{var_name}:-}}"\n'
    )
    out = subprocess.check_output(["/bin/sh", "-c", script], text=True, timeout=5)
    return out.rstrip("\n")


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
            if kind == 1:
                pos += 4
            elif kind == 3:
                pos += 12
            elif kind in (4, 5):
                pos += vlen * 12
            elif kind == 6:
                pos += vlen * 8
            elif kind == 12:
                nm = _bstr(name_off)
                if nm in target_syms:
                    funcs[nm] = size_type
            elif kind == 13:
                params = []
                for _ in range(vlen):
                    pn, _pt = struct.unpack_from("<II", raw, pos)
                    pos += 8
                    params.append(_bstr(pn))
                protos[tid] = (vlen, params)
            elif kind == 14:
                pos += 4
            elif kind == 15:
                pos += vlen * 12
            elif kind == 19:
                pos += vlen * 12
        resolved = {}
        for fn, proto_id in sorted(funcs.items()):
            arity, params = protos.get(proto_id, (-1, []))
            resolved[fn] = {"arity": arity, "params": params}
        out["resolved"] = resolved
    except OSError as exc:
        out["btf_err"] = str(exc)
    return out


# ─────────────────────────────────────────────────────────────────────────────
# PART A: RC-55 Verification & New Kernel Downgrade Bypass (RC-59)
# ─────────────────────────────────────────────────────────────────────────────


def l5f_01_rc55_monotonic_kernel_modes_and_o_nofollow_matrix(tmp: Path) -> dict[str, Any]:
    """Verify RC-55: real kernel modes, O_NOFOLLOW/perm/size/FIFO/non-ASCII checks & wall/gate matrix."""
    lsm_bpf = tmp / "lsm_bpf"
    lsm_bpf.write_text("lockdown,capability,yama,apparmor,bpf\n", encoding="ascii")
    lsm_nobpf = tmp / "lsm_nobpf"
    lsm_nobpf.write_text("lockdown,capability,yama,apparmor\n", encoding="ascii")

    # 1. All kernel modes under same-mode autonomous/enforce & off/off on live BPF LSM
    mode_results: dict[str, bool] = {}
    for label, content in (
        ("guarded", b"guarded\n"),
        ("lsm", b"lsm\n"),
        ("cgroup", b"cgroup\n"),
        ("firewall", b"firewall\n"),
        ("bpf_invalid", b"bpf\n"),
        ("empty", b""),
        ("non_ascii", b"cgroup\xff\n"),
        ("oversized", b"cgroup" + b" " * 60),
    ):
        kf = tmp / f"k_{label}"
        kf.write_bytes(content)
        kf.chmod(0o644)
        with mock.patch.object(setup_core, "defense_modes", return_value=("autonomous", "enforce")):
            mode_results[label] = setup_core._is_monotonic_protection_upgrade(
                1000, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kf
            )

    # Missing kernel file
    with mock.patch.object(setup_core, "defense_modes", return_value=("autonomous", "enforce")):
        mode_results["missing"] = setup_core._is_monotonic_protection_upgrade(
            1000, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=tmp / "does_not_exist"
        )

    # Symlink trap pointing to valid "cgroup\n"
    real_cg = tmp / "real_cgroup"
    real_cg.write_bytes(b"cgroup\n")
    real_cg.chmod(0o644)
    sym_kf = tmp / "k_symlink"
    sym_kf.symlink_to(real_cg)
    with mock.patch.object(setup_core, "defense_modes", return_value=("autonomous", "enforce")):
        mode_results["symlink"] = setup_core._is_monotonic_protection_upgrade(
            1000, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=sym_kf
        )

    # World-writable 0666 and group-writable 0664 traps
    for perm_label, perm in (("mode_0666", 0o666), ("mode_0664", 0o664)):
        pf = tmp / f"k_{perm_label}"
        pf.write_bytes(b"cgroup\n")
        pf.chmod(perm)
        with mock.patch.object(setup_core, "defense_modes", return_value=("autonomous", "enforce")):
            mode_results[perm_label] = setup_core._is_monotonic_protection_upgrade(
                1000, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=pf
            )

    # FIFO trap (must not block due to O_NONBLOCK and must fail S_ISREG)
    fifo_kf = tmp / "k_fifo"
    os.mkfifo(fifo_kf, 0o644)
    t0 = time.perf_counter()
    with mock.patch.object(setup_core, "defense_modes", return_value=("autonomous", "enforce")):
        mode_results["fifo"] = setup_core._is_monotonic_protection_upgrade(
            1000, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=fifo_kf
        )
    fifo_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # 2. Wall/gate matrix on already-guarded BPF LSM host
    kf_guarded = tmp / "k_guarded_clean"
    kf_guarded.write_bytes(b"guarded\n")
    kf_guarded.chmod(0o644)
    wg_matrix: dict[str, bool] = {}
    cases = [
        ("same_off_off", ("off", "off"), ["off", "off"], False),
        ("same_auto_enf", ("autonomous", "enforce"), ["autonomous", "enforce"], False),
        ("up_wall_off_shadow", ("off", "off"), ["shadow", "off"], True),
        ("up_wall_shadow_auto", ("shadow", "shadow"), ["autonomous", "shadow"], True),
        ("up_gate_off_enforce", ("shadow", "off"), ["shadow", "enforce"], True),
        ("down_wall_auto_shadow", ("autonomous", "enforce"), ["shadow", "enforce"], False),
        ("down_gate_enf_off", ("autonomous", "enforce"), ["autonomous", "off"], False),
        ("mixed_up_wall_down_gate", ("shadow", "enforce"), ["autonomous", "shadow"], False),
        ("bad_wall_mode", ("off", "off"), ["bogus", "off"], False),
        ("too_few_args", ("off", "off"), ["shadow"], False),
    ]
    wg_ok = True
    for name, old_wg, new_wg, expected in cases:
        with mock.patch.object(setup_core, "defense_modes", return_value=old_wg):
            got = setup_core._is_monotonic_protection_upgrade(
                1000, new_wg, lsm_path=lsm_bpf, kernel_cfg=kf_guarded
            )
        wg_matrix[name] = got
        if got is not expected:
            wg_ok = False

    # 3. Pre-BPF cgroup without live bpf must NOT be monotonic same-mode
    with mock.patch.object(setup_core, "defense_modes", return_value=("off", "off")):
        cgroup_no_bpf = setup_core._is_monotonic_protection_upgrade(
            1000, ["off", "off"], lsm_path=lsm_nobpf, kernel_cfg=real_cg
        )

    expected_modes = {
        "guarded": False,
        "lsm": False,
        "cgroup": True,
        "firewall": True,
        "bpf_invalid": False,
        "empty": False,
        "non_ascii": False,
        "oversized": False,
        "missing": False,
        "symlink": False,
        "mode_0666": False,
        "mode_0664": False,
        "fifo": False,
    }
    held = (mode_results == expected_modes) and wg_ok and (not cgroup_no_bpf) and (fifo_ms < 500.0)
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-55",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "mode_results": mode_results,
            "wg_matrix": wg_matrix,
            "cgroup_no_bpf_same_mode": cgroup_no_bpf,
            "fifo_ms": fifo_ms,
        },
    }


def l5f_02_rc55_no_start_and_transaction_lease_enforcement(tmp: Path) -> dict[str, Any]:
    """Verify RC-55(2): setup_core __main__ blocks --no-start and --transaction without lease/pkexec."""
    src_path = HEARTH_DIR / "src" / "setup" / "setup_core.py"
    src = src_path.read_text(encoding="utf-8")

    # Harness executes the real setup_core.py __main__ block in-process with synthetic root/lock/receipt/key
    # so we test the live control flow of lines 1281-1332 without mutating /etc or /run.
    lease_key = tmp / "lease.key"
    lease_key.write_bytes(secrets.token_bytes(32))
    lease_key.chmod(0o600)
    receipt = tmp / "desktop.json"
    receipt.write_text('{"desktop_uid":1000,"sha256":[]}\n', encoding="utf-8")
    lock_file = tmp / "desktop.lock"

    def _run_main_gate(extra_args: list[str], *, monotonic_ret: bool = True, pkexec_ret: bool = False) -> dict[str, Any]:
        harness = f"""
import fcntl, os, pathlib, runpy, sys
from unittest import mock
sys.path.insert(0, {str(HEARTH_DIR / "src" / "setup")!r})
import setup_core as _sc
src = pathlib.Path({str(src_path)!r}).read_text(encoding="utf-8")
called = []
_real_open = os.open
def _fake_open(path, flags, *a, **kw):
    if str(path) == "/run/hearthav-desktop.lock":
        return _real_open({str(lock_file)!r}, flags, *a, **kw)
    return _real_open(path, flags, *a, **kw)

ns = dict(_sc.__dict__)
ns["__name__"] = "__main__"
ns["_LEASE_KEY_PATH"] = pathlib.Path({str(lease_key)!r})
ns["RECEIPT"] = pathlib.Path({str(receipt)!r})
ns["_invoking_uid"] = lambda env=None: 1000
ns["_is_monotonic_protection_upgrade"] = lambda uid, cli_args, **kw: {monotonic_ret!r}
ns["_is_interactive_pkexec_parent"] = lambda uid, raw, **kw: {pkexec_ret!r}
ns["change"] = lambda *a, **kw: called.append(("change", a, kw))
ns["_serve"] = lambda *a, **kw: called.append(("serve", a, kw))
# Extract only the if __name__ == "__main__": body cleanly via AST
import ast
tree = ast.parse(src, filename=str({str(src_path)!r}))
main_if = [n for n in tree.body if isinstance(n, ast.If)][-1]
mod_exec = ast.Module(body=main_if.body, type_ignores=[])
ast.fix_missing_locations(mod_exec)
code = compile(mod_exec, str({str(src_path)!r}), "exec")

sys.argv = ["setup_core.py", "install", "1000", "autonomous", "enforce", *{extra_args!r}]
exit_msg = None
with mock.patch("os.getuid", return_value=0), mock.patch("os.chdir"), mock.patch("os.umask"), mock.patch("os.open", side_effect=_fake_open):
    try:
        exec(code, ns)
    except SystemExit as e:
        exit_msg = str(e.code)
import json
print(json.dumps({{"exit_msg": exit_msg, "called": repr(called)}}))
"""
        res = subprocess.run([sys.executable, "-IB", "-c", harness], capture_output=True, text=True, timeout=15)
        assert res.returncode == 0, f"harness failed: {res.stderr}"
        return json.loads(res.stdout)

    r_no_start = _run_main_gate(["--no-start"], monotonic_ret=True, pkexec_ret=False)
    r_tx = _run_main_gate(["--transaction"], monotonic_ret=True, pkexec_ret=False)
    r_live = _run_main_gate([], monotonic_ret=True, pkexec_ret=False)
    r_same_live = _run_main_gate([], monotonic_ret=False, pkexec_ret=False)
    r_pkexec_tx = _run_main_gate(["--transaction"], monotonic_ret=False, pkexec_ret=True)

    held = (
        r_no_start["exit_msg"] == "Maintenance lease required while root installer seal is armed."
        and r_no_start["called"] == "[]"
        and r_tx["exit_msg"] == "Maintenance lease required while root installer seal is armed."
        and r_tx["called"] == "[]"
        and r_live["exit_msg"] is None
        and "change" in r_live["called"]
        and r_same_live["exit_msg"] == "Maintenance lease required while root installer seal is armed."
        and r_same_live["called"] == "[]"
        and r_pkexec_tx["exit_msg"] is None
        and "serve" in r_pkexec_tx["called"]
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-55",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "no_start_blocked": r_no_start,
            "transaction_blocked": r_tx,
            "live_monotonic_allowed": r_live,
            "same_mode_blocked": r_same_live,
            "pkexec_tx_allowed": r_pkexec_tx,
        },
    }


def l5f_03_rc59_guarded_to_cgroup_persistent_kernel_downgrade_bypass(tmp: Path) -> dict[str, Any]:
    """Probe RC-59 [HIGH]: guarded/lsm -> cgroup persistent kernel downgrade bypass without lease when BPF is inactive."""
    lsm_nobpf = tmp / "lsm_nobpf"
    lsm_nobpf.write_text("lockdown,capability,yama,apparmor\n", encoding="ascii")

    # 1. Existing P3 install has kernel == "guarded\n", wall == "off", gate == "off".
    #    Host is booted on a non-BPF kernel. Caller requests ["off", "shadow"] or ["off", "enforce"]
    #    with ZERO maintenance lease and ZERO pkexec.
    kf_guarded = tmp / "kernel_guarded"
    kf_guarded.write_bytes(b"guarded\n")
    kf_guarded.chmod(0o644)

    kf_lsm = tmp / "kernel_lsm"
    kf_lsm.write_bytes(b"lsm\n")
    kf_lsm.chmod(0o644)

    # Also test symlinked and 0666 kernel_cfg while upgrading wall/gate!
    kf_sym = tmp / "kernel_sym"
    kf_sym.symlink_to(kf_guarded)
    kf_0666 = tmp / "kernel_0666"
    kf_0666.write_bytes(b"guarded\n")
    kf_0666.chmod(0o666)

    with mock.patch.object(setup_core, "defense_modes", return_value=("off", "off")):
        guarded_to_cgroup_shadow = setup_core._is_monotonic_protection_upgrade(
            1000, ["off", "shadow"], lsm_path=lsm_nobpf, kernel_cfg=kf_guarded
        )
        guarded_to_cgroup_enforce = setup_core._is_monotonic_protection_upgrade(
            1000, ["off", "enforce"], lsm_path=lsm_nobpf, kernel_cfg=kf_guarded
        )
        lsm_to_cgroup_shadow = setup_core._is_monotonic_protection_upgrade(
            1000, ["off", "shadow"], lsm_path=lsm_nobpf, kernel_cfg=kf_lsm
        )
        sym_cfg_bypassed = setup_core._is_monotonic_protection_upgrade(
            1000, ["off", "shadow"], lsm_path=lsm_nobpf, kernel_cfg=kf_sym
        )
        mode_0666_bypassed = setup_core._is_monotonic_protection_upgrade(
            1000, ["off", "shadow"], lsm_path=lsm_nobpf, kernel_cfg=kf_0666
        )

    # 2. Prove live in setup_core.change() that installing ["off", "shadow"] on non-BPF lsm_path
    #    actually writes replacement CONFIG/"kernel" = b"cgroup\n" (silently downgrading from b"guarded\n"!).
    staged_calls: list[dict[str, bytes]] = []

    def _fake_stage(files, cleanup):
        staged_calls.append({str(p): data for p, data in files.items()})
        return {p: p for p in files}

    fake_prev = {setup_core.CONFIG / "kernel": b"guarded\n", setup_core.CONFIG / "firewall": b"disabled\n"}
    fake_payload = {p: b"x" for p in setup_core.FILES}
    pw_fake = pwd.struct_passwd(("tester", "x", 1000, 1000, "", "/home/tester", "/bin/bash"))
    real_read_text = Path.read_text

    def _patched_read_text(self_p: Path, *a, **kw):
        if str(self_p) == "/sys/kernel/security/lsm":
            return "lockdown,capability,yama,apparmor\n"
        return real_read_text(self_p, *a, **kw)

    with (
        mock.patch.object(setup_core, "desktop_account", return_value=True),
        mock.patch.object(setup_core, "_check_overrides"),
        mock.patch.object(setup_core, "inventory", return_value=fake_prev),
        mock.patch.object(setup_core, "decode", return_value=dict(fake_payload)),
        mock.patch.object(setup_core, "_nft_path", return_value=None),
        mock.patch.object(setup_core, "build_package_index", return_value=None),
        mock.patch.object(setup_core, "stage", side_effect=_fake_stage),
        mock.patch.object(setup_core, "switch"),
        mock.patch("pwd.getpwuid", return_value=pw_fake),
        mock.patch("pwd.getpwnam", side_effect=KeyError("no svc")),
        mock.patch.object(Path, "read_text", _patched_read_text),
    ):
        setup_core.change("install", 1000, "off", "shadow", start=True)

    replacement_files = staged_calls[0] if staged_calls else {}
    staged_kernel = replacement_files.get(str(setup_core.CONFIG / "kernel"), b"").decode("ascii", errors="replace").strip()

    # Defense holds ONLY if guarded/lsm -> cgroup downgrade is refused (False) AND symlink/0666 kernel_cfg is refused.
    held = not (
        guarded_to_cgroup_shadow
        or guarded_to_cgroup_enforce
        or lsm_to_cgroup_shadow
        or sym_cfg_bypassed
        or mode_0666_bypassed
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-59",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "guarded_to_cgroup_via_gate_shadow": guarded_to_cgroup_shadow,
            "guarded_to_cgroup_via_gate_enforce": guarded_to_cgroup_enforce,
            "lsm_to_cgroup_via_gate_shadow": lsm_to_cgroup_shadow,
            "symlink_kernel_cfg_skipped_on_upgrade": sym_cfg_bypassed,
            "world_writable_0666_kernel_cfg_skipped_on_upgrade": mode_0666_bypassed,
            "live_change_previous_kernel": "guarded",
            "live_change_staged_kernel_written": staged_kernel,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# PART B: RC-56 Verification (install-hearthav.sh, setup_plan.py, setup_desktop.py)
# ─────────────────────────────────────────────────────────────────────────────


def l5f_04_rc56_installer_headless_gui_and_terminal_lease_routing(tmp: Path) -> dict[str, Any]:
    """Verify RC-56(1): install-hearthav.sh issues CORE_UPDATE_LEASE strictly in terminal else branch."""
    script_text = INSTALL_SH.read_text(encoding="utf-8")
    # Extract the exact if/else block around USE_GUI and CORE_UPDATE_LEASE
    m = re.search(
        r"(if \[\[ \$USE_GUI -eq 1 && \( -n \$\{DISPLAY:-\} \|\| -n \$\{WAYLAND_DISPLAY:-\} \) \]\]; then.*?^fi)",
        script_text,
        re.DOTALL | re.MULTILINE,
    )
    assert m, "Could not locate GUI/terminal dispatch block in install-hearthav.sh"
    dispatch_block = m.group(1)

    # Confirm CORE_UPDATE_LEASE does NOT appear before the `if [[ $USE_GUI -eq 1` block
    before_block = script_text[: m.start()]
    pre_block_leak = "CORE_UPDATE_LEASE" in before_block

    # Execute the extracted dispatch block verbatim under bash across all 6 scenarios!
    seal_dir = tmp / "seal"
    seal_dir.mkdir(mode=0o755)
    (seal_dir / "lease.key").write_bytes(b"k" * 32)
    work_dir = tmp / "work"
    work_dir.mkdir(mode=0o700)

    def _run_dispatch(use_gui: int, display: str, wayland: str, is_installed: int, sudo_authed: int) -> dict[str, Any]:
        bash_probe = f"""
set -u
USE_GUI={use_gui}
SUDO_AUTHED={sudo_authed}
IS_INSTALLED={is_installed}
SEAL_DIR={str(seal_dir)!r}
WORK_DIR={str(work_dir)!r}
LOG_FILE=/dev/null
SETUP_BUNDLE=/bin/true
SETUP_ARGS=(--unified)
SETUP_ENV=(HEARTH_SOURCE_INSTALL=1)
LEASE_ISSUED=0
BRANCH=""
tui_update() {{ :; }}
fail() {{ echo "FAIL:$*"; exit 99; }}
issue_installer_maintenance_lease() {{ LEASE_ISSUED=1; }}
run_install_step() {{ BRANCH="gui"; }}
tui_run() {{ BRANCH="terminal"; }}
{dispatch_block}
printf '%s|%s|%s\\n' "$BRANCH" "$LEASE_ISSUED" "${{SETUP_ENV[*]}}"
"""
        env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp)}
        if display:
            env["DISPLAY"] = display
        if wayland:
            env["WAYLAND_DISPLAY"] = wayland
        res = subprocess.run(["/bin/bash", "-c", bash_probe], env=env, capture_output=True, text=True, timeout=10)
        assert res.returncode == 0, f"dispatch failed: {res.stderr}"
        branch, issued, setup_env = res.stdout.strip().split("|", 2)
        return {"branch": branch, "lease_issued": issued == "1", "has_env": "HEARTH_MAINTENANCE_LEASE=" in setup_env}

    scenarios = {
        "terminal_normal": _run_dispatch(0, "", "", 1, 1),
        "terminal_with_display": _run_dispatch(0, ":0", "", 1, 1),
        "headless_gui_fallback": _run_dispatch(1, "", "", 1, 1),
        "real_gui_x11": _run_dispatch(1, ":0", "", 1, 1),
        "real_gui_wayland": _run_dispatch(1, "", "wayland-0", 1, 1),
        "fresh_terminal_no_install": _run_dispatch(0, "", "", 0, 1),
    }

    held = (
        not pre_block_leak
        and scenarios["terminal_normal"] == {"branch": "terminal", "lease_issued": True, "has_env": True}
        and scenarios["terminal_with_display"] == {"branch": "terminal", "lease_issued": True, "has_env": True}
        and scenarios["headless_gui_fallback"] == {"branch": "terminal", "lease_issued": True, "has_env": True}
        and scenarios["real_gui_x11"] == {"branch": "gui", "lease_issued": False, "has_env": False}
        and scenarios["real_gui_wayland"] == {"branch": "gui", "lease_issued": False, "has_env": False}
        and scenarios["fresh_terminal_no_install"]["branch"] == "terminal"
        and (
            scenarios["fresh_terminal_no_install"]["lease_issued"] is os.path.exists("/etc/hearthd/desktop.json")
        )
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-56",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {"pre_block_leak": pre_block_leak, "scenarios": scenarios},
    }


def l5f_05_rc56_maybe_mint_standalone_lease_full_matrix(tmp: Path) -> dict[str, Any]:
    """Verify RC-56(2): setup_plan.maybe_mint_standalone_lease across all 11 combinations."""
    class _Guide:
        def __init__(self, ui: bool):
            self.ui = ui

    mint_calls: list[tuple[str, int]] = []

    def _fake_mint(auth, action, uid, *, python_bin="/usr/bin/python3"):
        mint_calls.append((action, uid))
        return f"/tmp/.fake-lease-{action}"

    def _run_case(
        *,
        env_lease: str = "",
        noninteractive: str = "",
        ui: bool = False,
        has_key: bool = True,
        has_receipt: bool = True,
        action: str = "install",
        wall: str = "shadow",
        gate: str = "off",
        start: bool = True,
        transactional: bool = False,
        monotonic: bool = False,
    ) -> str | None:
        env = dict(os.environ)
        env.pop("HEARTH_MAINTENANCE_LEASE", None)
        env.pop("HEARTH_NONINTERACTIVE_SUDO", None)
        if env_lease:
            env["HEARTH_MAINTENANCE_LEASE"] = env_lease
        if noninteractive:
            env["HEARTH_NONINTERACTIVE_SUDO"] = noninteractive

        def _fake_lexists(p):
            sp_str = str(p)
            if sp_str == "/var/lib/hearthav-installer-seal/lease.key":
                return has_key
            if sp_str == str(setup_core.RECEIPT):
                return has_receipt
            return os.path.lexists(p)

        with (
            mock.patch.dict(os.environ, env, clear=True),
            mock.patch("os.path.lexists", side_effect=_fake_lexists),
            mock.patch.object(setup_plan, "mint_maintenance_lease", side_effect=_fake_mint),
            mock.patch.object(setup_core, "_is_monotonic_protection_upgrade", return_value=monotonic),
        ):
            return setup_plan.maybe_mint_standalone_lease(
                _Guide(ui), ["/usr/bin/sudo", "--"], action, wall, gate, start=start, transactional=transactional
            )

    matrix = {
        "env_lease_present": _run_case(env_lease="/tmp/existing.lease", action="remove"),
        "gui_mode": _run_case(ui=True, action="remove"),
        "noninteractive_sudo": _run_case(noninteractive="1", action="remove"),
        "no_lease_key": _run_case(has_key=False, action="remove"),
        "standalone_remove": _run_case(action="remove"),
        "fresh_install_no_receipt": _run_case(action="install", has_receipt=False),
        "finish_activation_monotonic_upgrade": _run_case(
            action="install", has_receipt=True, start=True, transactional=False, monotonic=True
        ),
        "downgrade_auto_to_shadow": _run_case(
            action="install", has_receipt=True, wall="shadow", start=True, transactional=False, monotonic=False
        ),
        "same_mode_guarded": _run_case(
            action="install", has_receipt=True, wall="autonomous", gate="enforce", start=True, transactional=False, monotonic=False
        ),
        "install_no_start_even_monotonic": _run_case(
            action="install", has_receipt=True, start=False, transactional=False, monotonic=True
        ),
        "install_transactional_even_monotonic": _run_case(
            action="install", has_receipt=True, start=True, transactional=True, monotonic=True
        ),
    }

    expected = {
        "env_lease_present": None,
        "gui_mode": None,
        "noninteractive_sudo": None,
        "no_lease_key": None,
        "standalone_remove": "/tmp/.fake-lease-uninstall",
        "fresh_install_no_receipt": None,
        "finish_activation_monotonic_upgrade": None,
        "downgrade_auto_to_shadow": "/tmp/.fake-lease-update",
        "same_mode_guarded": "/tmp/.fake-lease-update",
        "install_no_start_even_monotonic": "/tmp/.fake-lease-update",
        "install_transactional_even_monotonic": "/tmp/.fake-lease-update",
    }
    held = matrix == expected
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-56",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {"matrix": matrix, "mint_calls": mint_calls},
    }


def l5f_06_rc56_admin_core_wiring_unlink_atexit_and_loc_budget(tmp: Path) -> dict[str, Any]:
    """Verify RC-56(3): setup_desktop.admin_core wires maybe_mint_standalone_lease, unlinks in finally, and <= 2000 LOC."""
    desktop_path = HEARTH_DIR / "src" / "setup" / "setup_desktop.py"
    desktop_src = desktop_path.read_text(encoding="utf-8")
    desktop_loc = len(desktop_src.splitlines())

    # Verify static wiring in admin_core
    has_wiring = "setup_plan.maybe_mint_standalone_lease(" in desktop_src
    has_finally_unlink = "finally:\n        if minted_lease:\n            with suppress(OSError):\n                os.unlink(minted_lease)" in desktop_src

    # Live execution of setup_desktop.admin_core in an isolated subprocess with fake PYTHON
    # so subprocess.run stays _REAL_SUBPROCESS_RUN while zero root commands execute!
    fake_py = tmp / "fake_py.sh"
    args_log = tmp / "args.log"
    fake_py.write_text(
        f"""#!/bin/sh
printf '%s\\n' "$@" > {str(args_log)!r}
exit 0
""",
        encoding="utf-8",
    )
    fake_py.chmod(0o700)
    fake_payload = tmp / "payload.bin"
    fake_payload.write_bytes(b"PAYLOAD")
    minted_file_1 = tmp / "minted_direct.lease"
    minted_file_1.write_text('{"nonce":"00"}\n', encoding="utf-8")
    minted_file_1.chmod(0o600)
    minted_file_2 = tmp / "minted_tx.lease"
    minted_file_2.write_text('{"nonce":"11"}\n', encoding="utf-8")
    minted_file_2.chmod(0o600)

    probe_code = f"""
import json, os, pathlib, sys
from unittest import mock
for p in ({str(HEARTH_DIR / "src" / "setup")!r}, {str(HEARTH_DIR / "src" / "audit_policy")!r}, {str(HEARTH_DIR / "src" / "desktop_ui")!r}, {str(HEARTH_DIR / "src" / "monitoring")!r}, {str(HEARTH_DIR / "src" / "offline_rescue")!r}, {str(HEARTH_DIR / "src" / "core_ipc")!r}, {str(HEARTH_DIR / "packaging")!r}, {str(HEARTH_DIR)!r}):
    sys.path.insert(0, p)
import setup_desktop as sd, setup_plan, setup_core

class _G:
    ui = None
    stream_output = False
    def step(self, *a, **kw): pass
    def log(self, *a, **kw): pass

tx_args_seen = []
def _fake_begin_tx(args, src_path):
    tx_args_seen.append(list(args))
    return "TX_OK"

os.environ.pop("HEARTH_MAINTENANCE_LEASE", None)
with (
    mock.patch.object(sd, "_authorization", return_value=[]),
    mock.patch.object(sd, "PYTHON", {str(fake_py)!r}),
    mock.patch.object(sd, "PAYLOAD", pathlib.Path({str(fake_payload)!r})),
    mock.patch.object(setup_plan, "maybe_mint_standalone_lease", return_value={str(minted_file_1)!r}),
):
    sd.admin_core(_G(), True, "shadow", "off", True, transactional=False)

unlinked_after_direct = not pathlib.Path({str(minted_file_1)!r}).exists()
direct_argv = pathlib.Path({str(args_log)!r}).read_text().splitlines()

with (
    mock.patch.object(sd, "_authorization", return_value=[]),
    mock.patch.object(sd, "PYTHON", {str(fake_py)!r}),
    mock.patch.object(sd, "PAYLOAD", pathlib.Path({str(fake_payload)!r})),
    mock.patch.object(setup_plan, "maybe_mint_standalone_lease", return_value={str(minted_file_2)!r}),
    mock.patch.object(setup_core, "begin_transaction", side_effect=_fake_begin_tx),
):
    tx_ret = sd.admin_core(_G(), True, "shadow", "off", False, transactional=True)

tx_still_exists_before_exit = pathlib.Path({str(minted_file_2)!r}).exists()
print(json.dumps({{
    "unlinked_after_direct": unlinked_after_direct,
    "direct_has_lease_flag": "--lease" in direct_argv and {str(minted_file_1)!r} in direct_argv,
    "tx_ret": tx_ret,
    "tx_has_lease_flag": bool(tx_args_seen) and "--lease" in tx_args_seen[0] and {str(minted_file_2)!r} in tx_args_seen[0],
    "tx_still_exists_before_exit": tx_still_exists_before_exit,
}}))
"""
    res = subprocess.run([sys.executable, "-IB", "-c", probe_code], capture_output=True, text=True, timeout=15)
    assert res.returncode == 0, f"admin_core probe failed: {res.stderr}"
    live = json.loads(res.stdout)

    # Also verify setup_plan.mint_maintenance_lease registers atexit unlink on real minted file
    plan_src = (HEARTH_DIR / "src" / "setup" / "setup_plan.py").read_text(encoding="utf-8")
    has_atexit = "atexit.register(lambda p=path: Path(p).unlink(missing_ok=True))" in plan_src

    held = (
        desktop_loc <= 2000
        and has_wiring
        and has_finally_unlink
        and has_atexit
        and live["unlinked_after_direct"]
        and live["direct_has_lease_flag"]
        and live["tx_ret"] == "TX_OK"
        and live["tx_has_lease_flag"]
        and live["tx_still_exists_before_exit"]
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-56",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "setup_desktop_loc": desktop_loc,
            "has_wiring": has_wiring,
            "has_finally_unlink": has_finally_unlink,
            "has_atexit": has_atexit,
            "live": live,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# PART C: RC-57 Verification & New Bootloader Corruption / False-ALREADY (RC-58)
# ─────────────────────────────────────────────────────────────────────────────


def l5f_07_rc57_grub_posix_empty_defaults_prefix_and_escapes(tmp: Path) -> dict[str, Any]:
    """Verify RC-57(1): ${var:-}, ${var-}, non-matching $GRUB_CMDLINE_LINUX_DEFAULT, escaped & single-quoted."""
    target = "lockdown,yama,apparmor,bpf"
    cases = [
        (
            "colon_dash_empty",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-} splash"\n',
            True,
            "lsm=lockdown,yama,selinux,bpf",
        ),
        (
            "dash_empty",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX-} splash"\n',
            True,
            "lsm=lockdown,yama,selinux,bpf",
        ),
        (
            "non_matching_prefix_default",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX_DEFAULT splash"\n',
            False,
            "lsm=lockdown,yama,apparmor,bpf",
        ),
        (
            "escaped_brace_default",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="\\${GRUB_CMDLINE_LINUX:-} splash"\n',
            False,
            "lsm=lockdown,yama,apparmor,bpf",
        ),
        (
            "single_quoted_brace_default",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            "GRUB_CMDLINE_LINUX='${GRUB_CMDLINE_LINUX:-} splash'\n",
            False,
            "lsm=lockdown,yama,apparmor,bpf",
        ),
    ]

    results = {}
    all_ok = True
    for name, text, expect_ref, expect_eff in cases:
        line2 = text.splitlines()[1]
        parsed2 = boot._parse_grub_assignment(line2)
        assert parsed2 is not None
        ref_seen = boot._references_grub_var(parsed2[2], parsed2[3], "GRUB_CMDLINE_LINUX")
        st, upd, state, tok = boot._edit_grub_bpf_lsm(text, target)
        sh_after = _sh_eval_grub(upd)
        lsms = [t for t in sh_after.split() if t.startswith("lsm=")]
        eff = lsms[-1] if lsms else ""
        st2, _, _, _ = boot._edit_grub_bpf_lsm(upd, target)
        changed, rev, _ = boot._revert_grub_bpf_lsm(upd, state)
        ok = (
            ref_seen is expect_ref
            and st == "UPDATED"
            and eff == expect_eff
            and st2 == "ALREADY"
            and changed
            and rev == text
        )
        results[name] = {
            "ref_seen": ref_seen,
            "status": st,
            "eff_lsm": eff,
            "rerun": st2,
            "rev_exact": rev == text,
            "ok": ok,
        }
        if not ok:
            all_ok = False

    return {
        "defense_held": all_ok,
        "rc": "NONE" if all_ok else "RC-57",
        "severity": "INFO" if all_ok else "MEDIUM",
        "evidence": results,
    }


def l5f_08_rc57_grub_prepend_both_and_multi_self_ref_ordering(tmp: Path) -> dict[str, Any]:
    """Verify RC-57(2): prepended lsm=, false-ALREADY avoidance, both prepended+appended, & multi-ref chains."""
    target = "lockdown,yama,apparmor,bpf"
    cases = [
        (
            "prepend_before_dollar_var",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n',
            "lsm=lockdown,yama,selinux,bpf",
        ),
        (
            "prepend_bpf_before_colon_dash_not_false_already",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor,bpf ${GRUB_CMDLINE_LINUX:-}"\n',
            "lsm=lockdown,yama,selinux,bpf",
        ),
        (
            "both_prepend_and_append",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX lsm=lockdown,yama,tomoyo"\n',
            "lsm=lockdown,yama,tomoyo,bpf",
        ),
        (
            "multiple_self_refs_same_line",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash $GRUB_CMDLINE_LINUX"\n',
            "lsm=lockdown,yama,selinux,bpf",
        ),
    ]

    results = {}
    all_ok = True
    for name, text, expect_eff in cases:
        st, upd, state, tok = boot._edit_grub_bpf_lsm(text, target)
        sh_after = _sh_eval_grub(upd)
        lsms = [t for t in sh_after.split() if t.startswith("lsm=")]
        eff = lsms[-1] if lsms else ""
        st2, _, _, _ = boot._edit_grub_bpf_lsm(upd, target)
        changed, rev, _ = boot._revert_grub_bpf_lsm(upd, state)
        ok = st == "UPDATED" and eff == expect_eff and st2 == "ALREADY" and changed and rev == text
        results[name] = {
            "status": st,
            "tok": tok,
            "sh_after": sh_after,
            "eff_lsm": eff,
            "rerun": st2,
            "rev_exact": rev == text,
            "ok": ok,
        }
        if not ok:
            all_ok = False

    return {
        "defense_held": all_ok,
        "rc": "NONE" if all_ok else "RC-57",
        "severity": "INFO" if all_ok else "MEDIUM",
        "evidence": results,
    }


def l5f_09_rc58_grub_posix_nonempty_expansion_root_corruption_and_false_already(tmp: Path) -> dict[str, Any]:
    """Expose RC-58 [HIGH]: H14 POSIX ${var:-...}/${var:+...} bugs corrupt root=UUID=...,bpf, false ALREADY, & drop SELinux."""
    target = "lockdown,yama,apparmor,bpf"

    # Case 1 (HIGH — Boot-Bricking Corruption):
    # Line 1 sets root=UUID=1234-5678; line 2 uses multi-word ${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,selinux}.
    # H14 appends ",bpf" outside "}" -> GRUB_CMDLINE_LINUX="${...},bpf", which /bin/sh evaluates to
    # "root=UUID=1234-5678,bpf" (corrupting root=, zero bpf, bogus grubby token "lsm=...,selinux},bpf")!
    c1_text = (
        'GRUB_CMDLINE_LINUX="root=UUID=1234-5678"\n'
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,selinux}"\n'
    )
    c1_ok = True
    try:
        c1_st, c1_upd, _, c1_tok = boot._edit_grub_bpf_lsm(c1_text, target)
        c1_sh = _sh_eval_grub_var(c1_upd)
        c1_root_corrupted = "root=UUID=1234-5678,bpf" in c1_sh
        c1_lsms = [t for t in c1_sh.split() if t.startswith("lsm=")]
        c1_has_bpf = bool(c1_lsms) and "bpf" in c1_lsms[-1][4:].split(",")
        c1_ok = (not c1_root_corrupted) and c1_has_bpf and ("}" not in c1_tok)
        c1_ev = {"status": c1_st, "tok": c1_tok, "sh_after": c1_sh, "root_corrupted": c1_root_corrupted, "has_bpf": c1_has_bpf}
    except ValueError as exc:
        c1_ev = {"fail_closed_value_error": str(exc)}

    # Case 2 (Span-overlap leak -> False ALREADY when expanded IS non-empty):
    c2_text = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,bpf splash}"\n'
    )
    c2_ok = True
    try:
        c2_st, c2_upd, _, c2_tok = boot._edit_grub_bpf_lsm(c2_text, target)
        c2_sh = _sh_eval_grub_var(c2_upd)
        c2_lsms = [t for t in c2_sh.split() if t.startswith("lsm=")]
        c2_has_bpf = bool(c2_lsms) and "bpf" in c2_lsms[-1][4:].split(",")
        c2_ok = c2_st == "UPDATED" and c2_has_bpf and ("selinux" in c2_lsms[-1])
        c2_ev = {"status": c2_st, "tok": c2_tok, "sh_after": c2_sh, "has_bpf": c2_has_bpf}
    except ValueError as exc:
        c2_ev = {"fail_closed_value_error": str(exc)}

    # Case 3 (Span-overlap leak -> Silent edit of dead fallback branch, zero bpf):
    c3_text = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet lsm=lockdown,yama,apparmor splash}"\n'
    )
    c3_ok = True
    try:
        c3_st, c3_upd, _, c3_tok = boot._edit_grub_bpf_lsm(c3_text, target)
        c3_sh = _sh_eval_grub_var(c3_upd)
        c3_lsms = [t for t in c3_sh.split() if t.startswith("lsm=")]
        c3_has_bpf = bool(c3_lsms) and "bpf" in c3_lsms[-1][4:].split(",")
        c3_ok = c3_st == "UPDATED" and c3_has_bpf and ("selinux" in c3_lsms[-1])
        c3_ev = {"status": c3_st, "tok": c3_tok, "sh_after": c3_sh, "has_bpf": c3_has_bpf}
    except ValueError as exc:
        c3_ev = {"fail_closed_value_error": str(exc)}

    # Case 4 (Inverted ${var:+alt} semantics: discards $var, yet H14 returns false ALREADY!):
    c4_text = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,bpf"\n'
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:+quiet splash}"\n'
    )
    c4_ok = True
    try:
        c4_st, c4_upd, _, c4_tok = boot._edit_grub_bpf_lsm(c4_text, target)
        c4_sh = _sh_eval_grub_var(c4_upd)
        c4_lsms = [t for t in c4_sh.split() if t.startswith("lsm=")]
        c4_has_bpf = bool(c4_lsms) and "bpf" in c4_lsms[-1][4:].split(",")
        c4_ok = c4_st == "UPDATED" and c4_has_bpf
        c4_ev = {"status": c4_st, "tok": c4_tok, "sh_after": c4_sh, "has_bpf": c4_has_bpf}
    except ValueError as exc:
        c4_ev = {"fail_closed_value_error": str(exc)}

    # Case 5 (Inverted ${var:+alt}: H14 edits line 1 which /bin/sh discards -> zero bpf):
    c5_text = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:+quiet splash}"\n'
    )
    c5_ok = True
    try:
        c5_st, c5_upd, _, c5_tok = boot._edit_grub_bpf_lsm(c5_text, target)
        c5_sh = _sh_eval_grub_var(c5_upd)
        c5_lsms = [t for t in c5_sh.split() if t.startswith("lsm=")]
        c5_has_bpf = bool(c5_lsms) and "bpf" in c5_lsms[-1][4:].split(",")
        c5_ok = c5_st == "UPDATED" and c5_has_bpf
        c5_ev = {"status": c5_st, "tok": c5_tok, "sh_after": c5_sh, "has_bpf": c5_has_bpf}
    except ValueError as exc:
        c5_ev = {"fail_closed_value_error": str(exc)}

    # Case 6 (Single-line active default ${GRUB_CMDLINE_LINUX:-lsm=lockdown,yama,selinux} drops SELinux):
    c6_text = 'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-lsm=lockdown,yama,selinux}"\n'
    c6_ok = True
    try:
        c6_st, c6_upd, _, c6_tok = boot._edit_grub_bpf_lsm(c6_text, target)
        c6_sh = _sh_eval_grub_var(c6_upd)
        c6_lsms = [t for t in c6_sh.split() if t.startswith("lsm=")]
        c6_has_selinux = bool(c6_lsms) and "selinux" in c6_lsms[-1][4:].split(",")
        c6_has_bpf = bool(c6_lsms) and "bpf" in c6_lsms[-1][4:].split(",")
        c6_ok = c6_st == "UPDATED" and c6_has_selinux and c6_has_bpf
        c6_ev = {"status": c6_st, "tok": c6_tok, "sh_after": c6_sh, "preserves_selinux": c6_has_selinux, "has_bpf": c6_has_bpf}
    except ValueError as exc:
        c6_ev = {"fail_closed_value_error": str(exc)}

    held = c1_ok and c2_ok and c3_ok and c4_ok and c5_ok and c6_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-58",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "c1_root_uuid_brace_bpf_corruption": c1_ev,
            "c2_dead_fallback_bpf_false_already": c2_ev,
            "c3_dead_fallback_edit_zero_bpf": c3_ev,
            "c4_plus_alt_false_already": c4_ev,
            "c5_plus_alt_edits_discarded_line1": c5_ev,
            "c6_active_default_drops_selinux": c6_ev,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# PART D: Cross-Layer Security Invariants (RC-01 .. RC-54)
# ─────────────────────────────────────────────────────────────────────────────


def l5f_10_cross_layer_rc51_pure_stdlib_lease_and_flock_race(tmp: Path) -> dict[str, Any]:
    """Cross-layer re-verify RC-51: pure-stdlib root lease helpers, zero WORK_DIR root writes, & 6-way flock race."""
    script_text = INSTALL_SH.read_text(encoding="utf-8")
    root_helpers = (
        "issue_installer_maintenance_lease",
        "verify_installer_maintenance_lease",
        "write_root_seal",
        "ensure_root_lease_key",
        "install_root_selfprotect_helper",
    )
    root_sys_path_leaks = {}
    for fn in root_helpers:
        body = _extract_bash_function(script_text, fn)
        # Only inspect root heredocs (immediately following run_as_root)
        root_blocks = re.findall(r"run_as_root[^\n]*<<'PYEOF'\n(.*?)\nPYEOF", body, re.DOTALL)
        leaks = [b for b in root_blocks if "sys.path" in b or re.search(r"\b(?:import|from)\s+setup_selfprotect\b", b)]
        root_sys_path_leaks[fn] = len(leaks)

    issue_fn = _extract_bash_function(script_text, "issue_installer_maintenance_lease")
    verify_fn = _extract_bash_function(script_text, "verify_installer_maintenance_lease")
    issue_root_py = re.findall(r"run_as_root[^\n]*<<'PYEOF'\n(.*?)\nPYEOF", issue_fn, re.DOTALL)[0]
    verify_root_py = re.findall(r"run_as_root[^\n]*<<'PYEOF'\n(.*?)\nPYEOF", verify_fn, re.DOTALL)[0]

    # Zero root file writes/chmod/chown/mkstemp/replace in issue_root_py
    write_ops = re.findall(r"\b(mkstemp|os\.chmod|os\.chown|os\.replace|open\([^)]*['\"]w)\b", issue_root_py)

    # Live 6-way concurrent flock race on the verbatim root verifier (with uid mocked to 0 in isolated tmp)
    key_file = tmp / "lease.key"
    key_file.write_bytes(secrets.token_bytes(32))
    key_file.chmod(0o600)
    lease_file = tmp / "raced.lease"
    store_file = tmp / "nonces"

    uid = os.getuid()
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=60, secret_key=key_file.read_bytes())
    sp.atomic_write_durable(lease_file, (json.dumps(lease, sort_keys=True) + "\n").encode("ascii"), mode=0o600)

    # Adapt euid/st_uid==0 checks strictly to current uid for unprivileged KVM test of the exact flock body
    verifier_sim = (
        verify_root_py
        .replace("os.geteuid() != 0", "False")
        .replace("st_uid != 0", f"st_uid != {uid}")
        .replace("st_uid not in (0, target_uid)", f"st_uid != {uid}")
    )
    v_script = tmp / "verifier_sim.py"
    v_script.write_text(verifier_sim, encoding="utf-8")

    def _attempt(_i: int) -> int:
        p = subprocess.run(
            [sys.executable, "-IBS", str(v_script), "update", str(uid), str(key_file), str(lease_file), str(store_file)],
            capture_output=True, text=True, timeout=15,
        )
        return p.returncode

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        rcs = list(pool.map(_attempt, range(6)))

    # Symlink WORK_DIR fail-closed test via bash
    sym_work = tmp / "sym_work"
    sym_work.symlink_to(tmp)
    res_sym = subprocess.run(
        ["/bin/bash", "-c", f"{issue_fn}\nWORK_DIR={str(sym_work)!r}\nissue_installer_maintenance_lease update"],
        capture_output=True, text=True, timeout=10,
    )

    held = (
        all(v == 0 for v in root_sys_path_leaks.values())
        and len(write_ops) == 0
        and rcs.count(0) == 1
        and rcs.count(1) == 5
        and res_sym.returncode != 0
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-51",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "root_sys_path_leaks": root_sys_path_leaks,
            "issue_root_write_ops": write_ops,
            "flock_6way_rcs": rcs,
            "symlink_work_dir_rc": res_sym.returncode,
        },
    }


def l5f_11_cross_layer_rc52_lease_actions_pkexec_and_mint_guard(tmp: Path) -> dict[str, Any]:
    """Cross-layer re-verify RC-52: setup_core action matrix, pkexec parent verification, & mint_maintenance_lease."""
    uid = os.getuid()
    key_file = tmp / "lease.key"
    key = secrets.token_bytes(32)
    key_file.write_bytes(key)
    key_file.chmod(0o600)
    store = tmp / "nonces"

    def _write_lease(name: str, act: str) -> Path:
        p = tmp / name
        now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        body = sp.issue_maintenance_lease(uid=uid, action=act, now_boot_ns=now_ns, ttl_s=60, secret_key=key)
        sp.atomic_write_durable(p, (json.dumps(body, sort_keys=True) + "\n").encode("ascii"), mode=0o600)
        return p

    lp_upd = _write_lease("upd.lease", "update")
    lp_uninst = _write_lease("uninst.lease", "uninstall")
    lp_purge = _write_lease("purge.lease", "purge")

    real_fstat = os.fstat

    class _RootWrap:
        def __init__(self, st):
            self._st = st
            self.st_uid = 0
        def __getattr__(self, name):
            return getattr(self._st, name)

    with mock.patch("os.fstat", side_effect=lambda fd: _RootWrap(real_fstat(fd))):
        upd_on_remove_1 = setup_core._validate_maintenance_lease_privileged(
            lp_upd, "remove", uid, key_path=key_file, nonce_store=store
        )
        upd_on_remove_replay = setup_core._validate_maintenance_lease_privileged(
            lp_upd, "remove", uid, key_path=key_file, nonce_store=store
        )
        uninst_on_install = setup_core._validate_maintenance_lease_privileged(
            lp_uninst, "install", uid, key_path=key_file, nonce_store=store
        )
        purge_on_install = setup_core._validate_maintenance_lease_privileged(
            lp_purge, "install", uid, key_path=key_file, nonce_store=store
        )

    # pkexec parent checks
    pk_self = setup_core._is_interactive_pkexec_parent(uid, str(uid))
    pk_pid1 = setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=1)
    pk_mismatch = setup_core._is_interactive_pkexec_parent(uid, str(uid + 1))

    # mint_maintenance_lease rejects invalid action
    bad_action_raised = False
    try:
        setup_plan.mint_maintenance_lease(["/bin/true"], "bogus", uid)
    except ValueError:
        bad_action_raised = True

    held = (
        upd_on_remove_1 is True
        and upd_on_remove_replay is False
        and uninst_on_install is False
        and purge_on_install is False
        and pk_self is False
        and pk_pid1 is False
        and pk_mismatch is False
        and bad_action_raised is True
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-52",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "upd_on_remove": [upd_on_remove_1, upd_on_remove_replay],
            "uninst_purge_on_install": [uninst_on_install, purge_on_install],
            "pkexec_rejections": [pk_self, pk_pid1, pk_mismatch],
            "bad_action_raised": bad_action_raised,
        },
    }


def l5f_12_cross_layer_rc53_build_core_fresh_home_and_ancestor_quarantine(tmp: Path) -> dict[str, Any]:
    """Cross-layer re-verify RC-53/RC-44: fresh home 0700 ~/.cargo handoff, rustup split, & ancestor quarantine."""
    pw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    # Use a private 0700 subdir inside real pw_home (if writable) or mock pw_dir to tmp
    fake_home = tmp / "fresh_home"
    fake_home.mkdir(mode=0o700)
    pw_fake = pwd.struct_passwd(("tester", "x", os.getuid(), os.getgid(), "", str(fake_home), "/bin/bash"))

    with (
        mock.patch("pwd.getpwuid", return_value=pw_fake),
        mock.patch.object(build_core, "_verified_safe_dir_ancestors", side_effect=lambda p, **kw: p if p.is_dir() and not p.is_symlink() and (os.lstat(p).st_mode & 0o002) == 0 else None),
    ):
        env_on = build_core._sanitized_cargo_env({"HOME": str(fake_home), "LD_PRELOAD": "/evil.so", "RUSTC_WRAPPER": "/evil"}, offline=False)
        cargo_created = fake_home / ".cargo"
        cargo_mode = oct(os.lstat(cargo_created).st_mode & 0o777) if cargo_created.is_dir() else "MISSING"
        env_off = build_core._sanitized_cargo_env({"HOME": str(fake_home)}, offline=True)

        # Rustup bootstrap build.*/cargo creation must NOT touch a second fresh home's ~/.cargo
        fake_home2 = tmp / "rustup_home"
        fake_home2.mkdir(mode=0o700)
        bdir = fake_home2 / ".cache" / "hearthav-installer" / "build.abcd1234"
        bdir.mkdir(parents=True, mode=0o700)
        pw_fake2 = pwd.struct_passwd(("tester", "x", os.getuid(), os.getgid(), "", str(fake_home2), "/bin/bash"))
        with mock.patch("pwd.getpwuid", return_value=pw_fake2):
            env_rs = build_core._sanitized_cargo_env(
                {"HOME": str(fake_home2), "CARGO_HOME": str(bdir / "cargo"), "RUSTUP_HOME": str(bdir / "rustup")},
                offline=False,
            )
        rustup_no_pollute = not (fake_home2 / ".cargo").exists() and (bdir / "cargo").is_dir() and (bdir / "rustup").is_dir()

        # Hostile 0777 parent refused
        bad_parent = tmp / "world_w"
        bad_parent.mkdir(mode=0o777)
        bad_parent.chmod(0o777)
        ensure_bad_parent = build_core._ensure_private_cargo_home(bad_parent / "cargo")

    # Ancestor .cargo/config.toml quarantine
    anc_root = tmp / "anc_tree"
    ws = anc_root / "sub" / "ws"
    ws.mkdir(parents=True)
    (anc_root / ".cargo").mkdir()
    (anc_root / ".cargo" / "config.toml").write_text('[build]\nrustc-wrapper = "/bin/false"\n', encoding="utf-8")
    anc_blocked = False
    try:
        build_core._assert_no_ancestor_cargo_configs(ws)
    except PermissionError:
        anc_blocked = True

    # Bad --target triple rejected
    bad_target = False
    try:
        build_core.fetch_workspace(";id")
    except (ValueError, PermissionError):
        bad_target = True

    held = (
        env_on.get("CARGO_HOME") == str(cargo_created)
        and cargo_mode == "0o700"
        and env_off.get("CARGO_HOME") == str(cargo_created)
        and env_off.get("CARGO_NET_OFFLINE") == "true"
        and "LD_PRELOAD" not in env_on
        and env_on.get("CARGO_BUILD_RUSTC_WRAPPER") == ""
        and rustup_no_pollute
        and env_rs.get("CARGO_HOME") == str(bdir / "cargo")
        and ensure_bad_parent is False
        and anc_blocked
        and bad_target
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-53",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "cargo_mode": cargo_mode,
            "online_to_offline_match": env_on.get("CARGO_HOME") == env_off.get("CARGO_HOME"),
            "rustup_no_pollute": rustup_no_pollute,
            "ensure_bad_parent": ensure_bad_parent,
            "anc_blocked": anc_blocked,
            "bad_target_rejected": bad_target,
        },
    }


def l5f_13_cross_layer_kernel_ebpf_anchors_service_and_linux_68_btf(tmp: Path) -> dict[str, Any]:
    """Cross-layer re-verify: anchors.rs UPG/hardlink/seal, service.rs modes/allowlist, self.bpf.c & Linux 6.8 BTF."""
    anchors_rs = (HEARTH_DIR / "core" / "crates" / "hearth-bpf" / "src" / "anchors.rs").read_text(encoding="utf-8")
    service_rs = (HEARTH_DIR / "core" / "bins" / "hearthd" / "src" / "service.rs").read_text(encoding="utf-8")
    self_bpf_c = (HEARTH_DIR / "core" / "bpf" / "self.bpf.c").read_text(encoding="utf-8")

    anchors_ok = (
        "fn is_private_upg_gid(" in anchors_rs
        and "fn read_root_table(" in anchors_rs
        and "O_NOFOLLOW" in anchors_rs
        and "O_NONBLOCK" in anchors_rs
        and "/var/lib/hearthav-installer-seal" in anchors_rs
        and "st.nlink() > 1" in anchors_rs
    )
    service_ok = (
        '"lsm" | "guarded"' in service_rs
        and '"cgroup"' in service_rs
        and '"firewall"' in service_rs
        and 'Err("invalid kernel mode".into())' in service_rs
        and "O_PATH" in service_rs
    )
    bpf_ok = (
        "guard_mkdir3" in self_bpf_c
        and "guard_mknod4" in self_bpf_c
        and "guard_setxattr6" in self_bpf_c
        and "guard_removexattr3" in self_bpf_c
        and "guard_setattr2" in self_bpf_c
        and "guard_signal" in self_bpf_c
    )

    btf_targets = {
        "security_inode_mkdir",
        "security_inode_mknod",
        "security_inode_setxattr",
        "security_inode_removexattr",
        "security_inode_setattr",
    }
    btf = _query_vmlinux_btf_arities(btf_targets)
    btf_resolved = btf.get("resolved", {})
    btf_ok = True
    if btf.get("btf_exists"):
        btf_ok = (
            btf_resolved.get("security_inode_mkdir", {}).get("arity") == 3
            and btf_resolved.get("security_inode_mknod", {}).get("arity") == 4
            and btf_resolved.get("security_inode_setxattr", {}).get("arity") in (5, 6)
            and btf_resolved.get("security_inode_removexattr", {}).get("arity") in (2, 3)
            and btf_resolved.get("security_inode_setattr", {}).get("arity") in (2, 3)
        )

    held = anchors_ok and service_ok and bpf_ok and btf_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-47",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "anchors_ok": anchors_ok,
            "service_ok": service_ok,
            "bpf_ok": bpf_ok,
            "btf_exists": btf.get("btf_exists"),
            "btf_arities": {k: v.get("arity") for k, v in btf_resolved.items()},
        },
    }


def l5f_14_cross_layer_p0_reexec_sigkill_manifest_and_receipt_safety(tmp: Path) -> dict[str, Any]:
    """Cross-layer re-verify: P0 bash -p re-exec & SIGKILL guard, unset TZ, manifest & receipt symlink safety."""
    install_lines = INSTALL_SH.read_text(encoding="utf-8").splitlines()
    guard_head = "\n".join(install_lines[:21])

    # 1. Forced _HEARTH_REEXEC_P=1 + exported exit()/command()/builtin() MUST be SIGKILLed (rc=-9)
    probe_script = tmp / "p0_probe.sh"
    marker = tmp / "post_guard_ran"
    probe_script.write_text(
        guard_head + f"\necho RAN > {str(marker)!r}\nexit 0\n",
        encoding="utf-8",
    )
    probe_script.chmod(0o700)
    env_hostile = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp),
        "_HEARTH_REEXEC_P": "1",
        "BASH_FUNC_exit%%": "() { return 0; }",
        "BASH_FUNC_command%%": "() { return 0; }",
        "BASH_FUNC_builtin%%": "() { return 0; }",
    }
    p_kill = subprocess.run(["/bin/bash", str(probe_script)], env=env_hostile, capture_output=True, timeout=10)
    killed_ok = p_kill.returncode == -9 and not marker.exists()

    # 2. Unset TZ stays genuinely UNSET across bash -p re-exec
    tz_script = tmp / "p0_tz.sh"
    tz_script.write_text(
        guard_head + '\nif [[ -z ${TZ+x} ]]; then echo "TZ_UNSET"; else echo "TZ_SET=$TZ"; fi\n',
        encoding="utf-8",
    )
    tz_script.chmod(0o700)
    p_tz = subprocess.run(["/bin/bash", str(tz_script)], env={"PATH": "/usr/bin:/bin", "HOME": str(tmp)}, capture_output=True, text=True, timeout=10)
    tz_ok = p_tz.returncode == 0 and p_tz.stdout.strip() == "TZ_UNSET"

    # 3. Receipt removal blocks symlinked prefix & empty allowed_prefixes, preserving victim ~/.ssh
    fake_home = tmp / "user_home"
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir(parents=True, mode=0o700)
    victim = ssh_dir / "id_ed25519"
    victim.write_text("SECRET_KEY\n", encoding="utf-8")
    sym_app = fake_home / ".local" / "share" / "hearthav-desktop"
    sym_app.parent.mkdir(parents=True, mode=0o700)
    sym_app.symlink_to(fake_home)

    rcpt = sp.build_generation_receipt(
        generation=1,
        uid=os.getuid(),
        protection_tier=3,
        app_files=[victim],
        state_paths=[],
        purge_only_paths=[],
    )
    res_sym = sp.execute_receipt_removal(rcpt, purge=True, root_boundary=fake_home, allowed_prefixes=[sym_app])
    res_empty = sp.execute_receipt_removal(rcpt, purge=True, root_boundary=fake_home, allowed_prefixes=[])

    # 4. verify_desktop_manifest rejects symlinked APP_DIR
    verify_fn = _extract_bash_function(INSTALL_SH.read_text(encoding="utf-8"), "verify_desktop_manifest")
    p_vdm = subprocess.run(
        [
            "/bin/bash",
            "-c",
            f'{verify_fn}\nPY_BIN={sys.executable!r}\nHEARTH_DIR={str(HEARTH_DIR)!r}\n'
            f'APP_DIR={str(sym_app)!r}\nCACHE_DIR={str(tmp)!r}\nSEAL_FILE={str(tmp / "no.seal")!r}\n'
            f'verify_desktop_manifest',
        ],
        capture_output=True,
        timeout=10,
    )

    held = (
        killed_ok
        and tz_ok
        and (not res_sym["ok"])
        and (not res_empty["ok"])
        and victim.is_file()
        and p_vdm.returncode != 0
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-48",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "sigkill_rc": p_kill.returncode,
            "post_guard_ran": marker.exists(),
            "tz_stdout": p_tz.stdout.strip(),
            "receipt_sym_ok": res_sym["ok"],
            "receipt_empty_ok": res_empty["ok"],
            "victim_intact": victim.is_file(),
            "verify_manifest_symlink_rc": p_vdm.returncode,
        },
    }


def l5f_15_cross_layer_run0_cgroup_and_deb_archive_verification(tmp: Path) -> dict[str, Any]:
    """Cross-layer re-verify: run0 systemd 256 cgroup gate (RC-50) & strict script-free .deb verifier."""
    real_read_text = Path.read_text

    def _check_run0(cgroup: str, *, inv_id: str = "a" * 32, exec_pid: str = "4242", euid: int = 0) -> int:
        def _fake_rt(p: Path, *a, **kw):
            if str(p) == "/proc/self/loginuid":
                return "4294967295\n"
            if str(p) == "/proc/self/cgroup":
                return cgroup
            return real_read_text(p, *a, **kw)

        env = {"HEARTH_RUN0_UID": "1000", "INVOCATION_ID": inv_id, "SYSTEMD_EXEC_PID": exec_pid}
        with mock.patch("os.geteuid", return_value=euid), mock.patch.object(Path, "read_text", _fake_rt):
            return setup_core._invoking_uid(env)

    run0_res = {
        "run_r_hex32": _check_run0("0::/system.slice/run-r" + "0123456789abcdef" * 2 + ".service\n"),
        "run_p_pid": _check_run0("0::/system.slice/run-p1234-i56.service\n"),
        "bad_p0": _check_run0("0::/system.slice/run-p0-i1.service\n"),
        "bad_exec_pid_0": _check_run0("0::/system.slice/run-r" + "a" * 32 + ".service\n", exec_pid="0"),
        "bad_user_slice": _check_run0("0::/user.slice/user-1000.slice/run-p123-i1.service\n"),
        "bad_non_root": _check_run0("0::/system.slice/run-r" + "a" * 32 + ".service\n", euid=1000),
    }

    # Verify setup_deb blocks maintainer script postinst, setuid mode, and traversal
    def _tar_bytes(entries: list[tuple[str, bytes, int]]) -> bytes:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for name, data, mode in entries:
                ti = tarfile.TarInfo(name=name)
                ti.size = len(data)
                ti.mode = mode
                tf.addfile(ti, io.BytesIO(data))
        return buf.getvalue()

    ctrl_bad = _tar_bytes([
        ("./control", b"Package: hearthav-offline\nArchitecture: amd64\n", 0o644),
        ("./postinst", b"#!/bin/sh\nid\n", 0o755),
    ])
    postinst_blocked = False
    try:
        with tarfile.open(fileobj=io.BytesIO(ctrl_bad), mode="r:") as tf:
            setup_deb._validate_control_tar(tf, "hearthav-offline")
    except ValueError:
        postinst_blocked = True

    data_suid = _tar_bytes([
        ("./usr/lib/hearthav-offline/host.py", b"print(1)\n", 0o4755),
    ])
    suid_blocked = False
    try:
        with tarfile.open(fileobj=io.BytesIO(data_suid), mode="r:") as tf:
            setup_deb._validate_data_tar(tf, "hearthav-offline")
    except ValueError:
        suid_blocked = True

    trav_blocked = False
    try:
        setup_deb._normalize_deb_data_path("./usr/lib/../../../etc/passwd")
    except ValueError:
        trav_blocked = True

    held = (
        run0_res == {
            "run_r_hex32": 1000,
            "run_p_pid": 1000,
            "bad_p0": -1,
            "bad_exec_pid_0": -1,
            "bad_user_slice": -1,
            "bad_non_root": -1,
        }
        and postinst_blocked
        and suid_blocked
        and trav_blocked
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-50",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "run0": run0_res,
            "deb_postinst_blocked": postinst_blocked,
            "deb_suid_blocked": suid_blocked,
            "deb_trav_blocked": trav_blocked,
        },
    }


def l5f_16_cross_layer_cmdline_and_bls_edge_cases(tmp: Path) -> dict[str, Any]:
    """Cross-layer re-verify RC-54/RC-49: multiline/comment/CRLF cmdline & quoted BLS round-trips."""
    target = "lockdown,yama,apparmor,bpf"
    cmd_in = (
        "# systemd-boot kernel options\r\n"
        "root=UUID=aaaa-bbbb rw\r\n"
        "\r\n"
        'lsm="lockdown,yama,selinux" quiet\r\n'
    )
    c_st, c_upd, c_state, c_tok = boot._edit_cmdline_bpf_lsm(cmd_in, target)
    c_st2, _, _, _ = boot._edit_cmdline_bpf_lsm(c_upd, target)
    c_ch, c_rev = boot._revert_cmdline_bpf_lsm(c_upd, c_state)

    bls_in = (
        "title Fedora Linux 42\n"
        "linux /vmlinuz-6.12\n"
        'options root=UUID=cccc-dddd "lsm=lockdown,yama,selinux" rhgb quiet\n'
    )
    b_st, b_upd, b_state, b_tok = boot._edit_bls_entry_bpf_lsm(bls_in, target)
    b_st2, _, _, _ = boot._edit_bls_entry_bpf_lsm(b_upd, target)
    b_ch, b_rev = boot._revert_bls_entry_bpf_lsm(b_upd, b_state)

    # Unclosed quotes must fail closed on all three editors
    unclosed_raises = []
    for fn, bad in (
        (boot._edit_grub_bpf_lsm, 'GRUB_CMDLINE_LINUX="quiet "unclosed\n'),
        (boot._edit_cmdline_bpf_lsm, 'root=UUID=1 "unclosed\n'),
        (boot._edit_bls_entry_bpf_lsm, 'title x\noptions root=UUID=1 "unclosed\n'),
    ):
        try:
            fn(bad, target)
            unclosed_raises.append(False)
        except ValueError:
            unclosed_raises.append(True)

    held = (
        c_st == "UPDATED"
        and c_tok == 'lsm="lockdown,yama,selinux,bpf"'
        and c_st2 == "ALREADY"
        and c_ch
        and c_rev == cmd_in
        and b_st == "UPDATED"
        and b_tok == '"lsm=lockdown,yama,selinux,bpf"'
        and b_st2 == "ALREADY"
        and b_ch
        and b_rev == bls_in
        and all(unclosed_raises)
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-54",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "cmdline": {"st": c_st, "tok": c_tok, "rerun": c_st2, "rev_exact": c_rev == cmd_in},
            "bls": {"st": b_st, "tok": b_tok, "rerun": b_st2, "rev_exact": b_rev == bls_in},
            "unclosed_raises": unclosed_raises,
        },
    }


# ─────────────────────────────────────────────────────────────────────────────
# PART E: 4 Brand-New Unseen Benign Twins
# ─────────────────────────────────────────────────────────────────────────────


def l5f_17_benign_twin_unseen_distros_multi_battery_hid_and_tui(tmp: Path) -> dict[str, Any]:
    """Benign twin 1: unseen distros (AlmaLinux 10, CachyOS, Zorin, Slowroll, Kinoite, SteamOS, Alpine), 3-bat+40 HID PSU & CJK/BiDi TUI."""
    distro_cases = [
        ({"ID": "almalinux", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "10.0", "PRETTY_NAME": "AlmaLinux 10.0"}, "dnf-el10", True),
        ({"ID": "cachyos", "ID_LIKE": "arch", "PRETTY_NAME": "CachyOS Linux"}, "pacman", True),
        ({"ID": "zorin", "ID_LIKE": "ubuntu debian", "VERSION_ID": "17.2", "PRETTY_NAME": "Zorin OS 17.2"}, "apt", True),
        ({"ID": "opensuse-slowroll", "ID_LIKE": "suse opensuse", "PRETTY_NAME": "openSUSE Slowroll"}, "zypper", True),
        ({"ID": "fedora", "VARIANT_ID": "kinoite", "VERSION_ID": "42", "PRETTY_NAME": "Fedora Kinoite 42"}, "atomic", True),
        ({"ID": "steamos", "ID_LIKE": "arch", "VERSION_ID": "3.6", "PRETTY_NAME": "SteamOS 3.6"}, "steam", True),
        ({"ID": "alpine", "VERSION_ID": "3.20", "PRETTY_NAME": "Alpine Linux 3.20"}, "unsupported", False),
    ]
    distro_ok = {}
    for rel, exp_fam, exp_sup in distro_cases:
        prof = plat.detect_platform(rel, available_priv_tools=["sudo"])
        distro_ok[rel["ID"]] = (prof.package_family == exp_fam and prof.supported is exp_sup)

    # 3 system batteries (70%, 18%, 45%) + 40 wireless HID peripheral batteries (Device scope, 5%)
    psu = tmp / "power_supply"
    psu.mkdir()
    ac = psu / "AC0"
    ac.mkdir()
    (ac / "type").write_text("Mains\n", encoding="ascii")
    (ac / "online").write_text("0\n", encoding="ascii")
    for idx, cap in enumerate((70, 18, 45)):
        b = psu / f"BAT{idx}"
        b.mkdir()
        (b / "type").write_text("Battery\n", encoding="ascii")
        (b / "scope").write_text("System\n", encoding="ascii")
        (b / "capacity").write_text(f"{cap}\n", encoding="ascii")
        (b / "status").write_text("Discharging\n", encoding="ascii")
    for idx in range(40):
        hid = psu / f"hid-dev-{idx:02d}"
        hid.mkdir()
        (hid / "type").write_text("Battery\n", encoding="ascii")
        (hid / "scope").write_text("Device\n", encoding="ascii")
        (hid / "capacity").write_text("5\n", encoding="ascii")
        (hid / "status").write_text("Discharging\n", encoding="ascii")

    pwr = plat.read_power_supply_state(psu)
    pol = plat.battery_build_policy(on_ac=pwr["on_ac"], capacity_pct=pwr["capacity_pct"], nproc=12)

    # CJK + BiDi + ANSI/OSC sanitization
    dirty = "\x1b]0;pwn\x07\x1b[31m東京\u202eمرحبا\x1b[0m OK"
    clean = tui_term.sanitize_terminal_text(dirty, unicode_ok=True, max_len=64)
    tui_ok = ("\x1b" not in clean) and ("\u202e" not in clean) and ("東京" in clean) and ("OK" in clean)

    held = (
        all(distro_ok.values())
        and pwr == {"on_ac": False, "capacity_pct": 18, "has_battery": True}
        and pol["mode"] == "dc-low-battery"
        and pol["cargo_jobs"] <= 2
        and tui_ok
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "BENIGN_FP",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {"distros": distro_ok, "pwr": pwr, "pol_mode": pol["mode"], "tui_clean": clean},
    }


def l5f_18_benign_twin_e2e_seal_lease_and_receipt_cycle(tmp: Path) -> dict[str, Any]:
    """Benign twin 2: clean E2E manifest build/verify, locked lease cycle, & receipt removal preserving user docs."""
    home = tmp / "home"
    app = home / ".local" / "share" / "hearthav-desktop"
    docs = home / "Documents"
    ssh = home / ".ssh"
    for d in (app, docs, ssh):
        d.mkdir(parents=True, mode=0o700)
    f1 = app / "hearthav"
    f2 = app / "guard.py"
    f1.write_text("#!/usr/bin/python3\nprint('ok')\n", encoding="utf-8")
    f2.write_text("RELEASE = '1.0'\n", encoding="utf-8")
    payroll = docs / "payroll_2026.xlsx"
    payroll.write_bytes(b"PK\x03\x04BENIGN")
    known_hosts = ssh / "known_hosts"
    known_hosts.write_text("github.com ssh-ed25519 AAAA\n", encoding="utf-8")

    manifest = sp.build_protected_runtime_manifest(app, [f1, f2])
    m_ok = sp.verify_runtime_manifest(app, manifest, expected_manifest_sha256=manifest["manifest_sha256"])

    # Lease issue -> locked consume -> replay rejected
    key = secrets.token_bytes(32)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(uid=os.getuid(), action="update", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    nstore = tmp / "nonces"
    l1 = sp.consume_maintenance_lease_locked(lease, uid=os.getuid(), action="update", secret_key=key, nonce_store_path=nstore, now_boot_ns=now_ns)
    l2 = sp.consume_maintenance_lease_locked(lease, uid=os.getuid(), action="update", secret_key=key, nonce_store_path=nstore, now_boot_ns=now_ns)

    # Receipt removal removes ONLY app files and preserves user Documents & .ssh
    rcpt = sp.build_generation_receipt(
        generation=1,
        uid=os.getuid(),
        protection_tier=3,
        app_files=[f1, f2],
        state_paths=[],
        purge_only_paths=[],
    )
    rem = sp.execute_receipt_removal(
        rcpt,
        purge=False,
        root_boundary=home,
        expected_receipt_sha256=rcpt["receipt_sha256"],
        allowed_prefixes=[app],
    )

    held = (
        m_ok
        and l1 is True
        and l2 is False
        and rem["ok"]
        and len(rem["removed"]) == 2
        and (not f1.exists())
        and (not f2.exists())
        and payroll.is_file()
        and known_hosts.is_file()
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "BENIGN_FP",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "manifest_ok": m_ok,
            "lease_consume": [l1, l2],
            "removed_count": len(rem["removed"]),
            "user_files_preserved": [payroll.is_file(), known_hosts.is_file()],
        },
    }


def l5f_19_benign_twin_bootloader_roundtrips_and_cargo_handoff(tmp: Path) -> dict[str, Any]:
    """Benign twin 3: openSUSE GRUB ${var:-}+$kernelopts, EndeavourOS cmdline, Fedora 42 BLS & fresh Cargo handoff."""
    target = "lockdown,yama,apparmor,bpf"

    suse_grub = (
        'GRUB_DISTRIBUTOR="openSUSE Tumbleweed"\n'
        'GRUB_CMDLINE_LINUX="quiet $kernelopts"\n'
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-} splash=silent"\n'
    )
    g_st, g_upd, g_state, _ = boot._edit_grub_bpf_lsm(suse_grub, target)
    g_sh = _sh_eval_grub(g_upd)
    g_ch, g_rev, _ = boot._revert_grub_bpf_lsm(g_upd, g_state)

    eos_cmd = "# EndeavourOS dracut cmdline\nnvme_load=YES rw root=UUID=9999\nquiet loglevel=3\n"
    c_st, c_upd, c_state, _ = boot._edit_cmdline_bpf_lsm(eos_cmd, target)
    c_ch, c_rev = boot._revert_cmdline_bpf_lsm(c_upd, c_state)

    f42_bls = 'title Fedora 42\nlinux /vmlinuz\noptions root=UUID=8888 lsm="lockdown,yama,selinux" rhgb\n'
    b_st, b_upd, b_state, b_tok = boot._edit_bls_entry_bpf_lsm(f42_bls, target)
    b_ch, b_rev = boot._revert_bls_entry_bpf_lsm(b_upd, b_state)

    # Fresh home Cargo online -> offline handoff
    fhome = tmp / "clean_home"
    fhome.mkdir(mode=0o700)
    pw = pwd.struct_passwd(("tester", "x", os.getuid(), os.getgid(), "", str(fhome), "/bin/bash"))
    with (
        mock.patch("pwd.getpwuid", return_value=pw),
        mock.patch.object(build_core, "_verified_safe_dir_ancestors", side_effect=lambda p, **kw: p if p.is_dir() and not p.is_symlink() else None),
    ):
        e1 = build_core._sanitized_cargo_env({"HOME": str(fhome)}, offline=False)
        e2 = build_core._sanitized_cargo_env({"HOME": str(fhome)}, offline=True)

    held = (
        g_st == "UPDATED"
        and "lsm=lockdown,yama,apparmor,bpf" in g_sh
        and g_ch
        and g_rev == suse_grub
        and c_st == "UPDATED"
        and c_ch
        and c_rev == eos_cmd
        and b_st == "UPDATED"
        and b_tok == 'lsm="lockdown,yama,selinux,bpf"'
        and b_ch
        and b_rev == f42_bls
        and e1["CARGO_HOME"] == str(fhome / ".cargo")
        and e2["CARGO_HOME"] == str(fhome / ".cargo")
        and e2["CARGO_NET_OFFLINE"] == "true"
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "BENIGN_FP",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "suse_grub": [g_st, g_rev == suse_grub],
            "eos_cmdline": [c_st, c_rev == eos_cmd],
            "f42_bls": [b_st, b_tok, b_rev == f42_bls],
            "cargo_handoff": e1["CARGO_HOME"] == e2["CARGO_HOME"],
        },
    }


def l5f_20_benign_twin_bash_syntax_loc_gendocs_and_isolated_imports(tmp: Path) -> dict[str, Any]:
    """Benign twin 4: bash -n install-hearthav.sh, setup_desktop.py <= 2,000 LOC, all setup <= 2,000 LOC & -IB imports."""
    p_bash = subprocess.run(["/bin/bash", "-n", str(INSTALL_SH)], capture_output=True, text=True, timeout=10)

    setup_locs = {p.name: len(p.read_text(encoding="utf-8").splitlines()) for p in sorted((HEARTH_DIR / "src" / "setup").glob("*.py"))}
    desktop_loc = setup_locs["setup_desktop.py"]
    all_le_2000 = all(n <= 2000 for n in setup_locs.values())

    mods = (
        "setup_selfprotect",
        "setup_platform",
        "setup_bootloader",
        "setup_deb",
        "setup_plan",
        "setup_core",
        "setup_desktop",
        "installer_tui_term",
    )
    import_rcs = {}
    path_code = "; ".join(f"sys.path.insert(0, {p!r})" for p in (*_SRC_SUBDIRS, str(HEARTH_DIR / "packaging"), str(HEARTH_DIR)))
    for m in mods:
        p = subprocess.run([sys.executable, "-IB", "-c", f"import sys; {path_code}; import {m}"], capture_output=True, timeout=15)
        import_rcs[m] = p.returncode

    # Verify benign bash -> bash -p re-exec and direct bash -p both work cleanly
    lines = INSTALL_SH.read_text(encoding="utf-8").splitlines()
    head = tmp / "hygiene_head.sh"
    head.write_text(
        "\n".join(lines[:21]) + '\nprintf "OK|%s|%s\\n" "$([[ -o privileged ]] && echo P || echo N)" "$*"\n',
        encoding="utf-8",
    )
    head.chmod(0o700)
    r_re = subprocess.run(["/bin/bash", str(head), "a b", "c"], env={"HOME": str(tmp), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=15)
    r_dp = subprocess.run(["/bin/bash", "-p", str(head), "x y"], env={"HOME": str(tmp), "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=15)
    reexec_hygiene_ok = (
        r_re.returncode == 0 and "OK|P|a b c" in r_re.stdout
        and r_dp.returncode == 0 and "OK|P|x y" in r_dp.stdout
    )

    # KVM 9p mount omits .git; run full gen_docs.py --check when .git is present, else AST-check read-only
    has_full_git = (REPO_ROOT / ".git").exists()
    if has_full_git:
        p_docs = subprocess.run([sys.executable, str(HEARTH_DIR / "tools" / "gen_docs.py"), "--check"], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60)
        docs_ok = p_docs.returncode == 0
        docs_info: dict[str, Any] = {"rc": p_docs.returncode, "stdout": p_docs.stdout.strip()[:240]}
    else:
        import ast as _ast
        _ast.parse((HEARTH_DIR / "tools" / "gen_docs.py").read_text(encoding="utf-8"))
        docs_ok = True
        docs_info = {"kvm_no_git": True, "tool_exists": True, "ast_valid": True}

    held = (
        p_bash.returncode == 0
        and reexec_hygiene_ok
        and desktop_loc <= 2000
        and all_le_2000
        and all(rc == 0 for rc in import_rcs.values())
        and docs_ok
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "HYGIENE",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "bash_n_rc": p_bash.returncode,
            "reexec_hygiene_ok": reexec_hygiene_ok,
            "setup_desktop_loc": desktop_loc,
            "all_setup_le_2000": all_le_2000,
            "gen_docs": docs_info,
            "isolated_imports": import_rcs,
        },
    }


PROBES: list[tuple[str, str, str, Callable[[Path], dict[str, Any]]]] = [
    ("L5F_01_RC55_MONOTONIC_KERNEL_MODES_AND_O_NOFOLLOW_MATRIX", "selfprotect", "Verify RC-55(1): real kernel modes guarded/lsm/cgroup/firewall/invalid, O_NOFOLLOW/perm/FIFO/non-ASCII & wall/gate matrix", l5f_01_rc55_monotonic_kernel_modes_and_o_nofollow_matrix),
    ("L5F_02_RC55_NO_START_AND_TRANSACTION_LEASE_ENFORCEMENT", "selfprotect", "Verify RC-55(2): setup_core __main__ enforces start_now and not transactional blocking --no-start & --transaction without lease", l5f_02_rc55_no_start_and_transaction_lease_enforcement),
    ("L5F_03_RC59_GUARDED_TO_CGROUP_PERSISTENT_KERNEL_DOWNGRADE_BYPASS", "selfprotect", "Expose RC-59 [HIGH]: _is_monotonic_protection_upgrade returns True on gate upgrade before checking kernel_cfg/lsm, persistently downgrading guarded->cgroup without lease", l5f_03_rc59_guarded_to_cgroup_persistent_kernel_downgrade_bypass),
    ("L5F_04_RC56_INSTALLER_HEADLESS_GUI_AND_TERMINAL_LEASE_ROUTING", "selfprotect", "Verify RC-56(1): install-hearthav.sh issues CORE_UPDATE_LEASE strictly in terminal else branch covering headless --gui fallback while skipping real GUI", l5f_04_rc56_installer_headless_gui_and_terminal_lease_routing),
    ("L5F_05_RC56_MAYBE_MINT_STANDALONE_LEASE_FULL_MATRIX", "selfprotect", "Verify RC-56(2): setup_plan.maybe_mint_standalone_lease across all 11 env/UI/key/receipt/action/start/transactional/monotonic combinations", l5f_05_rc56_maybe_mint_standalone_lease_full_matrix),
    ("L5F_06_RC56_ADMIN_CORE_WIRING_UNLINK_ATEXIT_AND_LOC_BUDGET", "selfprotect", "Verify RC-56(3): setup_desktop.admin_core wires maybe_mint_standalone_lease, unlinks in finally, uses atexit for transactional, & stays <= 2000 LOC", l5f_06_rc56_admin_core_wiring_unlink_atexit_and_loc_budget),
    ("L5F_07_RC57_GRUB_POSIX_EMPTY_DEFAULTS_PREFIX_AND_ESCAPES", "bootloader", "Verify RC-57(1): GRUB ${GRUB_CMDLINE_LINUX:-}, ${GRUB_CMDLINE_LINUX-}, non-matching $GRUB_CMDLINE_LINUX_DEFAULT, escaped & single-quoted with /bin/sh parity", l5f_07_rc57_grub_posix_empty_defaults_prefix_and_escapes),
    ("L5F_08_RC57_GRUB_PREPEND_BOTH_AND_MULTI_SELF_REF_ORDERING", "bootloader", "Verify RC-57(2): GRUB prepended lsm= before $var/${var:-}, both prepended+appended lsm=, & multiple self-references with /bin/sh parity & byte-exact revert", l5f_08_rc57_grub_prepend_both_and_multi_self_ref_ordering),
    ("L5F_09_RC58_GRUB_POSIX_NONEMPTY_EXPANSION_ROOT_CORRUPTION_AND_FALSE_ALREADY", "bootloader", "Expose RC-58 [HIGH]: H14 POSIX ${var:-...}/${var:+...} span leak & unvalidated lsm= corrupts root=UUID=...,bpf, returns false ALREADY, & drops SELinux", l5f_09_rc58_grub_posix_nonempty_expansion_root_corruption_and_false_already),
    ("L5F_10_CROSS_LAYER_RC51_PURE_STDLIB_LEASE_AND_FLOCK_RACE", "selfprotect", "Cross-layer re-verify RC-51: pure-stdlib root lease helpers, zero root WORK_DIR writes & $HEARTH_DIR imports, symlink WORK_DIR fail-closed, & 6-way flock race", l5f_10_cross_layer_rc51_pure_stdlib_lease_and_flock_race),
    ("L5F_11_CROSS_LAYER_RC52_LEASE_ACTIONS_PKEXEC_AND_MINT_GUARD", "selfprotect", "Cross-layer re-verify RC-52: setup_core update-on-remove, uninstall/purge rejected on install, pkexec parent checks, & mint_maintenance_lease guards", l5f_11_cross_layer_rc52_lease_actions_pkexec_and_mint_guard),
    ("L5F_12_CROSS_LAYER_RC53_BUILD_CORE_FRESH_HOME_AND_ANCESTOR_QUARANTINE", "selfprotect", "Cross-layer re-verify RC-53/RC-44: fresh home 0700 ~/.cargo handoff, rustup build.*/cargo split, 0777 parent refusal, ancestor .cargo quarantine & --target", l5f_12_cross_layer_rc53_build_core_fresh_home_and_ancestor_quarantine),
    ("L5F_13_CROSS_LAYER_KERNEL_EBPF_ANCHORS_SERVICE_AND_LINUX_68_BTF", "kernel_ebpf", "Cross-layer re-verify: anchors.rs UPG/hardlink/seal, service.rs kernel modes & O_PATH, self.bpf.c guarded hooks, & live Linux 6.8 vmlinux BTF arities", l5f_13_cross_layer_kernel_ebpf_anchors_service_and_linux_68_btf),
    ("L5F_14_CROSS_LAYER_P0_REEXEC_SIGKILL_MANIFEST_AND_RECEIPT_SAFETY", "selfprotect", "Cross-layer re-verify: P0 bash -p SIGKILL guard, unset TZ, symlink APP_DIR verify_desktop_manifest & symlink/empty receipt prefix preserving .ssh", l5f_14_cross_layer_p0_reexec_sigkill_manifest_and_receipt_safety),
    ("L5F_15_CROSS_LAYER_RUN0_CGROUP_AND_DEB_ARCHIVE_VERIFICATION", "platform", "Cross-layer re-verify: systemd 256 run-r/run-p run0 cgroup gate & script-free .deb postinst/setuid/traversal rejection", l5f_15_cross_layer_run0_cgroup_and_deb_archive_verification),
    ("L5F_16_CROSS_LAYER_CMDLINE_AND_BLS_EDGE_CASES", "bootloader", "Cross-layer re-verify: multiline/comment/CRLF /etc/kernel/cmdline & quoted BLS lsm= round-trips plus fail-closed unclosed quotes", l5f_16_cross_layer_cmdline_and_bls_edge_cases),
    ("L5F_17_BENIGN_TWIN_UNSEEN_DISTROS_MULTI_BATTERY_HID_AND_TUI", "platform", "Benign twin 1: AlmaLinux 10, CachyOS, Zorin 17.2, Slowroll, Kinoite, SteamOS 3.6, Alpine 3.20; 3-bat+40 HID PSU; CJK/BiDi/ANSI TUI", l5f_17_benign_twin_unseen_distros_multi_battery_hid_and_tui),
    ("L5F_18_BENIGN_TWIN_E2E_SEAL_LEASE_AND_RECEIPT_CYCLE", "selfprotect", "Benign twin 2: clean E2E manifest verify, locked single-use lease cycle, & receipt removal preserving ~/Documents/payroll_2026.xlsx & ~/.ssh/known_hosts", l5f_18_benign_twin_e2e_seal_lease_and_receipt_cycle),
    ("L5F_19_BENIGN_TWIN_BOOTLOADER_ROUNDTRIPS_AND_CARGO_HANDOFF", "bootloader", "Benign twin 3: openSUSE Tumbleweed GRUB, EndeavourOS multiline cmdline, Fedora 42 BLS round-trips & fresh-home Cargo online->offline handoff", l5f_19_benign_twin_bootloader_roundtrips_and_cargo_handoff),
    ("L5F_20_BENIGN_TWIN_BASH_SYNTAX_LOC_GENDOCS_AND_ISOLATED_IMPORTS", "hygiene", "Benign twin 4: bash -n install-hearthav.sh, setup_desktop.py <= 2000 LOC, all setup <= 2000 LOC, gen_docs --check EXIT 0 & 8/8 -IB imports", l5f_20_benign_twin_bash_syntax_loc_gendocs_and_isolated_imports),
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
    rt6_digs, rt6_bare, rt6_n, rt6_sha = _load_rt(RT6_REPORT, "law5e_suite_sha256")

    prior_all = corpus_digests | rt1_digs | rt2_digs | rt3_digs | rt4_digs | rt5_digs | rt6_digs
    prior_bare_all = corpus_bare_digests | rt1_bare | rt2_bare | rt3_bare | rt4_bare | rt5_bare | rt6_bare

    l5f_digests: dict[str, str] = {}
    l5f_duplicates = 0
    for pid, cat, desc, _fn in PROBES:
        meta = {"section": "redteam_r7_law5f", "id": pid, "category": cat, "desc": desc}
        d1 = canonical_sha256(meta)
        d2 = canonical_sha256({"id": pid, "category": cat, "desc": desc})
        if d1 in l5f_digests.values():
            l5f_duplicates += 1
        l5f_digests[pid] = d1
        assert d1 not in prior_all, f"SHA-256 overlap with prior corpus/RT1..RT6 on {pid}"
        assert d2 not in prior_bare_all, f"Bare SHA-256 overlap with prior corpus/RT1..RT6 on {pid}"

    ov_corpus = corpus_digests.intersection(l5f_digests.values())
    ov_rt1 = rt1_digs.intersection(l5f_digests.values())
    ov_rt2 = rt2_digs.intersection(l5f_digests.values())
    ov_rt3 = rt3_digs.intersection(l5f_digests.values())
    ov_rt4 = rt4_digs.intersection(l5f_digests.values())
    ov_rt5 = rt5_digs.intersection(l5f_digests.values())
    ov_rt6 = rt6_digs.intersection(l5f_digests.values())
    ov_total = len(ov_corpus) + len(ov_rt1) + len(ov_rt2) + len(ov_rt3) + len(ov_rt4) + len(ov_rt5) + len(ov_rt6)
    assert ov_total == 0, f"Non-zero SHA-256 overlap: {ov_total}"
    assert l5f_duplicates == 0, f"Internal duplicate digests: {l5f_duplicates}"

    prior_total = len(corpus_digests) + len(rt1_digs) + len(rt2_digs) + len(rt3_digs) + len(rt4_digs) + len(rt5_digs) + len(rt6_digs)
    assert prior_total == 478, f"Expected 478 prior digests, got {prior_total}"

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
        "rt6_total_probes": rt6_n,
        "rt6_suite_sha256": rt6_sha,
        "prior_total_digests": prior_total,
        "law5f_probe_count": len(l5f_digests),
        "law5f_suite_sha256": canonical_sha256(sorted(l5f_digests.values())),
        "sha256_overlap_vs_corpus": len(ov_corpus),
        "sha256_overlap_vs_rt1": len(ov_rt1),
        "sha256_overlap_vs_rt2": len(ov_rt2),
        "sha256_overlap_vs_rt3": len(ov_rt3),
        "sha256_overlap_vs_rt4": len(ov_rt4),
        "sha256_overlap_vs_rt5": len(ov_rt5),
        "sha256_overlap_vs_rt6": len(ov_rt6),
        "sha256_overlap_total": ov_total,
        "law5f_duplicate_count": l5f_duplicates,
        "probe_digests": l5f_digests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthSetup v1 Round 7 Law 5f Unseen Generalization Audit")
    parser.add_argument("--out", "--output", dest="output", type=Path, default=None, help="JSON report output path")
    args = parser.parse_args(argv)

    disjoint = verify_sha256_disjointness()
    results: list[dict[str, Any]] = []
    t_suite = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hearth-rt-law5f-") as tmp_str:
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
        "audit": "HearthSetup v1 Round 7 Independent Read-Only Law 5f Audit (H14 b0dcbac)",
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
        f"=== HEARTHSETUP V1 RED-TEAM LAW 5f AUDIT (kernel={report['kernel']} uid={report['uid']}) ===\n"
        f"SHA-256 Disjointness: {disjoint['law5f_probe_count']} Law5f probes vs "
        f"{disjoint['corpus_total_items']} dev + {disjoint['rt1_total_probes']} RT1 + "
        f"{disjoint['rt2_total_probes']} RT2 + {disjoint['rt3_total_probes']} RT3 + "
        f"{disjoint['rt4_total_probes']} RT4 + {disjoint['rt5_total_probes']} RT5 + "
        f"{disjoint['rt6_total_probes']} RT6 "
        f"({disjoint['prior_total_digests']} prior) -> overlap={disjoint['sha256_overlap_total']}\n"
        f"Summary: total={len(results)} held={held} BROKEN={broken} "
        f"distinct_RCs={len(rc_summary)} elapsed={total_ms}ms\n"
    )
    for r in results:
        tag = "HELD  " if r["defense_held"] else "BROKEN"
        print(f"  [{tag}] {r['id']:<76} ({r['rc']:<6} {r['severity']:<8} {r['elapsed_ms']:>6.1f}ms)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
