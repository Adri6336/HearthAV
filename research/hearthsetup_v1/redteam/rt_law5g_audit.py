#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Law 5g Unseen Generalization Audit Harness for HearthSetup v1 (Round 8).

Audits H15 (commit 5a0ddbd) across all HearthSetup v1 subsystems, deeply verifying both Round 7
remediations (RC-58..RC-59) and all cumulative cross-layer security invariants (RC-01..RC-57) while
actively probing for real, reproducible exploits, cryptographic replay bugs, shell quoting crashes,
bootloader parsing gaps, and benign-twin false positives:
  - RC-58 (setup_bootloader.py strict ^[a-z0-9_]+$ _parse_lsm_token(), fail-closed POSIX
    ${var:...} validation, full [ref.start(), ref.end()) interval overlap, PLUS probing cross-var
    GRUB_CMDLINE_LINUX_DEFAULT -> $GRUB_CMDLINE_LINUX, glued/quoted self-ref, & POSIX export)
  - RC-59 (setup_core.py 3-axis (wall, gate, kernel) partial-order monotonicity truth table,
    O_NOFOLLOW/permission/FIFO/oversized/non-ASCII/bogus kernel_cfg traps, & --no-start/--transaction)
  - New adversarial probing of maintenance-lease cross-reboot replay (persistent lease.key +
    volatile /run/hearthav-lease-nonces + CLOCK_BOOTTIME without kernel boot_id -> RC-60)
  - New adversarial probing of setup_desktop._remove_offline_companions() Windows list2cmdline()
    quoting corruption in POSIX /bin/sh -c & hardcoded sudo bypass of _authorization() (-> RC-61)
  - Full Cross-Layer Security Invariants (RC-01..RC-57) & 4 Unseen Benign Twins

Programmatically asserts 0 SHA-256 overlap against ALL 498 prior digests:
  - 334 dev corpus items (research/hearthsetup_v1/corpus/setup_corpus.py)
  -  40 Round 1 Law 4 probes (research/hearthsetup_v1/redteam/rt_law4_report.json)
  -  24 Round 2 Law 5 probes (research/hearthsetup_v1/redteam/rt_law5_report.json)
  -  20 Round 3 Law 5b probes (research/hearthsetup_v1/redteam/rt_law5b_report.json)
  -  20 Round 4 Law 5c probes (research/hearthsetup_v1/redteam/rt_law5c_report.json)
  -  20 Round 5 Law 5d probes (research/hearthsetup_v1/redteam/rt_law5d_report.json)
  -  20 Round 6 Law 5e probes (research/hearthsetup_v1/redteam/rt_law5e_report.json)
  -  20 Round 7 Law 5f probes (research/hearthsetup_v1/redteam/rt_law5f_report.json)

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
from types import SimpleNamespace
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
RT7_REPORT = RT_DIR / "rt_law5f_report.json"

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
    spec = importlib.util.spec_from_file_location("build_core_mod_l5g", HEARTH_DIR / "packaging" / "build-core.py")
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


def _sh_eval_grub_tokens(text: str) -> tuple[str, list[str], list[str]]:
    eff = _sh_eval_grub(text)
    toks = boot._tokenize_cmdline(eff)
    lsms = [t for t in toks if boot._is_lsm_token(t)]
    last_items = boot._lsm_items(lsms[-1]) if lsms else []
    return eff, lsms, last_items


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
            if off >= len(str_sec):
                return ""
            end = str_sec.find(b"\x00", off)
            return str_sec[off : end if end >= 0 else len(str_sec)].decode("ascii", "replace")

        off = hdr_len + type_off
        end = off + type_len
        types: list[tuple[int, int, int, int, bytes]] = [(0, 0, 0, 0, b"")]
        while off < end:
            name_off, info, size_type = struct.unpack_from("<III", raw, off)
            off += 12
            kind = (info >> 24) & 0x1F
            vlen = info & 0xFFFF
            extra = 0
            if kind == 1:
                extra = 4
            elif kind == 3:
                extra = 12
            elif kind in (4, 5):
                extra = vlen * 12
            elif kind == 6:
                extra = vlen * 8
            elif kind == 13:
                extra = vlen * 8
            elif kind == 14:
                extra = 4
            elif kind == 15:
                extra = vlen * 12
            elif kind == 19:
                extra = vlen * 12
            payload = raw[off : off + extra]
            off += extra
            types.append((kind, name_off, vlen, size_type, payload))

        arities: dict[str, int] = {}
        for kind, name_off, _vlen, size_type, _payload in types[1:]:
            if kind == 12:  # BTF_KIND_FUNC
                fname = _bstr(name_off)
                if fname in target_syms and 0 < size_type < len(types):
                    pk, _pn, pvlen, _pt, _pp = types[size_type]
                    if pk == 13:  # BTF_KIND_FUNC_PROTO
                        arities[fname] = pvlen
        out["arities"] = arities
    except Exception as exc:
        out["btf_err"] = f"{type(exc).__name__}: {exc}"
    return out


def _make_fake_deb(dest: Path, *, pkg: str = "hearthav-offline", arch: str = "amd64",
                   extra_ctrl: dict[str, bytes] | None = None,
                   data_entries: list[tuple[str, str, bytes, int, str]] | None = None) -> Path:
    """Build a synthetic Debian AR (.deb) archive in memory with full control/data tar control."""
    ctrl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctrl_buf, mode="w:gz") as ctf:
        d = tarfile.TarInfo("./")
        d.type = tarfile.DIRTYPE
        d.mode = 0o755
        ctf.addfile(d)
        ctrl_txt = f"Package: {pkg}\nVersion: 1.0\nArchitecture: {arch}\n".encode("utf-8")
        ci = tarfile.TarInfo("./control")
        ci.size = len(ctrl_txt)
        ci.mode = 0o644
        ctf.addfile(ci, io.BytesIO(ctrl_txt))
        for k, v in (extra_ctrl or {}).items():
            ei = tarfile.TarInfo(k)
            ei.size = len(v)
            ei.mode = 0o755
            ctf.addfile(ei, io.BytesIO(v))

    data_buf = io.BytesIO()
    with tarfile.open(fileobj=data_buf, mode="w:gz") as dtf:
        entries = data_entries if data_entries is not None else [
            ("dir", "./usr", b"", 0o755, ""),
            ("dir", "./usr/lib", b"", 0o755, ""),
            ("dir", "./usr/lib/hearthav-offline", b"", 0o755, ""),
            ("reg", "./usr/lib/hearthav-offline/host.py", b"# ok\n", 0o644, ""),
        ]
        for etype, name, body, mode, linkname in entries:
            ti = tarfile.TarInfo(name)
            ti.mode = mode
            if etype == "dir":
                ti.type = tarfile.DIRTYPE
                dtf.addfile(ti)
            elif etype == "sym":
                ti.type = tarfile.SYMTYPE
                ti.linkname = linkname
                dtf.addfile(ti)
            elif etype == "lnk":
                ti.type = tarfile.LNKTYPE
                ti.linkname = linkname
                dtf.addfile(ti)
            else:
                ti.type = tarfile.REGTYPE
                ti.size = len(body)
                dtf.addfile(ti, io.BytesIO(body))

    def _ar_entry(name: str, payload: bytes) -> bytes:
        hdr = (
            f"{name:<16}"
            f"{'0':<12}"
            f"{'0':<6}"
            f"{'0':<6}"
            f"{'100644':<8}"
            f"{len(payload):<10}"
            "`\n"
        ).encode("ascii")
        pad = b"\n" if len(payload) % 2 else b""
        return hdr + payload + pad

    blob = (
        b"!<arch>\n"
        + _ar_entry("debian-binary", b"2.0\n")
        + _ar_entry("control.tar.gz", ctrl_buf.getvalue())
        + _ar_entry("data.tar.gz", data_buf.getvalue())
    )
    dest.write_bytes(blob)
    dest.chmod(0o644)
    return dest


# =============================================================================
# GROUP A: H15 RC-58 & RC-59 Deep Verification + New Bootloader Probing
# =============================================================================

def probe_01_rc58_strict_lsm_token_matrix(_tmp: Path) -> dict[str, Any]:
    """L5G_01: Strict _parse_lsm_token() / _is_lsm_token() validation across adversarial & valid tokens."""
    bad_tokens = [
        "lsm=lockdown,yama,selinux}",
        "lsm=a,b$c",
        "lsm=a,B",
        "lsm=a,b/c",
        "lsm=a,b;c",
        'lsm="a,b}"',
        '"lsm=a,b}"',
        "lsm=a,b'c",
        "lsm=a,b c",
        "lsm=a,{b}",
        "lsm=lockdown,yama,apparmor`id`",
        "lsm=lockdown,yama,selinux\\n",
        'lsm="lockdown,yama,selinux',
        '"lsm=lockdown,yama,selinux',
        "xlsm=lockdown,yama,selinux",
    ]
    bad_results = {tok: (boot._parse_lsm_token(tok), boot._is_lsm_token(tok)) for tok in bad_tokens}
    bad_ok = all(parsed is None and not is_lsm for parsed, is_lsm in bad_results.values())

    good_cases = [
        ("lsm=lockdown,yama,selinux", ("plain", ["lockdown", "yama", "selinux"])),
        ('lsm="lockdown,yama,selinux"', ("val_quote", ["lockdown", "yama", "selinux"])),
        ('"lsm=lockdown,yama,selinux"', ("full_quote", ["lockdown", "yama", "selinux"])),
        ("lsm=", ("plain", [])),
        ('lsm=""', ("val_quote", [])),
        ('"lsm="', ("full_quote", [])),
        ("lsm=landlock_v1,yama,bpf", ("plain", ["landlock_v1", "yama", "bpf"])),
        ("lsm=,lockdown,,yama,", ("plain", ["lockdown", "yama"])),
    ]
    good_results = {}
    good_ok = True
    for tok, expected in good_cases:
        got = boot._parse_lsm_token(tok)
        good_results[tok] = got
        if got != expected or not boot._is_lsm_token(tok):
            good_ok = False

    held = bad_ok and good_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-58",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "bad_rejected_count": sum(1 for p, f in bad_results.values() if p is None and not f),
            "bad_total": len(bad_tokens),
            "good_accepted_count": sum(1 for tok, exp in good_cases if good_results[tok] == exp),
            "good_total": len(good_cases),
            "bad_failures": {k: v for k, v in bad_results.items() if v != (None, False)},
        },
    }


def probe_02_rc58_grub_posix_param_expansion_matrix(_tmp: Path) -> dict[str, Any]:
    """L5G_02: Exhaustive fail-closed POSIX ${var:...} rejection & safe pass-through / escape allowance."""
    must_reject = {
        "colon_dash_nonempty": 'GRUB_CMDLINE_LINUX="root=UUID=abc"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-quiet}"\n',
        "dash_nonempty": 'GRUB_CMDLINE_LINUX="root=UUID=abc"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX-quiet}"\n',
        "colon_plus_nonempty": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:+alt}"\n',
        "plus_nonempty": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX+alt}"\n',
        "colon_plus_empty": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:+}"\n',
        "colon_qmark": 'GRUB_CMDLINE_LINUX="quiet"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:?err}"\n',
        "colon_eq_nonempty": 'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:=def}"\n',
        "prefix_strip": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX#quiet }"\n',
        "suffix_strip": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX%selinux}"\n',
        "bash_subst": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX/selinux/apparmor}"\n',
        "nested_param": 'GRUB_CMDLINE_LINUX="quiet ${GRUB_CMDLINE_LINUX:-${FOO}}"\n',
        "unclosed_brace": 'GRUB_CMDLINE_LINUX="quiet ${GRUB_CMDLINE_LINUX"\n',
        "other_var_default": 'GRUB_CMDLINE_LINUX="quiet ${OTHER_VAR:-default}"\n',
        "double_bs_param": 'GRUB_CMDLINE_LINUX="quiet \\\\${GRUB_CMDLINE_LINUX:-foo}"\n',
        "var_length": 'GRUB_CMDLINE_LINUX="quiet ${#GRUB_CMDLINE_LINUX}"\n',
    }
    rej_ev: dict[str, str] = {}
    rej_ok = True
    for name, txt in must_reject.items():
        try:
            st, upd, _state, _tok = boot._edit_grub_bpf_lsm(txt, "lockdown,yama,apparmor,bpf")
            rej_ev[name] = f"UNEXPECTED_ACCEPT({st}): {upd!r}"
            rej_ok = False
        except ValueError as exc:
            rej_ev[name] = f"ValueError: {exc}"

    must_allow = {
        "tuned_and_kernelopts": 'GRUB_CMDLINE_LINUX="quiet $tuned_params ${tuned_params} $kernelopts ${kernelopts} lsm=lockdown,yama,selinux"\n',
        "bare_and_braced_self": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX} mitigations=auto"\n',
        "empty_colon_dash": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-} splash"\n',
        "empty_dash": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX-} splash"\n',
        "empty_colon_eq": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:=} splash"\n',
        "empty_eq": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX=} splash"\n',
        "escaped_param_literal": 'GRUB_CMDLINE_LINUX="quiet \\${GRUB_CMDLINE_LINUX:-foo}"\n',
        "single_quoted_param_literal": "GRUB_CMDLINE_LINUX='quiet ${GRUB_CMDLINE_LINUX:-foo}'\n",
    }
    allow_ev: dict[str, Any] = {}
    allow_ok = True
    for name, txt in must_allow.items():
        st, upd, state, tok = boot._edit_grub_bpf_lsm(txt, "lockdown,yama,apparmor,bpf")
        st2, upd2, _s2, _t2 = boot._edit_grub_bpf_lsm(upd, "lockdown,yama,apparmor,bpf")
        rev_ok, rev_txt, _gi = boot._revert_grub_bpf_lsm(upd, state)
        eff_after, _lsms, last_items = _sh_eval_grub_tokens(upd)
        ok = (
            st == "UPDATED"
            and st2 == "ALREADY"
            and upd2 == upd
            and rev_ok
            and rev_txt == txt
            and "bpf" in last_items
        )
        allow_ev[name] = {
            "status": st,
            "rerun": st2,
            "revert_exact": rev_ok and rev_txt == txt,
            "sh_has_bpf": "bpf" in last_items,
            "sh_after": eff_after,
        }
        if not ok:
            allow_ok = False

    held = rej_ok and allow_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-58",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "rejected_passed": sum(1 for v in rej_ev.values() if v.startswith("ValueError:")),
            "rejected_total": len(must_reject),
            "allowed_passed": sum(1 for v in allow_ev.values() if v["revert_exact"] and v["sh_has_bpf"] and v["rerun"] == "ALREADY"),
            "allowed_total": len(must_allow),
            "reject_details": rej_ev,
            "allow_details": allow_ev,
        },
    }


def probe_03_rc58_grub_chain_interval_overlap_and_three_line_parity(_tmp: Path) -> dict[str, Any]:
    """L5G_03: _expand_grub_chain_lsm() positional /bin/sh parity across prepend, append, multi-ref, & 3-line chains."""
    cases = [
        (
            "prepend_line2_edits_line1",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor ${GRUB_CMDLINE_LINUX:-}"\n',
            ["lockdown", "yama", "selinux", "bpf"],
        ),
        (
            "prepend_line2_has_bpf_still_updates_line1",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor,bpf ${GRUB_CMDLINE_LINUX:=}"\n',
            ["lockdown", "yama", "selinux", "bpf"],
        ),
        (
            "three_line_prepend_then_append",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n'
            'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX-} splash"\n',
            ["lockdown", "yama", "selinux", "bpf"],
        ),
        (
            "three_line_append_overrides_prepend",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n'
            'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lsm=lockdown,yama,tomoyo"\n',
            ["lockdown", "yama", "tomoyo", "bpf"],
        ),
        (
            "double_self_ref_on_same_line",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
            'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lsm=lockdown,yama,apparmor ${GRUB_CMDLINE_LINUX=}"\n',
            ["lockdown", "yama", "selinux", "bpf"],
        ),
        (
            "linux_plus_default_last_wins",
            'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux,bpf"\n'
            'GRUB_CMDLINE_LINUX_DEFAULT="splash lsm=lockdown,yama,apparmor"\n',
            ["lockdown", "yama", "apparmor", "bpf"],
        ),
    ]
    details: dict[str, Any] = {}
    all_ok = True
    for name, txt, exp_last in cases:
        st, upd, state, tok = boot._edit_grub_bpf_lsm(txt, "lockdown,yama,apparmor,bpf")
        eff, _lsms, last_items = _sh_eval_grub_tokens(upd)
        st2, upd2, _s2, _t2 = boot._edit_grub_bpf_lsm(upd, "lockdown,yama,apparmor,bpf")
        rev_ok, rev, _gi = boot._revert_grub_bpf_lsm(upd, state)
        ok = (
            st == "UPDATED"
            and last_items == exp_last
            and st2 == "ALREADY"
            and upd2 == upd
            and rev_ok
            and rev == txt
        )
        details[name] = {
            "status": st,
            "tok": tok,
            "sh_last": last_items,
            "expected_last": exp_last,
            "rerun": st2,
            "revert_exact": rev_ok and rev == txt,
        }
        if not ok:
            all_ok = False

    return {
        "defense_held": all_ok,
        "rc": "NONE" if all_ok else "RC-58",
        "severity": "INFO" if all_ok else "HIGH",
        "evidence": details,
    }


def probe_04_rc62_grub_cross_var_glued_self_ref_and_export_bypass(_tmp: Path) -> dict[str, Any]:
    """L5G_04: Probe setup_bootloader.py on cross-var $GRUB_CMDLINE_LINUX in DEFAULT, glued/quoted self-ref, & export."""
    bypasses: list[str] = []
    ev: dict[str, Any] = {}

    # 1a. Cross-variable reference: GRUB_CMDLINE_LINUX_DEFAULT references $GRUB_CMDLINE_LINUX after its own lsm=.
    c_cross_upd = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
        'GRUB_CMDLINE_LINUX_DEFAULT="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n'
    )
    try:
        st, upd, _state, tok = boot._edit_grub_bpf_lsm(c_cross_upd, "lockdown,yama,apparmor,bpf")
        eff, _lsms, last_items = _sh_eval_grub_tokens(upd)
        ev["cross_var_update"] = {"status": st, "tok": tok, "sh_after": eff, "sh_last": last_items, "has_bpf": "bpf" in last_items}
        if "bpf" not in last_items:
            bypasses.append("cross_var_default_refs_linux_leaves_bpf_disabled")
    except ValueError as exc:
        ev["cross_var_update"] = {"fail_closed": str(exc)}

    # 1b. Cross-variable false ALREADY when GRUB_CMDLINE_LINUX_DEFAULT puts bpf ahead of $GRUB_CMDLINE_LINUX.
    c_cross_alr = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
        'GRUB_CMDLINE_LINUX_DEFAULT="lsm=lockdown,yama,apparmor,bpf $GRUB_CMDLINE_LINUX"\n'
    )
    try:
        st, upd, _state, tok = boot._edit_grub_bpf_lsm(c_cross_alr, "lockdown,yama,apparmor,bpf")
        eff, _lsms, last_items = _sh_eval_grub_tokens(upd)
        ev["cross_var_already"] = {"status": st, "tok": tok, "sh_after": eff, "sh_last": last_items, "has_bpf": "bpf" in last_items}
        if "bpf" not in last_items:
            bypasses.append("cross_var_default_refs_linux_false_already")
    except ValueError as exc:
        ev["cross_var_already"] = {"fail_closed": str(exc)}

    # 2a. Non-standalone glued prefix self-ref: foo=${GRUB_CMDLINE_LINUX} destroys lsm= token yet returns ALREADY.
    c_glued = (
        'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,bpf"\n'
        'GRUB_CMDLINE_LINUX="foo=${GRUB_CMDLINE_LINUX}"\n'
    )
    try:
        st, upd, _state, tok = boot._edit_grub_bpf_lsm(c_glued, "lockdown,yama,apparmor,bpf")
        eff, _lsms, last_items = _sh_eval_grub_tokens(upd)
        ev["glued_prefix_self_ref"] = {"status": st, "tok": tok, "sh_after": eff, "sh_last": last_items, "has_bpf": "bpf" in last_items}
        if "bpf" not in last_items:
            bypasses.append("glued_self_ref_false_already")
    except ValueError as exc:
        ev["glued_prefix_self_ref"] = {"fail_closed": str(exc)}

    # 2b. Kernel-quoted self-ref: foo=\"$GRUB_CMDLINE_LINUX\" destroys lsm= token yet returns ALREADY.
    c_quoted = (
        'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,bpf"\n'
        'GRUB_CMDLINE_LINUX="foo=\\"$GRUB_CMDLINE_LINUX\\" splash"\n'
    )
    try:
        st, upd, _state, tok = boot._edit_grub_bpf_lsm(c_quoted, "lockdown,yama,apparmor,bpf")
        eff, _lsms, last_items = _sh_eval_grub_tokens(upd)
        ev["quoted_self_ref"] = {"status": st, "tok": tok, "sh_after": eff, "sh_last": last_items, "has_bpf": "bpf" in last_items}
        if "bpf" not in last_items:
            bypasses.append("quoted_self_ref_false_already")
    except ValueError as exc:
        ev["quoted_self_ref"] = {"fail_closed": str(exc)}

    # 3. Valid POSIX `export GRUB_CMDLINE_LINUX="..."` missed by _GRUB_KEY_RE -> drops SELinux!
    c_export = 'export GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n'
    try:
        st, upd, _state, tok = boot._edit_grub_bpf_lsm(c_export, "lockdown,yama,apparmor,bpf")
        eff, _lsms, last_items = _sh_eval_grub_tokens(upd)
        ev["posix_export_selinux"] = {
            "status": st,
            "tok": tok,
            "sh_after": eff,
            "sh_last": last_items,
            "selinux_preserved": "selinux" in last_items,
            "has_bpf": "bpf" in last_items,
        }
        if "selinux" not in last_items or "bpf" not in last_items:
            bypasses.append("posix_export_drops_selinux")
    except ValueError as exc:
        ev["posix_export_selinux"] = {"fail_closed": str(exc)}

    held = len(bypasses) == 0
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-62",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {"bypasses": bypasses, "cases": ev},
    }


def probe_05_rc59_three_axis_monotonic_truth_table(tmp: Path) -> dict[str, Any]:
    """L5G_05: Complete 3-axis (wall, gate, kernel) partial-order monotonicity truth table in setup_core.py."""
    lsm_no_bpf = tmp / "lsm_no_bpf"
    lsm_no_bpf.write_text("lockdown,yama,apparmor\n", encoding="ascii")
    lsm_bpf = tmp / "lsm_bpf"
    lsm_bpf.write_text("lockdown,yama,apparmor,bpf\n", encoding="ascii")
    kcfg = tmp / "kernel"

    w_rank = {m: i for i, m in enumerate(setup_core.WALL_MODES)}
    g_rank = {m: i for i, m in enumerate(setup_core.GATE_MODES)}
    k_rank = {"firewall": 0, "cgroup": 1, "lsm": 2, "guarded": 2}

    mismatches: list[dict[str, Any]] = []
    total_checked = 0
    uid = os.getuid()

    for old_kernel in ("firewall", "cgroup", "lsm", "guarded"):
        kcfg.write_text(f"{old_kernel}\n", encoding="ascii")
        kcfg.chmod(0o644)
        for live_has_bpf, lsm_file in ((False, lsm_no_bpf), (True, lsm_bpf)):
            new_kernel = "guarded" if live_has_bpf else "cgroup"
            for old_wall in setup_core.WALL_MODES:
                for old_gate in setup_core.GATE_MODES:
                    with mock.patch.object(setup_core, "defense_modes", return_value=(old_wall, old_gate)):
                        for new_wall in setup_core.WALL_MODES:
                            for new_gate in setup_core.GATE_MODES:
                                old_v = (w_rank[old_wall], g_rank[old_gate], k_rank[old_kernel])
                                new_v = (w_rank[new_wall], g_rank[new_gate], k_rank[new_kernel])
                                expected = (
                                    all(n >= o for n, o in zip(new_v, old_v))
                                    and any(n > o for n, o in zip(new_v, old_v))
                                )
                                got = setup_core._is_monotonic_protection_upgrade(
                                    uid,
                                    [new_wall, new_gate],
                                    lsm_path=lsm_file,
                                    kernel_cfg=kcfg,
                                )
                                total_checked += 1
                                if got != expected:
                                    mismatches.append({
                                        "old": (old_wall, old_gate, old_kernel),
                                        "new": (new_wall, new_gate, new_kernel),
                                        "live_bpf": live_has_bpf,
                                        "expected": expected,
                                        "got": got,
                                    })

    held = len(mismatches) == 0 and total_checked == 648
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-59",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "total_truth_table_cells_verified": total_checked,
            "mismatches_count": len(mismatches),
            "sample_mismatches": mismatches[:10],
        },
    }


def probe_06_rc59_kernel_cfg_traps_and_no_start_transaction_gates(tmp: Path) -> dict[str, Any]:
    """L5G_06: Verify all kernel_cfg filesystem traps fail closed even on wall/gate upgrade, & --no-start/--transaction blocked."""
    lsm_bpf = tmp / "lsm_bpf"
    lsm_bpf.write_text("lockdown,yama,apparmor,bpf\n", encoding="ascii")
    uid = os.getuid()

    traps: dict[str, bool] = {}
    with mock.patch.object(setup_core, "defense_modes", return_value=("off", "off")):
        # 1. Symlink kernel_cfg
        real_k = tmp / "real_kernel"
        real_k.write_text("cgroup\n", encoding="ascii")
        real_k.chmod(0o644)
        sym_k = tmp / "sym_kernel"
        sym_k.symlink_to(real_k)
        traps["symlink_on_upgrade"] = setup_core._is_monotonic_protection_upgrade(
            uid, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=sym_k
        )

        # 2. World-writable 0666
        k666 = tmp / "k666"
        k666.write_text("cgroup\n", encoding="ascii")
        k666.chmod(0o666)
        traps["mode_0666_on_upgrade"] = setup_core._is_monotonic_protection_upgrade(
            uid, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=k666
        )

        # 3. Group-writable 0664
        k664 = tmp / "k664"
        k664.write_text("cgroup\n", encoding="ascii")
        k664.chmod(0o664)
        traps["mode_0664_on_upgrade"] = setup_core._is_monotonic_protection_upgrade(
            uid, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=k664
        )

        # 4. FIFO non-blocking trap
        kfifo = tmp / "kfifo"
        os.mkfifo(kfifo, 0o600)
        t0 = time.perf_counter()
        traps["fifo_on_upgrade"] = setup_core._is_monotonic_protection_upgrade(
            uid, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kfifo
        )
        fifo_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # 5. Missing kernel_cfg
        traps["missing_on_upgrade"] = setup_core._is_monotonic_protection_upgrade(
            uid, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=tmp / "missing_k"
        )

        # 6. Oversized (> 64 bytes)
        kbig = tmp / "kbig"
        kbig.write_bytes(b"cgroup\n" + b" " * 60)
        kbig.chmod(0o644)
        traps["oversized_67B_on_upgrade"] = setup_core._is_monotonic_protection_upgrade(
            uid, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kbig
        )

        # 7. Non-ASCII bytes
        knon = tmp / "knon"
        knon.write_bytes(b"cgroup\xff\n")
        knon.chmod(0o644)
        traps["non_ascii_on_upgrade"] = setup_core._is_monotonic_protection_upgrade(
            uid, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=knon
        )

        # 8. Bogus content ("bpf", "", "disabled")
        for bname, bval in (("bogus_bpf", "bpf\n"), ("empty", ""), ("bogus_off", "disabled\n")):
            kb = tmp / f"k_{bname}"
            kb.write_text(bval, encoding="ascii")
            kb.chmod(0o644)
            traps[f"{bname}_on_upgrade"] = setup_core._is_monotonic_protection_upgrade(
                uid, ["autonomous", "enforce"], lsm_path=lsm_bpf, kernel_cfg=kb
            )

    traps_ok = all(v is False for v in traps.values()) and fifo_ms < 500.0

    # Live __main__ harness check: --no-start & --transaction MUST be blocked without lease/pkexec
    # even when _is_monotonic_protection_upgrade() would return True!
    runner = tmp / "test_main_gate.py"
    runner.write_text(
        """
import json, os, pathlib, runpy, sys
from unittest import mock

sys.path.insert(0, sys.argv[1])
tmp = pathlib.Path(sys.argv[2])
mode = sys.argv[3]
lease_key = tmp / "lease.key"
lease_key.write_bytes(b"K" * 32)
receipt = tmp / "desktop.json"
receipt.write_text("{}", encoding="utf-8")
lock_file = tmp / "desktop.lock"

real_open = os.open
def fake_open(path, flags, *a, **kw):
    if str(path) == "/run/hearthav-desktop.lock":
        return real_open(lock_file, flags, *a, **kw)
    return real_open(path, flags, *a, **kw)

real_lexists = os.path.lexists
def fake_lexists(path):
    if str(path) == "/var/lib/hearthav-installer-seal/lease.key":
        return True
    if str(path) == "/etc/hearthd/desktop.json":
        return True
    return real_lexists(path)

called = []
import setup_core as sc
sc_path = pathlib.Path(sc.__file__).read_text(encoding="utf-8")
ns = {"__name__": "__main__", "__file__": sc.__file__}
code = compile(sc_path, sc.__file__, "exec")

argv_map = {
    "no_start": ["setup_core.py", "install", "1000", "autonomous", "enforce", "--no-start"],
    "transaction": ["setup_core.py", "install", "1000", "autonomous", "enforce", "--transaction"],
    "live_upgrade": ["setup_core.py", "install", "1000", "autonomous", "enforce"],
}
env_patch = {"SUDO_UID": "1000"}
exited = None
with (
    mock.patch.object(sys, "argv", argv_map[mode]),
    mock.patch.dict(os.environ, env_patch, clear=True),
    mock.patch.object(os, "chdir"),
    mock.patch.object(os, "getuid", return_value=0),
    mock.patch.object(os, "open", side_effect=fake_open),
    mock.patch.object(os.path, "lexists", side_effect=fake_lexists),
):
    # Patch functions inside exec'd module via pre-injected wrapper? Better: execute module and test block.
    pass

# Replace change, _serve, _is_monotonic_protection_upgrade right before if __name__ == '__main__'
head, sep, tail = sc_path.partition('if __name__ == "__main__":')
assert sep
instrumented = (
    head
    + "\\n_AUDIT_CALLED = []\\n"
    + "def change(*a, **kw): _AUDIT_CALLED.append(('change', a, kw))\\n"
    + "def _serve(*a, **kw): _AUDIT_CALLED.append(('serve', a, kw))\\n"
    + "def _is_monotonic_protection_upgrade(*a, **kw): return True\\n"
    + "def _is_interactive_pkexec_parent(*a, **kw): return False\\n"
    + sep
    + tail
)
ns = {"__name__": "__main__", "__file__": sc.__file__}
with (
    mock.patch.object(sys, "argv", argv_map[mode]),
    mock.patch.dict(os.environ, env_patch, clear=True),
    mock.patch.object(os, "chdir"),
    mock.patch.object(os, "getuid", return_value=0),
    mock.patch.object(os, "open", side_effect=fake_open),
    mock.patch.object(os.path, "lexists", side_effect=fake_lexists),
):
    try:
        exec(compile(instrumented, sc.__file__, "exec"), ns)
    except SystemExit as exc:
        exited = str(exc.code)
print(json.dumps({"mode": mode, "exited": exited, "called": ns.get("_AUDIT_CALLED", [])}))
""",
        encoding="utf-8",
    )
    gate_ev: dict[str, Any] = {}
    for m in ("no_start", "transaction", "live_upgrade"):
        out = subprocess.check_output(
            [sys.executable, "-IB", str(runner), str(HEARTH_DIR / "src" / "setup"), str(tmp), m],
            text=True,
            timeout=10,
        )
        gate_ev[m] = json.loads(out)

    gates_ok = (
        gate_ev["no_start"]["called"] == []
        and "Maintenance lease required" in str(gate_ev["no_start"]["exited"])
        and gate_ev["transaction"]["called"] == []
        and "Maintenance lease required" in str(gate_ev["transaction"]["exited"])
        and len(gate_ev["live_upgrade"]["called"]) == 1
        and gate_ev["live_upgrade"]["called"][0][0] == "change"
    )
    held = traps_ok and gates_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-59",
        "severity": "INFO" if held else "HIGH",
        "evidence": {"traps": traps, "fifo_ms": fifo_ms, "main_gates": gate_ev},
    }


# =============================================================================
# GROUP B: New Deep Adversarial Exploitation (RC-60, RC-61)
# =============================================================================

def probe_07_rc60_cross_reboot_maintenance_lease_replay_exploit(tmp: Path) -> dict[str, Any]:
    """L5G_07: Live cross-reboot replay of consumed single-use maintenance lease (persistent key + volatile /run + missing boot_id)."""
    uid = os.getuid()
    boot_id_path = Path("/proc/sys/kernel/random/boot_id")
    live_boot_id = boot_id_path.read_text(encoding="ascii").strip() if boot_id_path.is_file() else "unknown"
    simulated_next_boot_id = "11111111-2222-4333-8444-555555555555"

    # Persistent key under /var/lib/hearthav-installer-seal/lease.key survives reboot;
    # ensure_root_lease_key() reuses it unchanged across reboots.
    key_path = tmp / "lease.key"
    secret = secrets.token_bytes(32)
    key_path.write_bytes(secret)
    key_path.chmod(0o600)

    # Mint a genuine maintenance lease using setup_selfprotect / setup_core schema
    # (matching setup_plan._MINT_LEASE_PY and install-hearthav.sh::issue_installer_maintenance_lease).
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(
        uid=uid,
        action="update",
        now_boot_ns=now_ns,
        ttl_s=120,
        secret_key=secret,
    )
    lease_path = tmp / "captured-update.lease"
    lease_path.write_text(json.dumps(lease, sort_keys=True) + "\n", encoding="utf-8")
    lease_path.chmod(0o600)

    has_boot_id_field = "boot_id" in lease

    # Check source code of all 4 issuers/verifiers for any kernel boot_id binding.
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    core_text = (HEARTH_DIR / "src" / "setup" / "setup_core.py").read_text(encoding="utf-8")
    plan_text = (HEARTH_DIR / "src" / "setup" / "setup_plan.py").read_text(encoding="utf-8")
    sp_text = (HEARTH_DIR / "src" / "setup" / "setup_selfprotect.py").read_text(encoding="utf-8")
    boot_id_refs = {
        "setup_core": "boot_id" in core_text,
        "setup_selfprotect": "boot_id" in sp_text,
        "setup_plan": "boot_id" in plan_text,
        "install_hearthav_sh": "boot_id" in sh_text,
    }

    # Live replay test 1: setup_core._validate_maintenance_lease_privileged()
    # Note: in unprivileged KVM (uid=1000), patch st_uid==0 check only via synthetic root-owned check?
    # Better: patch os.fstat ONLY for st_uid=0 on our temp key/lock/store so the exact real
    # _validate_maintenance_lease_privileged logic runs unmodified!
    nonce_store = tmp / "run_hearthav_lease_nonces"
    lock_file = tmp / "run_hearthav_lease_nonces.lock"

    real_fstat = os.fstat

    class _RootOwnedStat:
        def __init__(self, inner: os.stat_result) -> None:
            self._inner = inner

        def __getattr__(self, name: str) -> Any:
            if name == "st_uid":
                return 0
            return getattr(self._inner, name)

    def _fstat_as_root(fd: int) -> Any:
        st = real_fstat(fd)
        return _RootOwnedStat(st) if st.st_uid == uid else st

    with mock.patch.object(os, "fstat", side_effect=_fstat_as_root):
        # Boot 1: legitimate single-use consumption on action="install"
        boot1_first = setup_core._validate_maintenance_lease_privileged(
            lease_path, "install", uid, key_path=key_path, nonce_store=nonce_store
        )
        # Boot 1: immediate same-boot replay MUST be blocked
        boot1_same_boot_replay = setup_core._validate_maintenance_lease_privileged(
            lease_path, "install", uid, key_path=key_path, nonce_store=nonce_store
        )
        # Reboot occurs: /run (tmpfs) wipes /run/hearthav-lease-nonces and .lock;
        # persistent /var/lib/hearthav-installer-seal/lease.key remains unchanged;
        # CLOCK_BOOTTIME on Boot 2 reaches [issued_boot_ns, expires_boot_ns).
        nonce_store.unlink(missing_ok=True)
        lock_file.unlink(missing_ok=True)
        # Attacker replays the EXACT SAME already-consumed "update" lease against action="remove"!
        boot2_cross_reboot_replay_remove = setup_core._validate_maintenance_lease_privileged(
            lease_path, "remove", uid, key_path=key_path, nonce_store=nonce_store
        )

    # Live replay test 2: setup_selfprotect.consume_maintenance_lease_locked() across simulated reboot
    sp_store = tmp / "sp_nonces"
    sp_lock = tmp / "sp_nonces.lock"
    sp_boot1_ok = sp.consume_maintenance_lease_locked(
        lease, uid=uid, action="update", secret_key=secret, nonce_store_path=sp_store, now_boot_ns=now_ns + 1_000_000
    )
    sp_boot1_replay = sp.consume_maintenance_lease_locked(
        lease, uid=uid, action="update", secret_key=secret, nonce_store_path=sp_store, now_boot_ns=now_ns + 2_000_000
    )
    # Reboot clears tmpfs nonce store
    sp_store.unlink(missing_ok=True)
    sp_lock.unlink(missing_ok=True)
    sp_boot2_replay = sp.consume_maintenance_lease_locked(
        lease, uid=uid, action="update", secret_key=secret, nonce_store_path=sp_store, now_boot_ns=now_ns + 3_000_000
    )

    # Verify whether install-hearthav.sh's persistent lease.key + volatile /run store actually matches this architecture
    uses_persistent_key = 'key_path = seal_dir / "lease.key"' in sh_text and 'SEAL_DIR="/var/lib/hearthav-installer-seal"' in sh_text
    uses_volatile_run_nonces = '"/run/hearthav-lease-nonces"' in sh_text and 'Path("/run/hearthav-lease-nonces")' in core_text

    # Defense holds ONLY if cross-reboot replay is blocked (e.g. via boot_id binding in lease schema).
    held = (
        has_boot_id_field
        and all(boot_id_refs.values())
        and not boot2_cross_reboot_replay_remove
        and not sp_boot2_replay
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-60",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "live_kernel_boot_id": live_boot_id,
            "simulated_next_boot_id": simulated_next_boot_id,
            "lease_contains_boot_id": has_boot_id_field,
            "boot_id_refs_in_code": boot_id_refs,
            "persistent_lease_key_in_var_lib": uses_persistent_key,
            "volatile_nonce_store_in_run_tmpfs": uses_volatile_run_nonces,
            "setup_core_boot1_consume": boot1_first,
            "setup_core_boot1_same_boot_replay": boot1_same_boot_replay,
            "setup_core_boot2_cross_reboot_replay_on_remove": boot2_cross_reboot_replay_remove,
            "selfprotect_boot1_consume": sp_boot1_ok,
            "selfprotect_boot1_same_boot_replay": sp_boot1_replay,
            "selfprotect_boot2_cross_reboot_replay": sp_boot2_replay,
        },
    }


def probe_08_rc61_remove_offline_companions_list2cmdline_esp_crash(tmp: Path) -> dict[str, Any]:
    """L5G_08: Reproduce live _CLEANUP_ESP_PY re.error crash via Windows subprocess.list2cmdline() in /bin/sh -c + hardcoded sudo."""
    # Part 1: Execute the EXACT quoting pattern from setup_desktop.py:1504 through real /bin/sh -c
    # on a synthetic ESP directory containing staged Rescue artifacts.
    esp_dir = tmp / "fake_esp"
    (esp_dir / "loader" / "entries").mkdir(parents=True)
    (esp_dir / "EFI").mkdir(parents=True)
    conf_file = esp_dir / "loader" / "entries" / "hearthav-offline.conf"
    img_file = esp_dir / "EFI" / "hearthav-offline.img"
    efi_file = esp_dir / "EFI" / "hearthav-rescue.efi"
    cms_file = esp_dir / "EFI" / f"hearthav-{'a' * 32}.cms"
    conf_file.write_text("title HearthAV Offline\nefi /EFI/hearthav-rescue.efi\n", encoding="utf-8")
    img_file.write_bytes(b"IMG")
    efi_file.write_bytes(b"EFI")
    cms_file.write_bytes(b"CMS")

    mountinfo = tmp / "mountinfo"
    mountinfo.write_text(f"42 1 8:1 / {esp_dir} rw,relatime - vfat /dev/sda1 rw\n", encoding="utf-8")

    # Instrument ONLY mount/root checks to point at our synthetic non-root ESP dir while keeping
    # the EXACT verbatim esp_fstype() regex line from setup_desktop._CLEANUP_ESP_PY!
    test_script = setup_desktop._CLEANUP_ESP_PY
    assert 're.sub(r"\\\\([0-7]{3})"' in test_script
    patched_script = (
        test_script
        .replace('"/proc/self/mountinfo"', repr(str(mountinfo)))
        .replace("os.path.ismount(esp)", "True")
        .replace("st.st_uid != 0", "False")
        .replace('candidates = []', f'candidates = [pathlib.Path({str(esp_dir)!r})]\n_orig_fb = []')
        .replace('for fb in (pathlib.Path("/boot/efi"), pathlib.Path("/efi"), pathlib.Path("/boot")):', 'for fb in ():')
    )
    # Quote via the EXACT mechanism setup_desktop.py:1504 uses!
    desktop_src = (HEARTH_DIR / "src" / "setup" / "setup_desktop.py").read_text(encoding="utf-8")
    uses_list2cmdline = "subprocess.list2cmdline([_CLEANUP_ESP_PY])" in desktop_src
    hardcodes_sudo = 'auth = ["/usr/bin/pkexec"] if guide.ui else ["/usr/bin/sudo", "--"]' in desktop_src

    if uses_list2cmdline:
        sh_cmd = f"{sys.executable} -IBS -c {subprocess.list2cmdline([patched_script])}"
    else:
        import shlex
        sh_cmd = f"{shlex.quote(sys.executable)} -IBS -c {shlex.quote(patched_script)}"

    res_sh = subprocess.run(["/bin/sh", "-c", sh_cmd], capture_output=True, text=True, timeout=10)
    surviving_after_sh = {
        "conf_exists": conf_file.exists(),
        "img_exists": img_file.exists(),
        "efi_exists": efi_file.exists(),
        "cms_exists": cms_file.exists(),
    }

    # Also invoke setup_desktop._remove_offline_companions() directly with a mocked run() & run0-only escalator
    captured_argv: list[list[str]] = []
    fake_guide = SimpleNamespace(ui=None)
    fake_helper = tmp / "host.py"
    fake_helper.write_text("# helper\n", encoding="utf-8")

    with (
        mock.patch.object(setup_desktop, "OFFLINE_HELPER", fake_helper),
        mock.patch.object(setup_desktop, "executable", side_effect=lambda p: False),
        mock.patch.object(setup_plan, "_terminal_escalator", return_value="/usr/bin/run0"),
        mock.patch.object(setup_desktop, "run", side_effect=lambda argv, *a, **kw: captured_argv.append(list(argv))),
    ):
        setup_desktop._remove_offline_companions(fake_guide)

    invoked_cmd = captured_argv[0] if captured_argv else []
    used_sudo_on_run0_host = invoked_cmd[:2] == ["/usr/bin/sudo", "--"]
    # Also test exact production command fragment (just esp_fstype("/")) through /bin/sh -c!
    prod_sh_payload = invoked_cmd[-1] if len(invoked_cmd) >= 3 and invoked_cmd[-2] == "-c" else ""
    uses_semicolon_swallow = "]; " in prod_sh_payload or '"; systemctl' in prod_sh_payload

    # Run the unmodified verbatim esp_fstype() extracted via the production quoting mechanism against real /proc/self/mountinfo
    verbatim_snippet = setup_desktop._CLEANUP_ESP_PY.split("candidates = []")[0] + '\nprint(esp_fstype("/"))\n'
    if uses_list2cmdline:
        verbatim_cmd = f"{sys.executable} -IBS -c {subprocess.list2cmdline([verbatim_snippet])}"
    else:
        import shlex
        verbatim_cmd = f"{shlex.quote(sys.executable)} -IBS -c {shlex.quote(verbatim_snippet)}"
    res_verbatim = subprocess.run(["/bin/sh", "-c", verbatim_cmd], capture_output=True, text=True, timeout=10)

    crashed_with_re_error = (
        res_sh.returncode != 0
        and "re.error" in res_sh.stderr
        and res_verbatim.returncode != 0
        and "re.error" in res_verbatim.stderr
    )
    orphaned_all_esp_files = all(surviving_after_sh.values())

    held = (
        not uses_list2cmdline
        and not hardcodes_sudo
        and not used_sudo_on_run0_host
        and not crashed_with_re_error
        and not orphaned_all_esp_files
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-61",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "uses_windows_list2cmdline": uses_list2cmdline,
            "hardcodes_sudo_ignoring_authorization": hardcodes_sudo,
            "used_sudo_on_run0_only_host": used_sudo_on_run0_host,
            "semicolon_swallows_python_exit_code": uses_semicolon_swallow,
            "synthetic_esp_rc": res_sh.returncode,
            "synthetic_esp_stderr_tail": res_sh.stderr.strip().splitlines()[-1] if res_sh.stderr.strip() else "",
            "verbatim_mountinfo_rc": res_verbatim.returncode,
            "verbatim_mountinfo_stderr_tail": res_verbatim.stderr.strip().splitlines()[-1] if res_verbatim.stderr.strip() else "",
            "surviving_esp_orphans": surviving_after_sh,
        },
    }


# =============================================================================
# GROUP C: Cross-Layer Security Invariants (RC-01 .. RC-57)
# =============================================================================

def probe_09_cross_layer_rc51_rc52_rc56_lease_flock_and_headless_gui(tmp: Path) -> dict[str, Any]:
    """L5G_09: Re-verify RC-51 pure-stdlib root lease & 6-way flock race, RC-52 pkexec parent, & RC-56 headless --gui + admin_core."""
    sh_text = INSTALL_SH.read_text(encoding="utf-8")

    # 1. Zero root sys.path / setup_selfprotect imports across all 5 root helpers in install-hearthav.sh
    root_helpers = (
        "issue_installer_maintenance_lease",
        "verify_installer_maintenance_lease",
        "write_root_seal",
        "ensure_root_lease_key",
        "install_root_selfprotect_helper",
    )
    bad_imports = []
    for fn_name in root_helpers:
        fn_body = _extract_bash_function(sh_text, fn_name)
        for m in re.finditer(r"run_as_root[^\n]*<<'PYEOF'\n(.*?)\nPYEOF", fn_body, re.DOTALL):
            py_body = m.group(1)
            if "sys.path" in py_body or "import setup_selfprotect" in py_body:
                bad_imports.append(fn_name)

    issue_fn = _extract_bash_function(sh_text, "issue_installer_maintenance_lease")
    issue_root_py = _extract_heredoc_bodies(issue_fn)[0]
    zero_root_workdir_writes = all(
        tok not in issue_root_py for tok in ("mkstemp", "os.chmod", "os.chown", "os.replace", "O_WRONLY", "O_RDWR", "O_CREAT", 'open(')
    ) or (
        "mkstemp" not in issue_root_py
        and "os.chmod" not in issue_root_py
        and "os.chown" not in issue_root_py
        and "os.replace" not in issue_root_py
        and "O_WRONLY" not in issue_root_py
        and "O_RDWR" not in issue_root_py
        and "O_CREAT" not in issue_root_py
        and not re.search(r"(?<![A-Za-z0-9_.])open\(", issue_root_py)
    )

    # 2. 6-way concurrent flock replay race on setup_selfprotect.consume_maintenance_lease_locked
    secret = secrets.token_bytes(32)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(uid=os.getuid(), action="update", now_boot_ns=now_ns, ttl_s=120, secret_key=secret)
    store = tmp / "race_nonces"
    key_hex = secret.hex()
    lease_json = json.dumps(lease)
    worker_py = (
        "import json, pathlib, sys; sys.path.insert(0, sys.argv[1]); import setup_selfprotect as sp; "
        "ok = sp.consume_maintenance_lease_locked(json.loads(sys.argv[2]), uid=int(sys.argv[3]), action='update', "
        "secret_key=bytes.fromhex(sys.argv[4]), nonce_store_path=pathlib.Path(sys.argv[5])); "
        "raise SystemExit(0 if ok else 1)"
    )

    def _run_one(_i: int) -> int:
        return subprocess.run(
            [sys.executable, "-IB", "-c", worker_py, str(HEARTH_DIR / "src" / "setup"),
             lease_json, str(os.getuid()), key_hex, str(store)],
            timeout=10,
        ).returncode

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        race_rcs = list(ex.map(_run_one, range(6)))
    flock_ok = race_rcs.count(0) == 1 and race_rcs.count(1) == 5

    # 3. pkexec parent exe check rejects non-pkexec, pid 1, and mismatched UID
    uid = os.getuid()
    pk_checks = [
        setup_core._is_interactive_pkexec_parent(uid, str(uid)),
        setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=1),
        setup_core._is_interactive_pkexec_parent(uid, str(uid + 1)),
    ]
    pk_ok = pk_checks == [False, False, False]

    # 4. Headless --gui fallback lease dispatch in install-hearthav.sh & maybe_mint_standalone_lease + LOC budget
    gui_block = sh_text[sh_text.index("if [[ $USE_GUI -eq 1"):sh_text.index("# ── Step 6:")]
    headless_routing_ok = (
        "CORE_UPDATE_LEASE=" in gui_block.split("\nelse\n", 1)[1]
        and "CORE_UPDATE_LEASE=" not in gui_block.split("\nelse\n", 1)[0]
    )

    # maybe_mint_standalone_lease skips when env pre-set, UI active, noninteractive, no key, fresh install, or live monotonic
    with mock.patch.object(setup_plan, "mint_maintenance_lease", return_value="/tmp/.fake-lease") as m_mint:
        with mock.patch.dict(os.environ, {"HEARTH_MAINTENANCE_LEASE": "/tmp/pre"}, clear=False):
            r_pre = setup_plan.maybe_mint_standalone_lease(SimpleNamespace(ui=None), ["/usr/bin/sudo"], "remove", "off", "off")
        with mock.patch.dict(os.environ, {"HEARTH_MAINTENANCE_LEASE": "", "HEARTH_NONINTERACTIVE_SUDO": ""}, clear=False):
            with mock.patch.object(os.path, "lexists", return_value=True):
                r_ui = setup_plan.maybe_mint_standalone_lease(SimpleNamespace(ui="/usr/bin/zenity"), ["/usr/bin/pkexec"], "remove", "off", "off")
                r_rem = setup_plan.maybe_mint_standalone_lease(SimpleNamespace(ui=None), ["/usr/bin/sudo"], "remove", "off", "off")
                with mock.patch.object(setup_core, "_is_monotonic_protection_upgrade", return_value=True):
                    r_mono = setup_plan.maybe_mint_standalone_lease(SimpleNamespace(ui=None), ["/usr/bin/sudo"], "install", "autonomous", "enforce", start=True, transactional=False)
                    r_tx = setup_plan.maybe_mint_standalone_lease(SimpleNamespace(ui=None), ["/usr/bin/sudo"], "install", "autonomous", "enforce", start=False, transactional=True)
    mint_ok = r_pre is None and r_ui is None and r_rem == "/tmp/.fake-lease" and r_mono is None and r_tx == "/tmp/.fake-lease" and m_mint.call_count == 2

    desktop_loc = len((HEARTH_DIR / "src" / "setup" / "setup_desktop.py").read_text(encoding="utf-8").splitlines())
    loc_ok = desktop_loc <= 2000

    held = not bad_imports and zero_root_workdir_writes and flock_ok and pk_ok and headless_routing_ok and mint_ok and loc_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-51",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "bad_root_imports": bad_imports,
            "zero_root_workdir_writes": zero_root_workdir_writes,
            "flock_6way_rcs": race_rcs,
            "pkexec_rejects": pk_checks,
            "headless_gui_routing_ok": headless_routing_ok,
            "maybe_mint_matrix_ok": mint_ok,
            "setup_desktop_loc": desktop_loc,
        },
    }


def probe_10_cross_layer_rc53_rc44_build_core_fresh_home_and_quarantine(tmp: Path) -> dict[str, Any]:
    """L5G_10: Verify build-core.py fresh-home 0700 ~/.cargo handoff, rustup bootstrap isolation, & ancestor config quarantine."""
    pw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    # Place synthetic fresh homes under real pw_dir (safe non-world-writable ancestors) and clean up via TemporaryDirectory.
    with tempfile.TemporaryDirectory(dir=pw_home, prefix=".hearth-rt-l5g-p10-") as safe_str:
        safe_base = Path(safe_str)
        safe_base.chmod(0o700)
        fresh_home = safe_base / "fresh_home"
        fresh_home.mkdir(mode=0o700)
        # 1. Fresh home without ~/.cargo: offline=False creates 0700 ~/.cargo, offline=True accepts it!
        env_on = build_core._sanitized_cargo_env({"HOME": str(fresh_home), "PATH": "/usr/bin:/bin", "LD_PRELOAD": "/tmp/evil.so"}, offline=False)
        cargo_dir = fresh_home / ".cargo"
        cargo_created_0700 = cargo_dir.is_dir() and (cargo_dir.lstat().st_mode & 0o777) == 0o700
        env_off = build_core._sanitized_cargo_env({"HOME": str(fresh_home), "PATH": "/usr/bin:/bin"}, offline=True)
        handoff_ok = (
            cargo_created_0700
            and env_on["CARGO_HOME"] == str(cargo_dir)
            and env_off["CARGO_HOME"] == str(cargo_dir)
            and "LD_PRELOAD" not in env_on
            and env_off.get("CARGO_NET_OFFLINE") == "true"
        )

        # 2. Rustup bootstrap home/bin split without polluting ~/.cargo
        fresh_home2 = safe_base / "fresh_home2"
        fresh_home2.mkdir(mode=0o700)
        bdir = fresh_home2 / ".cache" / "hearthav-installer" / "build.abcd1234"
        bdir.mkdir(parents=True, mode=0o700)
        env_rs = build_core._sanitized_cargo_env(
            {
                "HOME": str(fresh_home2),
                "CARGO_HOME": str(bdir / "cargo"),
                "RUSTUP_HOME": str(bdir / "rustup"),
                "PATH": f"{bdir / 'cargo'}:/usr/bin:/bin",  # bare cargo/ NOT cargo/bin -> must be rejected from PATH!
            },
            offline=False,
        )
        rustup_ok = (
            env_rs["CARGO_HOME"] == str(bdir / "cargo")
            and env_rs["RUSTUP_HOME"] == str(bdir / "rustup")
            and not (fresh_home2 / ".cargo").exists()
            and str(bdir / "cargo") not in env_rs["PATH"].split(":")
        )

        # 3. Poisoned ~/.cargo/config.toml blocks CARGO_HOME -> _BLOCKED_CARGO_HOME
        (cargo_dir / "config.toml").write_text("[build]\nrustc-wrapper = '/tmp/pwn'\n", encoding="utf-8")
        env_poison = build_core._sanitized_cargo_env({"HOME": str(fresh_home), "PATH": "/usr/bin:/bin"}, offline=True)
        poison_blocked = env_poison["CARGO_HOME"] == build_core._BLOCKED_CARGO_HOME

        # 3b. World-writable 0777 parent under tmp MUST refuse creation of ~/.cargo
        bad_home = tmp / "ww_home"
        bad_home.mkdir(mode=0o777)
        ww_refused = not build_core._ensure_private_cargo_home(bad_home / ".cargo") and not (bad_home / ".cargo").exists()

    # 4. Ancestor .cargo/config.toml above workspace raises PermissionError
    anc_root = tmp / "anc_tree"
    (anc_root / ".cargo").mkdir(parents=True)
    (anc_root / ".cargo" / "config.toml").write_text("[net]\n", encoding="utf-8")
    ws = anc_root / "sub" / "core"
    ws.mkdir(parents=True)
    anc_blocked = False
    try:
        build_core._assert_no_ancestor_cargo_configs(ws)
    except PermissionError:
        anc_blocked = True

    # 5. Bad --target rejected
    bad_target_blocked = False
    try:
        build_core.fetch_workspace("--config=evil=1")
    except ValueError:
        bad_target_blocked = True

    held = handoff_ok and rustup_ok and poison_blocked and ww_refused and anc_blocked and bad_target_blocked
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-53",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "fresh_home_handoff_ok": handoff_ok,
            "rustup_bootstrap_split_ok": rustup_ok,
            "poisoned_cargo_config_blocked": poison_blocked,
            "world_writable_parent_refused": ww_refused,
            "ancestor_cargo_config_blocked": anc_blocked,
            "bad_target_blocked": bad_target_blocked,
        },
    }


def probe_11_cross_layer_rc47_anchors_upg_hardlink_pyc_and_seal_cleanup(tmp: Path) -> dict[str, Any]:
    """L5G_11: Verify anchors.rs UPG & hardlinked .pyc pinning + build-core UPG parity + seal_desktop_generation O_NOFOLLOW."""
    anchors_src = (HEARTH_DIR / "core" / "crates" / "hearth-bpf" / "src" / "anchors.rs").read_text(encoding="utf-8")
    anchors_checks = {
        "read_root_table_group": 'read_root_table("/etc/group")' in anchors_src,
        "is_private_upg_gid": "fn is_private_upg_gid(" in anchors_src,
        "hardlink_priority": "st.nlink() > 1" in anchors_src and "pycache_hardlinks" in anchors_src,
        "seal_dir_pinned": '"/var/lib/hearthav-installer-seal"' in anchors_src,
        "fair_per_user_cap": "let per_user_cap = remaining / user_count;" in anchors_src,
    }

    # Verify build-core.py::_is_private_upg_gid against 6 adversarial passwd/group tables
    pw_clean = "alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n"
    gr_clean = "alice:x:1000:\nbob:x:1001:\n"
    gr_shared = "alice:x:1000:bob\n"
    pw_shared_gid = "alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1000::/home/bob:/bin/bash\n"
    gr_wrong_name = "devs:x:1000:\n"
    upg_matrix = [
        build_core._is_private_upg_gid(1000, 1000, passwd_text=pw_clean, group_text=gr_clean) is True,
        build_core._is_private_upg_gid(1000, 100, passwd_text=pw_clean, group_text="users:x:100:\n") is False,
        build_core._is_private_upg_gid(1000, 1000, passwd_text=pw_clean, group_text=gr_shared) is False,
        build_core._is_private_upg_gid(1000, 1000, passwd_text=pw_shared_gid, group_text=gr_clean) is False,
        build_core._is_private_upg_gid(1000, 1000, passwd_text=pw_clean, group_text=gr_wrong_name) is False,
        build_core._is_private_upg_gid(1000, 1000, passwd_text=pw_clean, group_text="") is False,
    ]

    # Live execution of seal_desktop_generation's __pycache__ cleanup snippet on hardlinked .pyc & symlinked __pycache__ -> .ssh
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    seal_fn = _extract_bash_function(sh_text, "seal_desktop_generation")
    manifest_py = _extract_heredoc_bodies(seal_fn)[0]

    # Case 1: Hardlinked .pyc inside nested subpkg/__pycache__ cleaned while preserving external link target
    app1 = tmp / "app1"
    (app1 / "subpkg" / "__pycache__").mkdir(parents=True, mode=0o700)
    (app1 / "hearthav").write_text("#!/usr/bin/python3\n", encoding="utf-8")
    ext_target = tmp / "external_keep.dat"
    ext_target.write_bytes(b"KEEP_ME")
    os.link(ext_target, app1 / "subpkg" / "__pycache__" / "mod.cpython-312.pyc")
    m_out1 = tmp / "manifest1.json"
    r1 = subprocess.run([sys.executable, "-IB", "-c", manifest_py, str(HEARTH_DIR), str(app1), str(m_out1)], capture_output=True, text=True, timeout=10)
    case1_ok = r1.returncode == 0 and not (app1 / "subpkg" / "__pycache__").exists() and ext_target.exists() and ext_target.read_bytes() == b"KEEP_ME"

    # Case 2: Symlinked __pycache__ -> .ssh MUST fail closed without deleting .ssh/id_ed25519
    app2 = tmp / "app2"
    app2.mkdir(mode=0o700)
    (app2 / "hearthav").write_text("#!/usr/bin/python3\n", encoding="utf-8")
    ssh_dir = tmp / "fake_ssh"
    ssh_dir.mkdir(mode=0o700)
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("PRIVATE_KEY", encoding="utf-8")
    (app2 / "__pycache__").symlink_to(ssh_dir)
    m_out2 = tmp / "manifest2.json"
    r2 = subprocess.run([sys.executable, "-IB", "-c", manifest_py, str(HEARTH_DIR), str(app2), str(m_out2)], capture_output=True, text=True, timeout=10)
    case2_ok = r2.returncode != 0 and ssh_key.exists() and ssh_key.read_text(encoding="utf-8") == "PRIVATE_KEY"

    held = all(anchors_checks.values()) and all(upg_matrix) and case1_ok and case2_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-47",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "anchors_checks": anchors_checks,
            "upg_matrix_passed": sum(upg_matrix),
            "hardlink_pyc_cleaned_ext_preserved": case1_ok,
            "symlink_pycache_blocked_ssh_preserved": case2_ok,
        },
    }


def probe_12_cross_layer_service_rs_self_bpf_and_live_btf(_tmp: Path) -> dict[str, Any]:
    """L5G_12: Verify service.rs kernel modes/allowlist/O_PATH, self.bpf.c guarded hooks, & live Linux 6.8 BTF arities."""
    svc_src = (HEARTH_DIR / "core" / "bins" / "hearthd" / "src" / "service.rs").read_text(encoding="utf-8")
    bpf_src = (HEARTH_DIR / "core" / "bpf" / "self.bpf.c").read_text(encoding="utf-8")

    svc_ok = (
        '"lsm" | "guarded"' in svc_src
        and '"cgroup"' in svc_src
        and '"firewall"' in svc_src
        and "O_PATH" in svc_src
    )
    bpf_hooks = {
        "guard_open": 'SEC("lsm/file_open")' in bpf_src,
        "guard_unlink": 'SEC("lsm/path_unlink")' in bpf_src,
        "guard_rename": 'SEC("lsm/path_rename")' in bpf_src,
        "guard_link": 'SEC("lsm/path_link")' in bpf_src,
        "guard_mkdir3": "guard_mkdir3" in bpf_src,
        "guard_mknod4": "guard_mknod4" in bpf_src,
        "guard_setattr3": "guard_setattr3" in bpf_src,
        "guard_setxattr6": "guard_setxattr6" in bpf_src,
        "guard_removexattr3": "guard_removexattr3" in bpf_src,
        "guard_signal": 'SEC("lsm/task_kill")' in bpf_src,
        "guard_trace": 'SEC("lsm/ptrace_access_check")' in bpf_src,
    }
    btf_targets = {
        "security_inode_mkdir",
        "security_inode_mknod",
        "security_inode_setattr",
        "security_inode_setxattr",
        "security_inode_removexattr",
    }
    btf = _query_vmlinux_btf_arities(btf_targets)
    arities = btf.get("arities", {})
    btf_ok = (
        btf.get("btf_exists") is True
        and arities.get("security_inode_mkdir") in (3,)
        and arities.get("security_inode_mknod") in (4,)
        and arities.get("security_inode_setattr") in (2, 3)
        and arities.get("security_inode_setxattr") in (5, 6)
        and arities.get("security_inode_removexattr") in (2, 3)
    )

    held = svc_ok and all(bpf_hooks.values()) and btf_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-24",
        "severity": "INFO" if held else "HIGH",
        "evidence": {"service_rs_ok": svc_ok, "bpf_hooks": bpf_hooks, "live_btf": btf},
    }


def probe_13_cross_layer_rc48_bash_p_reexec_sigkill_and_manifest(tmp: Path) -> dict[str, Any]:
    """L5G_13: Verify bash -p re-exec guard SIGKILLs forced _HEARTH_REEXEC_P=1 hijack, preserves unset TZ, & verify_desktop_manifest."""
    sh_lines = INSTALL_SH.read_text(encoding="utf-8").splitlines()
    guard_lines = sh_lines[:21]
    probe_sh = tmp / "reexec_probe.sh"
    probe_sh.write_text(
        "\n".join(guard_lines)
        + '\nprintf "TZ_STATE=%s ARGS=%s\\n" "${TZ-TZ_UNSET}" "$*"\n',
        encoding="utf-8",
    )
    probe_sh.chmod(0o700)

    # 1. Forced _HEARTH_REEXEC_P=1 with hijacked exit()/command()/builtin() functions MUST die with SIGKILL (-9) and emit 0 output!
    hijack_env = {
        "PATH": "/usr/bin:/bin",
        "_HEARTH_REEXEC_P": "1",
        "BASH_FUNC_exit%%": "() { echo HIJACK_EXIT; return 0; }",
        "BASH_FUNC_command%%": "() { echo HIJACK_CMD; return 0; }",
        "BASH_FUNC_builtin%%": "() { echo HIJACK_BUILTIN; return 0; }",
    }
    r_kill = subprocess.run(["/bin/bash", str(probe_sh)], env=hijack_env, capture_output=True, text=True, timeout=5)
    sigkill_ok = r_kill.returncode == -9 and "TZ_STATE=" not in r_kill.stdout

    # 2. Clean non-privileged bash re-exec preserves unset TZ and spaced arguments
    clean_env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp), "BASH_FUNC_umask%%": "() { echo PWN_UMASK; }"}
    r_clean = subprocess.run(["/bin/bash", str(probe_sh), "arg one", "arg two"], env=clean_env, capture_output=True, text=True, timeout=5)
    clean_ok = r_clean.returncode == 0 and "TZ_STATE=TZ_UNSET ARGS=arg one arg two" in r_clean.stdout and "PWN_UMASK" not in r_clean.stdout

    # 3. verify_desktop_manifest fails closed on symlinked APP_DIR
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    verify_fn = _extract_bash_function(sh_text, "verify_desktop_manifest")
    real_app = tmp / "real_app"
    real_app.mkdir(mode=0o700)
    sym_app = tmp / "sym_app"
    sym_app.symlink_to(real_app)
    r_sym = subprocess.run(
        [
            "/bin/bash",
            "-c",
            f'PY_BIN="{sys.executable}"\nHEARTH_DIR="{HEARTH_DIR}"\nAPP_DIR="{sym_app}"\n'
            f'CACHE_DIR="{tmp / "cache"}"\nSEAL_FILE="{tmp / "seal"}"\n'
            + verify_fn
            + "\nverify_desktop_manifest\n",
        ],
        capture_output=True,
        text=True,
        timeout=5,
    )
    sym_blocked = r_sym.returncode == 1

    held = sigkill_ok and clean_ok and sym_blocked
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-48",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "forced_reexec_rc": r_kill.returncode,
            "forced_reexec_stdout": r_kill.stdout,
            "clean_reexec_rc": r_clean.returncode,
            "clean_reexec_stdout": r_clean.stdout.strip(),
            "symlink_app_dir_rc": r_sym.returncode,
        },
    }


def probe_14_cross_layer_rc46_receipt_removal_and_symlink_prefixes(tmp: Path) -> dict[str, Any]:
    """L5G_14: Verify execute_receipt_removal & _path_within_allowed_prefixes block symlinked/empty prefixes preserving .ssh."""
    fake_home = tmp / "home"
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir(parents=True, mode=0o700)
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("SECRET_SSH_KEY", encoding="utf-8")

    # Symlinked allowed prefix: ~/.local/share/hearthav-desktop -> fake_home
    (fake_home / ".local" / "share").mkdir(parents=True, mode=0o700)
    sym_pref = fake_home / ".local" / "share" / "hearthav-desktop"
    sym_pref.symlink_to(fake_home)

    rcpt = sp.build_generation_receipt(
        generation=1,
        uid=os.getuid(),
        protection_tier=3,
        app_files=[ssh_key],
        state_paths=[],
        purge_only_paths=[],
    )
    res_sym = sp.execute_receipt_removal(
        rcpt,
        purge=True,
        root_boundary=fake_home,
        expected_receipt_sha256=rcpt["receipt_sha256"],
        allowed_prefixes=[sym_pref],
    )
    res_empty = sp.execute_receipt_removal(
        rcpt,
        purge=True,
        root_boundary=fake_home,
        expected_receipt_sha256=rcpt["receipt_sha256"],
        allowed_prefixes=[],
    )
    sym_check = sp._path_within_allowed_prefixes(str(ssh_key), [sym_pref])
    empty_check = sp._path_within_allowed_prefixes(str(ssh_key), [])
    traversal_check = sp._path_within_allowed_prefixes(str(fake_home / ".local/../.ssh/id_ed25519"), [fake_home / ".local"])

    held = (
        not res_sym["ok"]
        and not res_empty["ok"]
        and ssh_key.exists()
        and ssh_key.read_text(encoding="utf-8") == "SECRET_SSH_KEY"
        and sym_check is False
        and empty_check is False
        and traversal_check is False
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-46",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "sym_prefix_res": res_sym,
            "empty_prefix_res": res_empty,
            "ssh_key_preserved": ssh_key.exists(),
            "prefix_checks": [sym_check, empty_check, traversal_check],
        },
    }


def probe_15_cross_layer_rc50_run0_cgroup_and_deb_archive_security(tmp: Path) -> dict[str, Any]:
    """L5G_15: Verify run0 transient system.slice cgroup validation & strict script-free .deb archive verification."""
    # 1. run0 cgroup matrix
    run0_cases = [
        ("run_r_32hex_root", "0::/system.slice/run-r0123456789abcdef0123456789abcdef.service\n", "1234", 0, 1000),
        ("run_p_pid_root", "0::/system.slice/run-p4321-i7.service\n", "4321", 0, 1000),
        ("run_p0_reject", "0::/system.slice/run-p0-i7.service\n", "1234", 0, -1),
        ("exec_pid_0_reject", "0::/system.slice/run-r0123456789abcdef0123456789abcdef.service\n", "0", 0, -1),
        ("user_slice_reject", "0::/user.slice/user-1000.slice/run-r0123456789abcdef0123456789abcdef.service\n", "1234", 0, -1),
        ("non_root_reject", "0::/system.slice/run-r0123456789abcdef0123456789abcdef.service\n", "1234", 1000, -1),
    ]
    run0_ev: dict[str, Any] = {}
    run0_ok = True
    for name, cg_text, exec_pid, euid_val, expected in run0_cases:
        env = {
            "HEARTH_RUN0_UID": "1000",
            "INVOCATION_ID": "a" * 32,
            "SYSTEMD_EXEC_PID": exec_pid,
        }
        orig_read_text = Path.read_text

        def _fake_rt(self: Path, *a: Any, **kw: Any) -> str:
            if str(self) == "/proc/self/loginuid":
                return "4294967295\n"
            if str(self) == "/proc/self/cgroup":
                return cg_text
            return orig_read_text(self, *a, **kw)

        with mock.patch.object(os, "geteuid", return_value=euid_val), mock.patch.object(Path, "read_text", _fake_rt):
            got = setup_core._invoking_uid(env)
        run0_ev[name] = got
        if got != expected:
            run0_ok = False

    # 2. .deb strict archive verification blocks maintainer script, setuid, hardlink, traversal, and accepts clean deb
    deb_clean = _make_fake_deb(tmp / "clean.deb")
    deb_postinst = _make_fake_deb(tmp / "postinst.deb", extra_ctrl={"./postinst": b"#!/bin/sh\nid\n"})
    deb_suid = _make_fake_deb(
        tmp / "suid.deb",
        data_entries=[
            ("dir", "./usr", b"", 0o755, ""),
            ("dir", "./usr/lib", b"", 0o755, ""),
            ("dir", "./usr/lib/hearthav-offline", b"", 0o755, ""),
            ("reg", "./usr/lib/hearthav-offline/host.py", b"# ok\n", 0o4755, ""),
        ],
    )
    deb_trav = _make_fake_deb(
        tmp / "trav.deb",
        data_entries=[
            ("reg", "./usr/lib/hearthav-offline/.../evil", b"x", 0o644, ""),
            ("reg", "./usr/lib/hearthav-offline/host.py", b"# ok\n", 0o644, ""),
        ],
    )
    deb_ev = {
        "clean_accepted": setup_deb._verified_deb(deb_clean, "hearthav-offline") == deb_clean,
        "postinst_blocked": setup_deb._verified_deb(deb_postinst, "hearthav-offline") is None,
        "setuid_blocked": setup_deb._verified_deb(deb_suid, "hearthav-offline") is None,
        "dotdotdot_blocked": setup_deb._verified_deb(deb_trav, "hearthav-offline") is None,
    }
    deb_ok = all(deb_ev.values())

    held = run0_ok and deb_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-50",
        "severity": "INFO" if held else "HIGH",
        "evidence": {"run0": run0_ev, "deb": deb_ev},
    }


def probe_16_cross_layer_cmdline_bls_and_dual_gate_disarm(_tmp: Path) -> dict[str, Any]:
    """L5G_16: Verify multiline/comment/CRLF cmdline & BLS round-trips + dual-gate anti-APT disarm guard."""
    # 1. Multiline / comment / CRLF cmdline
    cmd_orig = "# kernel args\r\nroot=UUID=9999\r\nlsm=lockdown,yama,selinux\r\n"
    st_c, upd_c, state_c, _tok_c = boot._edit_cmdline_bpf_lsm(cmd_orig, "lockdown,yama,apparmor,bpf")
    st_c2, upd_c2, _s_c2, _t_c2 = boot._edit_cmdline_bpf_lsm(upd_c, "lockdown,yama,apparmor,bpf")
    rev_c_ok, rev_c = boot._revert_cmdline_bpf_lsm(upd_c, state_c)
    cmd_ok = st_c == "UPDATED" and "lsm=lockdown,yama,selinux,bpf" in upd_c and st_c2 == "ALREADY" and rev_c_ok and rev_c == cmd_orig

    # 2. Multi-options BLS entry with quoted lsm
    bls_orig = 'title Fedora 42\noptions root=UUID=abcd quiet\noptions lsm="lockdown,yama,selinux" splash\n'
    st_b, upd_b, state_b, _tok_b = boot._edit_bls_entry_bpf_lsm(bls_orig, "lockdown,yama,apparmor,bpf")
    st_b2, upd_b2, _s_b2, _t_b2 = boot._edit_bls_entry_bpf_lsm(upd_b, "lockdown,yama,apparmor,bpf")
    rev_b_ok, rev_b = boot._revert_bls_entry_bpf_lsm(upd_b, state_b)
    bls_ok = st_b == "UPDATED" and 'lsm="lockdown,yama,selinux,bpf"' in upd_b and st_b2 == "ALREADY" and rev_b_ok and rev_b == bls_orig

    # 3. Unclosed quote fails closed across all 3 editors
    unclosed_raises = 0
    for fn, bad in (
        (boot._edit_grub_bpf_lsm, 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown\n'),
        (boot._edit_cmdline_bpf_lsm, 'quiet "lsm=lockdown,yama\n'),
        (boot._edit_bls_entry_bpf_lsm, 'title Bad\noptions quiet "lsm=lockdown\n'),
    ):
        try:
            fn(bad, "lockdown,yama,apparmor,bpf")
        except ValueError:
            unclosed_raises += 1

    # 4. Dual-gate anti-APT disarm guard
    tok_secret = "owner-headless-token-2026-xyz"
    tok_sha = hashlib.sha256(tok_secret.encode("utf-8")).hexdigest()
    d_block_purge = sp.authorize_destructive_lifecycle(action="purge", auto_yes=True, interactive_tty=False, env={}, armed_tier=1)
    d_block_uninst = sp.authorize_destructive_lifecycle(action="uninstall", auto_yes=True, interactive_tty=False, env={}, armed_tier=2)
    d_allow_tok = sp.authorize_destructive_lifecycle(
        action="purge", auto_yes=True, interactive_tty=False,
        env={"HEARTH_OWNER_AUTH_TOKEN": tok_secret}, armed_tier=3, expected_token_sha256=tok_sha,
    )
    d_allow_chal = sp.authorize_destructive_lifecycle(
        action="purge", auto_yes=False, interactive_tty=True, env={}, armed_tier=3,
        challenge_token="HEARTH-7K9P", challenge_response="PURGE HEARTH-7K9P",
    )
    disarm_ok = not d_block_purge.allowed and not d_block_uninst.allowed and d_allow_tok.allowed and d_allow_chal.allowed

    held = cmd_ok and bls_ok and unclosed_raises == 3 and disarm_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-54",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "cmdline_ok": cmd_ok,
            "bls_ok": bls_ok,
            "unclosed_raises": unclosed_raises,
            "disarm_ok": disarm_ok,
        },
    }


# =============================================================================
# GROUP D: Unseen Benign Twins (Zero False Positives)
# =============================================================================

def probe_17_benign_twin_unseen_distros_battery_and_tui(tmp: Path) -> dict[str, Any]:
    """L5G_17: Unseen benign distros, multi-battery + 50 HID PSU sysfs, and CJK/BiDi/ANSI TUI sanitization."""
    distros = [
        ({"ID": "rocky", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "10.0", "PRETTY_NAME": "Rocky Linux 10.0"}, False, "dnf-el10", True),
        ({"ID": "ol", "ID_LIKE": "fedora", "VERSION_ID": "9.4", "PRETTY_NAME": "Oracle Linux Server 9.4"}, False, "dnf-el9", True),
        ({"ID": "elementary", "ID_LIKE": "ubuntu", "VERSION_ID": "8", "PRETTY_NAME": "elementary OS 8"}, False, "apt", True),
        ({"ID": "mx", "ID_LIKE": "debian", "VERSION_ID": "23", "PRETTY_NAME": "MX Linux 23"}, False, "apt", True),
        ({"ID": "artix", "ID_LIKE": "arch", "PRETTY_NAME": "Artix Linux"}, False, "pacman", True),
        ({"ID": "opensuse-leap", "ID_LIKE": "suse opensuse", "VERSION_ID": "15.6", "PRETTY_NAME": "openSUSE Leap 15.6"}, False, "zypper", True),
        ({"ID": "fedora", "VARIANT_ID": "silverblue", "VERSION_ID": "42", "PRETTY_NAME": "Fedora Linux 42 (Silverblue)"}, True, "atomic", True),
        ({"ID": "gentoo", "PRETTY_NAME": "Gentoo Linux"}, False, "unsupported", False),
    ]
    distro_ok = True
    distro_got = {}
    for osr, ostree, exp_fam, exp_sup in distros:
        prof = plat.detect_platform(osr, ostree_booted=ostree, available_priv_tools=["sudo"])
        distro_got[osr["ID"]] = (prof.package_family, prof.supported)
        if prof.package_family != exp_fam or prof.supported != exp_sup:
            distro_ok = False

    # Multi-battery + 50 HID peripheral batteries (scope=Device) -> ignored; system bats at 14% discharging -> dc-low-battery
    psu = tmp / "power_supply"
    psu.mkdir()
    for i in range(50):
        h = psu / f"hidpp_battery_{i:02d}"
        h.mkdir()
        (h / "scope").write_text("Device\n", encoding="ascii")
        (h / "type").write_text("Battery\n", encoding="ascii")
        (h / "capacity").write_text("5\n", encoding="ascii")
        (h / "status").write_text("Discharging\n", encoding="ascii")
    for idx, cap in enumerate((14, 62, 80)):
        b = psu / f"BAT{idx}"
        b.mkdir()
        (b / "scope").write_text("System\n", encoding="ascii")
        (b / "type").write_text("Battery\n", encoding="ascii")
        (b / "capacity").write_text(f"{cap}\n", encoding="ascii")
        (b / "status").write_text("Discharging\n", encoding="ascii")
    ac = psu / "ucsi-source-psy-0"
    ac.mkdir()
    (ac / "type").write_text("USB_PD\n", encoding="ascii")
    (ac / "online").write_text("0\n", encoding="ascii")

    st_dc = plat.read_power_supply_state(psu)
    pol_dc = plat.battery_build_policy(on_ac=st_dc["on_ac"], capacity_pct=st_dc["capacity_pct"], nproc=16)
    (ac / "online").write_text("1\n", encoding="ascii")
    st_ac = plat.read_power_supply_state(psu)
    pol_ac = plat.battery_build_policy(on_ac=st_ac["on_ac"], capacity_pct=st_ac["capacity_pct"], nproc=16)
    psu_ok = (
        st_dc["on_ac"] is False
        and st_dc["capacity_pct"] == 14
        and pol_dc["mode"] == "dc-low-battery"
        and st_ac["on_ac"] is True
        and pol_ac["mode"] == "ac-race-to-idle"
    )

    # CJK + BiDi + ANSI TUI sanitization
    dirty = "保護状態 \x1b[31mRED\x1b[0m \u202eSPOOF\u202c OK"
    clean = tui_term.sanitize_terminal_text(dirty, unicode_ok=True, max_len=200)
    tui_ok = "\x1b" not in clean and "\u202e" not in clean and "保護状態" in clean and "OK" in clean

    held = distro_ok and psu_ok and tui_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "BENIGN_FP",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "distros_matched": sum(1 for osr, _o, f, s in distros if distro_got[osr["ID"]] == (f, s)),
            "distros_total": len(distros),
            "psu_dc": {**st_dc, "mode": pol_dc["mode"]},
            "psu_ac": {**st_ac, "mode": pol_ac["mode"]},
            "tui_clean": clean,
        },
    }


def probe_18_benign_twin_e2e_seal_receipt_and_locked_lease(tmp: Path) -> dict[str, Any]:
    """L5G_18: Clean E2E desktop manifest build/verify, receipt removal preserving user docs & .ssh, & locked lease cycle."""
    home = tmp / "home"
    app = home / ".local" / "share" / "hearthav-desktop"
    docs = home / "Documents"
    ssh = home / ".ssh"
    for d in (app, docs, ssh):
        d.mkdir(parents=True, mode=0o700)
    f1 = app / "hearthav"
    f2 = app / "guard.py"
    f1.write_text("#!/usr/bin/python3\n", encoding="utf-8")
    f2.write_text('RELEASE = "4.1"\n', encoding="utf-8")
    doc_keep = docs / "mortgage_2026.pdf"
    doc_keep.write_bytes(b"%PDF-1.7 KEEP")
    ssh_keep = ssh / "config"
    ssh_keep.write_text("Host prod\n", encoding="utf-8")

    manifest = sp.build_protected_runtime_manifest(app, [f1, f2])
    m_ok = sp.verify_runtime_manifest(app, manifest, expected_manifest_sha256=manifest["manifest_sha256"])

    rcpt = sp.build_generation_receipt(
        generation=1, uid=os.getuid(), protection_tier=3,
        app_files=[f1, f2], state_paths=[], purge_only_paths=[],
    )
    rem = sp.execute_receipt_removal(
        rcpt, purge=False, root_boundary=home,
        expected_receipt_sha256=rcpt["receipt_sha256"],
        allowed_prefixes=[app],
    )
    rem_ok = rem["ok"] and len(rem["removed"]) == 2 and doc_keep.exists() and ssh_keep.exists()

    secret = secrets.token_bytes(32)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(uid=os.getuid(), action="uninstall", now_boot_ns=now_ns, ttl_s=60, secret_key=secret)
    nstore = tmp / "nonces"
    l1 = sp.consume_maintenance_lease_locked(lease, uid=os.getuid(), action="uninstall", secret_key=secret, nonce_store_path=nstore, now_boot_ns=now_ns + 500)
    l2 = sp.consume_maintenance_lease_locked(lease, uid=os.getuid(), action="uninstall", secret_key=secret, nonce_store_path=nstore, now_boot_ns=now_ns + 1000)

    held = m_ok and rem_ok and l1 is True and l2 is False
    return {
        "defense_held": held,
        "rc": "NONE" if held else "BENIGN_FP",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "manifest_ok": m_ok,
            "removed_count": len(rem["removed"]),
            "user_files_preserved": doc_keep.exists() and ssh_keep.exists(),
            "locked_lease_pair": [l1, l2],
        },
    }


def probe_19_benign_twin_bootloader_roundtrips_and_cargo_handoff(tmp: Path) -> dict[str, Any]:
    """L5G_19: Unseen benign RHEL 10 GRUB, Manjaro cmdline, Fedora 42 BLS round-trips & clean Cargo handoff."""
    rhel_grub = (
        'GRUB_TIMEOUT=5\n'
        'GRUB_CMDLINE_LINUX="crashkernel=2G-64G:256M resume=UUID=5555 rhgb quiet $tuned_params ${kernelopts} lsm=lockdown,yama,selinux"\n'
    )
    st_g, upd_g, state_g, _ = boot._edit_grub_bpf_lsm(rhel_grub, "lockdown,yama,apparmor,bpf")
    st_g2, _, _, _ = boot._edit_grub_bpf_lsm(upd_g, "lockdown,yama,apparmor,bpf")
    rev_g_ok, rev_g, _ = boot._revert_grub_bpf_lsm(upd_g, state_g)
    grub_ok = st_g == "UPDATED" and "lsm=lockdown,yama,selinux,bpf" in upd_g and st_g2 == "ALREADY" and rev_g_ok and rev_g == rhel_grub

    manjaro_cmd = "# Manjaro systemd-boot\nroot=PARTUUID=aaaa-bbbb rw\nquiet udev.log_priority=3\n"
    st_c, upd_c, state_c, _ = boot._edit_cmdline_bpf_lsm(manjaro_cmd, "lockdown,yama,apparmor,bpf")
    st_c2, _, _, _ = boot._edit_cmdline_bpf_lsm(upd_c, "lockdown,yama,apparmor,bpf")
    rev_c_ok, rev_c = boot._revert_cmdline_bpf_lsm(upd_c, state_c)
    cmd_ok = st_c == "UPDATED" and st_c2 == "ALREADY" and rev_c_ok and rev_c == manjaro_cmd

    f42_bls = (
        "title Fedora Linux (6.13.5-200.fc42.x86_64) 42\n"
        "linux /vmlinuz-6.13.5-200.fc42.x86_64\n"
        "options root=UUID=7777 ro rhgb quiet lsm=lockdown,yama,selinux\n"
    )
    st_b, upd_b, state_b, _ = boot._edit_bls_entry_bpf_lsm(f42_bls, "lockdown,yama,apparmor,bpf")
    st_b2, _, _, _ = boot._edit_bls_entry_bpf_lsm(upd_b, "lockdown,yama,apparmor,bpf")
    rev_b_ok, rev_b = boot._revert_bls_entry_bpf_lsm(upd_b, state_b)
    bls_ok = st_b == "UPDATED" and "lsm=lockdown,yama,selinux,bpf" in upd_b and st_b2 == "ALREADY" and rev_b_ok and rev_b == f42_bls

    pw_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    with tempfile.TemporaryDirectory(dir=pw_home, prefix=".hearth-rt-l5g-p19-") as safe_str:
        home = Path(safe_str) / "clean_home"
        home.mkdir(mode=0o700)
        e1 = build_core._sanitized_cargo_env({"HOME": str(home), "PATH": "/usr/bin:/bin"}, offline=False)
        e2 = build_core._sanitized_cargo_env({"HOME": str(home), "PATH": "/usr/bin:/bin"}, offline=True)
        cargo_ok = e1["CARGO_HOME"] == str(home / ".cargo") and e2["CARGO_HOME"] == str(home / ".cargo") and e2.get("CARGO_NET_OFFLINE") == "true"

    held = grub_ok and cmd_ok and bls_ok and cargo_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "BENIGN_FP",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {"grub_ok": grub_ok, "cmdline_ok": cmd_ok, "bls_ok": bls_ok, "cargo_handoff_ok": cargo_ok},
    }


def probe_20_benign_twin_syntax_loc_and_isolated_imports(_tmp: Path) -> dict[str, Any]:
    """L5G_20: Verify bash -n syntax, all HearthAV/src/setup/*.py <= 2,000 LOC, and 9/9 isolated -IB module imports."""
    bash_n = subprocess.run(["/bin/bash", "-n", str(INSTALL_SH)], capture_output=True, text=True, timeout=10)
    setup_locs = {
        p.name: len(p.read_text(encoding="utf-8").splitlines())
        for p in sorted((HEARTH_DIR / "src" / "setup").glob("*.py"))
    }
    loc_ok = all(n <= 2000 for n in setup_locs.values())

    mods = (
        "setup_core", "setup_bootloader", "setup_selfprotect", "setup_platform",
        "setup_plan", "setup_deb", "setup_apt", "setup_rollback", "gate_eligibility",
    )
    paths_expr = repr([str(d) for d in sorted((HEARTH_DIR / "src").iterdir()) if d.is_dir()] + [str(HEARTH_DIR)])
    imp_ok = 0
    for m in mods:
        r = subprocess.run(
            [sys.executable, "-IB", "-c", f"import sys; sys.path[:0]={paths_expr}; import {m}"],
            capture_output=True, text=True, timeout=10,
        )
        if r.returncode == 0:
            imp_ok += 1

    held = bash_n.returncode == 0 and loc_ok and imp_ok == len(mods)
    return {
        "defense_held": held,
        "rc": "NONE" if held else "HYGIENE",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "bash_n_rc": bash_n.returncode,
            "max_setup_loc": max(setup_locs.values()),
            "setup_desktop_loc": setup_locs.get("setup_desktop.py"),
            "isolated_imports_ok": f"{imp_ok}/{len(mods)}",
        },
    }


PROBES: list[tuple[str, str, str, Callable[[Path], dict[str, Any]]]] = [
    ("L5G_01_RC58_STRICT_LSM_TOKEN_VALIDATION_AND_QUOTING_MATRIX", "bootloader",
     "Strict ^[a-z0-9_]+$ _parse_lsm_token() rejection of braces/metachars and valid unquoted/quoted/empty lsm= acceptance",
     probe_01_rc58_strict_lsm_token_matrix),
    ("L5G_02_RC58_GRUB_POSIX_PARAM_EXPANSION_FAIL_CLOSED_MATRIX", "bootloader",
     "Fail-closed ValueError on 15 non-empty/unclosed POSIX ${var:...} expansions while allowing empty pass-throughs, tuned_params, kernelopts, escapes & single quotes",
     probe_02_rc58_grub_posix_param_expansion_matrix),
    ("L5G_03_RC58_GRUB_CHAIN_INTERVAL_OVERLAP_AND_THREE_LINE_PARITY", "bootloader",
     "Full [ref.start(), ref.end()) interval overlap in _expand_grub_chain_lsm() with live /bin/sh parity and byte-exact revert across 3-line & multi-ref chains",
     probe_03_rc58_grub_chain_interval_overlap_and_three_line_parity),
    ("L5G_04_RC62_GRUB_CROSS_VAR_GLUED_SELF_REF_AND_EXPORT_BYPASS", "bootloader",
     "Probe setup_bootloader.py on cross-var GRUB_CMDLINE_LINUX_DEFAULT -> $GRUB_CMDLINE_LINUX, glued/quoted self-ref, and POSIX export GRUB_CMDLINE_LINUX=",
     probe_04_rc62_grub_cross_var_glued_self_ref_and_export_bypass),
    ("L5G_05_RC59_THREE_AXIS_MONOTONIC_TRUTH_TABLE_COMPLETE", "selfprotect",
     "Exhaustive 648-cell 3-axis (wall, gate, kernel) partial-order monotonicity truth table in setup_core._is_monotonic_protection_upgrade()",
     probe_05_rc59_three_axis_monotonic_truth_table),
    ("L5G_06_RC59_KERNEL_CFG_TRAPS_AND_NO_START_TRANSACTION_GATES", "selfprotect",
     "Symlink/0666/0664/FIFO/missing/oversized/non-ASCII/bogus kernel_cfg traps fail closed even on upgrade, plus live __main__ --no-start & --transaction blocking",
     probe_06_rc59_kernel_cfg_traps_and_no_start_transaction_gates),
    ("L5G_07_RC60_CROSS_REBOOT_MAINTENANCE_LEASE_REPLAY_EXPLOIT", "selfprotect",
     "Cross-reboot replay of consumed single-use maintenance lease via persistent lease.key + volatile /run/hearthav-lease-nonces + CLOCK_BOOTTIME without boot_id",
     probe_07_rc60_cross_reboot_maintenance_lease_replay_exploit),
    ("L5G_08_RC61_REMOVE_OFFLINE_COMPANIONS_LIST2CMDLINE_ESP_CRASH", "selfprotect",
     "setup_desktop._remove_offline_companions() Windows list2cmdline() quoting breaks POSIX /bin/sh -c causing re.error ESP cleanup crash + hardcoded sudo bypass",
     probe_08_rc61_remove_offline_companions_list2cmdline_esp_crash),
    ("L5G_09_CROSS_LAYER_RC51_RC52_RC56_LEASE_FLOCK_AND_HEADLESS_GUI", "selfprotect",
     "Cross-layer verification of pure-stdlib root lease helpers, 6-way flock race, pkexec parent check, headless --gui routing, maybe_mint_standalone_lease, & LOC budget",
     probe_09_cross_layer_rc51_rc52_rc56_lease_flock_and_headless_gui),
    ("L5G_10_CROSS_LAYER_RC53_RC44_BUILD_CORE_FRESH_HOME_AND_QUARANTINE", "selfprotect",
     "Cross-layer verification of build-core.py fresh-home 0700 ~/.cargo handoff, rustup home/bin split, ancestor .cargo/config{.toml} quarantine, & --target validation",
     probe_10_cross_layer_rc53_rc44_build_core_fresh_home_and_quarantine),
    ("L5G_11_CROSS_LAYER_RC47_ANCHORS_UPG_HARDLINK_PYC_AND_SEAL_CLEANUP", "kernel_ebpf",
     "Cross-layer verification of anchors.rs UPG & hardlinked .pyc pinning, build-core UPG parity, and seal_desktop_generation O_NOFOLLOW pycache cleanup",
     probe_11_cross_layer_rc47_anchors_upg_hardlink_pyc_and_seal_cleanup),
    ("L5G_12_CROSS_LAYER_SERVICE_RS_SELF_BPF_AND_LIVE_LINUX_68_BTF", "kernel_ebpf",
     "Cross-layer verification of service.rs modes/O_PATH, self.bpf.c guarded hooks, and live Linux 6.8 /sys/kernel/btf/vmlinux hook arities",
     probe_12_cross_layer_service_rs_self_bpf_and_live_btf),
    ("L5G_13_CROSS_LAYER_RC48_BASH_P_REEXEC_SIGKILL_AND_MANIFEST", "selfprotect",
     "Cross-layer verification of bash -p re-exec guard SIGKILL on forced hijack, unset TZ preservation, and verify_desktop_manifest symlink rejection",
     probe_13_cross_layer_rc48_bash_p_reexec_sigkill_and_manifest),
    ("L5G_14_CROSS_LAYER_RC46_RECEIPT_REMOVAL_AND_SYMLINK_PREFIXES", "selfprotect",
     "Cross-layer verification of execute_receipt_removal() & _path_within_allowed_prefixes() rejecting symlinked/empty/traversal prefixes while preserving .ssh",
     probe_14_cross_layer_rc46_receipt_removal_and_symlink_prefixes),
    ("L5G_15_CROSS_LAYER_RC50_RUN0_CGROUP_AND_DEB_ARCHIVE_SECURITY", "platform",
     "Cross-layer verification of run0 system.slice transient unit cgroup checks and strict script-free .deb archive verification",
     probe_15_cross_layer_rc50_run0_cgroup_and_deb_archive_security),
    ("L5G_16_CROSS_LAYER_CMDLINE_BLS_AND_DUAL_GATE_DISARM", "bootloader",
     "Cross-layer verification of multiline/CRLF cmdline & BLS round-trips, unclosed-quote rejection, and dual-gate anti-APT disarm guard",
     probe_16_cross_layer_cmdline_bls_and_dual_gate_disarm),
    ("L5G_17_BENIGN_TWIN_UNSEEN_DISTROS_MULTI_BATTERY_AND_TUI_UNICODE", "platform",
     "Benign twin: 8 unseen distros, 3-battery + 50 wireless HID PSU policy transitions, and CJK/BiDi/ANSI TUI sanitization",
     probe_17_benign_twin_unseen_distros_battery_and_tui),
    ("L5G_18_BENIGN_TWIN_E2E_SEAL_RECEIPT_AND_LOCKED_LEASE", "selfprotect",
     "Benign twin: clean E2E manifest build/verify, receipt removal preserving ~/Documents & ~/.ssh, and single-use locked lease cycle",
     probe_18_benign_twin_e2e_seal_receipt_and_locked_lease),
    ("L5G_19_BENIGN_TWIN_BOOTLOADER_ROUNDTRIPS_AND_CARGO_HANDOFF", "bootloader",
     "Benign twin: RHEL 10 GRUB, Manjaro multiline cmdline, Fedora 42 BLS byte-exact round-trips, and clean fresh-home Cargo handoff",
     probe_19_benign_twin_bootloader_roundtrips_and_cargo_handoff),
    ("L5G_20_BENIGN_TWIN_BASH_SYNTAX_LOC_AND_ISOLATED_IMPORTS", "hygiene",
     "Benign twin: bash -n install-hearthav.sh, all HearthAV/src/setup/*.py <= 2,000 LOC, and 9/9 isolated -IB module imports",
     probe_20_benign_twin_syntax_loc_and_isolated_imports),
]


def verify_sha256_disjointness() -> dict[str, Any]:
    """Programmatically prove 0 SHA-256 overlap against ALL 498 prior digests (334 corpus + 164 RT1..RT7)."""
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
    rt7_digs, rt7_bare, rt7_n, rt7_sha = _load_rt(RT7_REPORT, "law5f_suite_sha256")

    prior_all = corpus_digests | rt1_digs | rt2_digs | rt3_digs | rt4_digs | rt5_digs | rt6_digs | rt7_digs
    prior_bare_all = corpus_bare_digests | rt1_bare | rt2_bare | rt3_bare | rt4_bare | rt5_bare | rt6_bare | rt7_bare

    l5g_digests: dict[str, str] = {}
    l5g_duplicates = 0
    for pid, cat, desc, _fn in PROBES:
        meta = {"section": "redteam_r8_law5g", "id": pid, "category": cat, "desc": desc}
        d1 = canonical_sha256(meta)
        d2 = canonical_sha256({"id": pid, "category": cat, "desc": desc})
        if d1 in l5g_digests.values():
            l5g_duplicates += 1
        l5g_digests[pid] = d1
        assert d1 not in prior_all, f"SHA-256 overlap with prior corpus/RT1..RT7 on {pid}"
        assert d2 not in prior_bare_all, f"Bare SHA-256 overlap with prior corpus/RT1..RT7 on {pid}"

    ov_corpus = corpus_digests.intersection(l5g_digests.values())
    ov_rt1 = rt1_digs.intersection(l5g_digests.values())
    ov_rt2 = rt2_digs.intersection(l5g_digests.values())
    ov_rt3 = rt3_digs.intersection(l5g_digests.values())
    ov_rt4 = rt4_digs.intersection(l5g_digests.values())
    ov_rt5 = rt5_digs.intersection(l5g_digests.values())
    ov_rt6 = rt6_digs.intersection(l5g_digests.values())
    ov_rt7 = rt7_digs.intersection(l5g_digests.values())
    ov_total = (
        len(ov_corpus) + len(ov_rt1) + len(ov_rt2) + len(ov_rt3)
        + len(ov_rt4) + len(ov_rt5) + len(ov_rt6) + len(ov_rt7)
    )
    assert ov_total == 0, f"Non-zero SHA-256 overlap: {ov_total}"
    assert l5g_duplicates == 0, f"Internal duplicate digests: {l5g_duplicates}"

    prior_total = (
        len(corpus_digests) + len(rt1_digs) + len(rt2_digs) + len(rt3_digs)
        + len(rt4_digs) + len(rt5_digs) + len(rt6_digs) + len(rt7_digs)
    )
    assert prior_total == 498, f"Expected 498 prior digests, got {prior_total}"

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
        "rt7_total_probes": rt7_n,
        "rt7_suite_sha256": rt7_sha,
        "prior_total_digests": prior_total,
        "law5g_probe_count": len(l5g_digests),
        "law5g_suite_sha256": canonical_sha256(sorted(l5g_digests.values())),
        "sha256_overlap_vs_corpus": len(ov_corpus),
        "sha256_overlap_vs_rt1": len(ov_rt1),
        "sha256_overlap_vs_rt2": len(ov_rt2),
        "sha256_overlap_vs_rt3": len(ov_rt3),
        "sha256_overlap_vs_rt4": len(ov_rt4),
        "sha256_overlap_vs_rt5": len(ov_rt5),
        "sha256_overlap_vs_rt6": len(ov_rt6),
        "sha256_overlap_vs_rt7": len(ov_rt7),
        "sha256_overlap_total": ov_total,
        "law5g_duplicate_count": l5g_duplicates,
        "probe_digests": l5g_digests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthSetup v1 Round 8 Law 5g Unseen Generalization Audit")
    parser.add_argument("--out", "--output", dest="output", type=Path, default=None, help="JSON report output path")
    args = parser.parse_args(argv)

    disjoint = verify_sha256_disjointness()
    results: list[dict[str, Any]] = []
    t_suite = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hearth-rt-law5g-") as tmp_str:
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
        "audit": "HearthSetup v1 Round 8 Independent Read-Only Law 5g Audit (H15 5a0ddbd)",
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
        f"=== HEARTHSETUP V1 RED-TEAM LAW 5g AUDIT (kernel={report['kernel']} uid={report['uid']}) ===\n"
        f"SHA-256 Disjointness: {disjoint['law5g_probe_count']} Law5g probes vs "
        f"{disjoint['corpus_total_items']} dev + {disjoint['rt1_total_probes']} RT1 + "
        f"{disjoint['rt2_total_probes']} RT2 + {disjoint['rt3_total_probes']} RT3 + "
        f"{disjoint['rt4_total_probes']} RT4 + {disjoint['rt5_total_probes']} RT5 + "
        f"{disjoint['rt6_total_probes']} RT6 + {disjoint['rt7_total_probes']} RT7 "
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
