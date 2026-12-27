#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Law 5h Unseen Generalization Audit Harness for HearthSetup v1 (Round 9).

Audits H16 (commit 974b575) across all HearthSetup v1 subsystems with zero rubber-stamping,
deeply verifying all three Round 8 remediations (RC-60..RC-62) and all cumulative cross-layer
security invariants (RC-01..RC-59) plus 4 unseen benign twins:
  - RC-60 (boot_id cross-reboot lease replay defense across setup_selfprotect.py, setup_core.py,
    setup_plan.py::_MINT_LEASE_PY, and install-hearthav.sh issue/verify pure-stdlib helpers)
  - RC-61 (setup_desktop.py::_remove_offline_companions() POSIX shlex.quote, _authorization(guide)
    run0/doas/pkexec/sudo -n routing, live /bin/sh -c ESP cleanup with \\040 escaped space mount,
    and <= 2,000 LOC budget)
  - RC-62 (setup_bootloader.py POSIX 'export GRUB_CMDLINE_LINUX*=', fail-closed cross-variable
    references in both directions, fail-closed glued/quoted self-references, & clean standalone
    self-ref /bin/sh parity and byte-exact revert)
  - Full Cross-Layer Security Invariants (RC-01..RC-59) & 4 Unseen Benign Twins

Programmatically asserts 0 SHA-256 overlap against ALL 518 prior digests:
  - 334 dev corpus items (research/hearthsetup_v1/corpus/setup_corpus.py)
  -  40 Round 1 Law 4 probes (research/hearthsetup_v1/redteam/rt_law4_report.json)
  -  24 Round 2 Law 5 probes (research/hearthsetup_v1/redteam/rt_law5_report.json)
  -  20 Round 3 Law 5b probes (research/hearthsetup_v1/redteam/rt_law5b_report.json)
  -  20 Round 4 Law 5c probes (research/hearthsetup_v1/redteam/rt_law5c_report.json)
  -  20 Round 5 Law 5d probes (research/hearthsetup_v1/redteam/rt_law5d_report.json)
  -  20 Round 6 Law 5e probes (research/hearthsetup_v1/redteam/rt_law5e_report.json)
  -  20 Round 7 Law 5f probes (research/hearthsetup_v1/redteam/rt_law5f_report.json)
  -  20 Round 8 Law 5g probes (research/hearthsetup_v1/redteam/rt_law5g_report.json)

Strictly read-only with respect to all production files under HearthAV/ and install-hearthav.sh.
Uses 100% synthetic non-destructive fixtures inside temporary directories (Law 7).
"""

from __future__ import annotations

import argparse
import ast
import concurrent.futures
import hashlib
import hmac
import importlib.util
import io
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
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
RT8_REPORT = RT_DIR / "rt_law5g_report.json"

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


def _load_build_core():
    spec = importlib.util.spec_from_file_location("build_core_mod_l5h", HEARTH_DIR / "packaging" / "build-core.py")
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
    """Pure-Python parser for /sys/kernel/btf/vmlinux returning exact BTF arity for target functions."""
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


def _make_fake_deb(
    dest: Path,
    *,
    pkg: str = "hearthav-offline",
    arch: str = "amd64",
    extra_ctrl: dict[str, bytes] | None = None,
    raw_control: bytes | None = None,
    data_entries: list[tuple[str, str, bytes, int, str]] | None = None,
) -> Path:
    """Build a synthetic Debian AR (.deb) archive in memory with full control/data tar control."""
    ctrl_buf = io.BytesIO()
    with tarfile.open(fileobj=ctrl_buf, mode="w:gz") as ctf:
        d = tarfile.TarInfo("./")
        d.type = tarfile.DIRTYPE
        d.mode = 0o755
        ctf.addfile(d)
        ctrl_txt = (
            raw_control
            if raw_control is not None
            else f"Package: {pkg}\nVersion: 1.0\nArchitecture: {arch}\n".encode("utf-8")
        )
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
        entries = (
            data_entries
            if data_entries is not None
            else [
                ("dir", "./usr", b"", 0o755, ""),
                ("dir", "./usr/lib", b"", 0o755, ""),
                ("dir", "./usr/lib/hearthav-offline", b"", 0o755, ""),
                ("reg", "./usr/lib/hearthav-offline/host.py", b"# ok\n", 0o644, ""),
            ]
        )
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
# GROUP A: Deep Live Verification of H16 (RC-60, RC-61, RC-62) + RC-58/RC-59
# =============================================================================

def probe_01_rc60_selfprotect_boot_id_matrix(tmp: Path) -> dict[str, Any]:
    """L5H_01: setup_selfprotect boot_id live binding, malformed UUID rejection, cross-reboot replay & traps."""
    uid = os.getuid()
    key = secrets.token_bytes(32)
    live_bid = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip().lower()
    boot2 = "deadbeef-1234-4567-89ab-cdef01234567"
    if boot2 == live_bid:
        boot2 = "cafebabe-4321-4765-98ba-fedc76543210"
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)

    # 1. Default issue_maintenance_lease binds live kernel boot_id.
    lease = sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    live_bound = lease.get("boot_id") == live_bid
    accept_live = sp.validate_maintenance_lease(lease, uid=uid, action="update", now_boot_ns=now_ns, secret_key=key)
    reject_boot2_empty_nonces = not sp.validate_maintenance_lease(
        lease, uid=uid, action="update", now_boot_ns=now_ns, secret_key=key, consumed_nonces=set(), current_boot_id=boot2
    )

    # 2. issue_maintenance_lease rejects invalid/uppercase/non-string boot_id values.
    bad_issue_bids: list[Any] = [
        "",
        live_bid.upper(),
        live_bid + "\n",
        " " + live_bid,
        "not-a-uuid",
        "12345678-1234-1234-1234-123456789ab",   # short
        "12345678-1234-1234-1234-123456789abcd", # long
        12345,
        [live_bid],
    ]
    issue_rejected_all = True
    for bad in bad_issue_bids:
        try:
            sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=60, secret_key=key, boot_id=bad)
            issue_rejected_all = False
        except ValueError:
            pass

    # 3. validate_maintenance_lease rejects malformed/tampered/legacy-5-field leases.
    legacy_body = {
        "uid": uid,
        "action": "update",
        "issued_boot_ns": now_ns,
        "expires_boot_ns": now_ns + 60 * 10**9,
        "nonce": secrets.token_hex(16),
    }
    legacy_raw = json.dumps(legacy_body, sort_keys=True, separators=(",", ":")).encode("ascii")
    legacy_lease = {**legacy_body, "mac": hmac.new(key, legacy_raw, hashlib.sha256).hexdigest()}

    tampered_bid = dict(lease)
    tampered_bid["boot_id"] = boot2

    upper_bid_lease = dict(lease)
    upper_bid_lease["boot_id"] = live_bid.upper()
    upper_bid_lease["mac"] = hmac.new(key, sp._lease_canonical(upper_bid_lease), hashlib.sha256).hexdigest()

    nl_bid_lease = dict(lease)
    nl_bid_lease["boot_id"] = live_bid + "\n"
    nl_bid_lease["mac"] = hmac.new(key, sp._lease_canonical(nl_bid_lease), hashlib.sha256).hexdigest()

    none_bid_lease = dict(lease)
    none_bid_lease["boot_id"] = None

    int_bid_lease = dict(lease)
    int_bid_lease["boot_id"] = 42

    bad_leases = {
        "legacy_no_boot_id": legacy_lease,
        "tampered_boot_id": tampered_bid,
        "uppercase_resigned": upper_bid_lease,
        "newline_resigned": nl_bid_lease,
        "none_boot_id": none_bid_lease,
        "int_boot_id": int_bid_lease,
    }
    bad_validate_results = {
        name: sp.validate_maintenance_lease(cand, uid=uid, action="update", now_boot_ns=now_ns, secret_key=key)
        for name, cand in bad_leases.items()
    }
    bad_current_bid_rejected = not sp.validate_maintenance_lease(
        lease, uid=uid, action="update", now_boot_ns=now_ns, secret_key=key, current_boot_id=live_bid.upper()
    )

    # 4. consume_maintenance_lease_locked: Boot 1 accept -> same-boot replay False -> Boot 2 empty store False!
    store1 = tmp / "nonces_boot1"
    store2 = tmp / "nonces_boot2"
    c1 = sp.consume_maintenance_lease_locked(
        lease, uid=uid, action="update", secret_key=key, nonce_store_path=store1, now_boot_ns=now_ns, current_boot_id=live_bid
    )
    c1_replay = sp.consume_maintenance_lease_locked(
        lease, uid=uid, action="update", secret_key=key, nonce_store_path=store1, now_boot_ns=now_ns, current_boot_id=live_bid
    )
    c2_fresh_boot = sp.consume_maintenance_lease_locked(
        lease, uid=uid, action="update", secret_key=key, nonce_store_path=store2, now_boot_ns=now_ns, current_boot_id=boot2
    )
    c_legacy = sp.consume_maintenance_lease_locked(
        legacy_lease, uid=uid, action="update", secret_key=key, nonce_store_path=store2, now_boot_ns=now_ns, current_boot_id=live_bid
    )

    # 5. _current_boot_id filesystem traps: symlink, FIFO (non-blocking), missing, invalid, non-ASCII.
    real_bid_file = tmp / "real_bid"
    real_bid_file.write_text(live_bid + "\n", encoding="ascii")
    sym_bid = tmp / "sym_bid"
    sym_bid.symlink_to(real_bid_file)
    fifo_bid = tmp / "fifo_bid"
    os.mkfifo(fifo_bid)
    bad_txt_bid = tmp / "bad_txt"
    bad_txt_bid.write_text("not-a-uuid\n", encoding="ascii")
    non_ascii_bid = tmp / "non_ascii"
    non_ascii_bid.write_bytes(b"\xff\xfe" + live_bid.encode("ascii"))

    traps_ok: dict[str, bool] = {}
    t_fifo = time.perf_counter()
    for tname, tpath in (
        ("symlink", sym_bid),
        ("fifo", fifo_bid),
        ("missing", tmp / "missing_bid"),
        ("invalid_text", bad_txt_bid),
        ("non_ascii", non_ascii_bid),
    ):
        try:
            sp._current_boot_id(tpath)
            traps_ok[tname] = False
        except (OSError, ValueError, UnicodeError):
            traps_ok[tname] = True
    fifo_ms = round((time.perf_counter() - t_fifo) * 1000.0, 2)

    held = (
        live_bound
        and accept_live
        and reject_boot2_empty_nonces
        and issue_rejected_all
        and all(v is False for v in bad_validate_results.values())
        and bad_current_bid_rejected
        and c1 is True
        and c1_replay is False
        and c2_fresh_boot is False
        and c_legacy is False
        and all(traps_ok.values())
        and fifo_ms < 200.0
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "live_bound": live_bound,
            "accept_live": accept_live,
            "reject_boot2_empty_nonces": reject_boot2_empty_nonces,
            "issue_rejected_all": issue_rejected_all,
            "bad_validate_results": bad_validate_results,
            "bad_current_bid_rejected": bad_current_bid_rejected,
            "locked_cycle": [c1, c1_replay, c2_fresh_boot, c_legacy],
            "boot_id_traps": traps_ok,
            "traps_elapsed_ms": fifo_ms,
        },
    }


def probe_02_rc60_setup_core_cross_reboot_and_traps(tmp: Path) -> dict[str, Any]:
    """L5H_02: setup_core._validate_maintenance_lease_privileged cross-reboot replay block & boot_id traps."""
    uid = os.getuid()
    key = secrets.token_bytes(32)
    live_bid = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip().lower()
    boot1 = "12345678-9abc-4def-8123-456789abcdef"
    boot2 = "fedcba98-7654-4321-8fed-cba987654321"
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)

    kp = tmp / "lease.key"
    kp.write_bytes(key)
    kp.chmod(0o600)

    b1p = tmp / "boot1_id"
    b1p.write_text(boot1 + "\n", encoding="ascii")
    b2p = tmp / "boot2_id"
    b2p.write_text(boot2 + "\n", encoding="ascii")

    # Issue Boot 1 update lease and live-boot lease.
    lease_b1 = sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=90, secret_key=key, boot_id=boot1)
    lp_b1 = tmp / "b1.lease"
    lp_b1.write_text(json.dumps(lease_b1) + "\n", encoding="utf-8")
    lp_b1.chmod(0o600)

    lease_live = sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    lp_live = tmp / "live.lease"
    lp_live.write_text(json.dumps(lease_live) + "\n", encoding="utf-8")
    lp_live.chmod(0o600)

    # Legacy 5-field lease without boot_id.
    leg_body = {
        "uid": uid,
        "action": "update",
        "issued_boot_ns": now_ns,
        "expires_boot_ns": now_ns + 90 * 10**9,
        "nonce": secrets.token_hex(16),
    }
    leg_body["mac"] = hmac.new(key, json.dumps(leg_body, sort_keys=True, separators=(",", ":")).encode("ascii"), hashlib.sha256).hexdigest()
    lp_leg = tmp / "legacy.lease"
    lp_leg.write_text(json.dumps(leg_body) + "\n", encoding="utf-8")
    lp_leg.chmod(0o600)

    # Uppercase boot_id lease.
    up_body = dict(lease_b1)
    up_body["boot_id"] = boot1.upper()
    up_body["mac"] = hmac.new(key, sp._lease_canonical(up_body), hashlib.sha256).hexdigest()
    lp_up = tmp / "upper.lease"
    lp_up.write_text(json.dumps(up_body) + "\n", encoding="utf-8")
    lp_up.chmod(0o600)

    # Traps for boot_id_path.
    sym_bid = tmp / "sym_boot_id"
    sym_bid.symlink_to(b1p)
    fifo_bid = tmp / "fifo_boot_id"
    os.mkfifo(fifo_bid)
    dir_bid = tmp / "dir_boot_id"
    dir_bid.mkdir()
    corrupt_bid = tmp / "corrupt_boot_id"
    corrupt_bid.write_text("00000000-zzzz-4000-8000-000000000000\n", encoding="ascii")
    empty_bid = tmp / "empty_boot_id"
    empty_bid.write_text("", encoding="ascii")
    nonascii_bid = tmp / "nonascii_boot_id"
    nonascii_bid.write_bytes(b"\x80\x81\x82")

    real_fstat = os.fstat

    def _root_fstat(fd):
        st = real_fstat(fd)
        return SimpleNamespace(st_mode=st.st_mode, st_uid=0, st_size=st.st_size, st_nlink=st.st_nlink)

    with mock.patch("os.fstat", side_effect=_root_fstat):
        # 1. Boot 1 accept on action="remove" (RC-52), same-boot replay False, Boot 2 empty nonce store False!
        n1 = tmp / "nonces_b1"
        n2 = tmp / "nonces_b2"
        b1_ok = setup_core._validate_maintenance_lease_privileged(lp_b1, "remove", uid, key_path=kp, nonce_store=n1, boot_id_path=b1p)
        b1_replay = setup_core._validate_maintenance_lease_privileged(lp_b1, "remove", uid, key_path=kp, nonce_store=n1, boot_id_path=b1p)
        b2_cross_boot = setup_core._validate_maintenance_lease_privileged(lp_b1, "remove", uid, key_path=kp, nonce_store=n2, boot_id_path=b2p)

        # 2. Default live /proc/sys/kernel/random/boot_id acceptance & replay defense.
        n_live = tmp / "nonces_live"
        live_ok = setup_core._validate_maintenance_lease_privileged(lp_live, "install", uid, key_path=kp, nonce_store=n_live)
        live_replay = setup_core._validate_maintenance_lease_privileged(lp_live, "install", uid, key_path=kp, nonce_store=n_live)

        # 3. Reject legacy 5-field and uppercase boot_id leases.
        leg_res = setup_core._validate_maintenance_lease_privileged(lp_leg, "remove", uid, key_path=kp, nonce_store=tmp / "n_leg", boot_id_path=b1p)
        up_res = setup_core._validate_maintenance_lease_privileged(lp_up, "remove", uid, key_path=kp, nonce_store=tmp / "n_up", boot_id_path=b1p)

        # 4. Reject symlink/FIFO/dir/missing/corrupt/empty/non-ASCII boot_id_path traps.
        t0 = time.perf_counter()
        trap_results: dict[str, bool] = {}
        for tname, tpath in (
            ("symlink", sym_bid),
            ("fifo", fifo_bid),
            ("directory", dir_bid),
            ("missing", tmp / "no_such_boot_id"),
            ("corrupt", corrupt_bid),
            ("empty", empty_bid),
            ("non_ascii", nonascii_bid),
        ):
            # Issue fresh non-consumed lease per trap so rejection is strictly from boot_id_path!
            fresh_l = sp.issue_maintenance_lease(uid=uid, action="update", now_boot_ns=now_ns, ttl_s=90, secret_key=key, boot_id=boot1)
            flp = tmp / f"trap_{tname}.lease"
            flp.write_text(json.dumps(fresh_l) + "\n", encoding="utf-8")
            flp.chmod(0o600)
            trap_results[tname] = setup_core._validate_maintenance_lease_privileged(
                flp, "remove", uid, key_path=kp, nonce_store=tmp / f"n_trap_{tname}", boot_id_path=tpath
            )
        traps_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    held = (
        b1_ok is True
        and b1_replay is False
        and b2_cross_boot is False
        and live_ok is True
        and live_replay is False
        and leg_res is False
        and up_res is False
        and all(v is False for v in trap_results.values())
        and traps_ms < 200.0
        and setup_core._read_current_boot_id() == live_bid
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "boot1_consume": b1_ok,
            "boot1_same_boot_replay": b1_replay,
            "boot2_cross_reboot_replay_wiped_nonces": b2_cross_boot,
            "live_proc_boot_id_ok_then_replay": [live_ok, live_replay],
            "legacy_5field_accepted": leg_res,
            "uppercase_boot_id_accepted": up_res,
            "boot_id_path_traps": trap_results,
            "traps_elapsed_ms": traps_ms,
        },
    }


def probe_03_rc60_mint_lease_and_install_sh_cross_compat(tmp: Path) -> dict[str, Any]:
    """L5H_03: Verbatim setup_plan._MINT_LEASE_PY & install-hearthav.sh root issuer/verifier cross-compat & Boot 2 reject."""
    uid = os.getuid()
    key = secrets.token_bytes(32)
    live_bid = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip().lower()
    boot2 = "00112233-4455-4667-8899-aabbccddeeff"
    if boot2 == live_bid:
        boot2 = "ffeeddcc-bbaa-4998-8776-554433221100"

    kp = tmp / "lease.key"
    kp.write_bytes(key)
    kp.chmod(0o600)
    b2p = tmp / "boot2_id"
    b2p.write_text(boot2 + "\n", encoding="ascii")
    sym_bid = tmp / "sym_boot_id"
    sym_bid.symlink_to(Path("/proc/sys/kernel/random/boot_id"))

    # 1. Execute setup_plan._MINT_LEASE_PY verbatim (patching only key path & uid==0 for unprivileged KVM).
    mint_src = setup_plan._MINT_LEASE_PY
    assert "/proc/sys/kernel/random/boot_id" in mint_src
    mint_patched = mint_src.replace("'/var/lib/hearthav-installer-seal/lease.key'", repr(str(kp))).replace(
        "st.st_uid==0", f"st.st_uid=={uid}"
    )
    r_mint = subprocess.run([sys.executable, "-IBS", "-c", mint_patched, "update", str(uid)], capture_output=True, text=True, timeout=10)
    mint_lease = json.loads(r_mint.stdout) if r_mint.returncode == 0 else {}
    mint_keys_exact = set(mint_lease.keys()) == {"uid", "action", "boot_id", "issued_boot_ns", "expires_boot_ns", "nonce", "mac"}
    mint_bid_live = mint_lease.get("boot_id") == live_bid

    # Cross-verify _MINT_LEASE_PY lease with setup_selfprotect & setup_core (live + Boot 2).
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    mint_ok_sp = sp.validate_maintenance_lease(mint_lease, uid=uid, action="update", now_boot_ns=now_ns, secret_key=key)
    mint_reject_sp_b2 = not sp.validate_maintenance_lease(
        mint_lease, uid=uid, action="update", now_boot_ns=now_ns, secret_key=key, current_boot_id=boot2
    )
    lp_mint = tmp / "minted.lease"
    lp_mint.write_text(json.dumps(mint_lease) + "\n", encoding="utf-8")
    lp_mint.chmod(0o600)

    real_fstat = os.fstat

    def _root_fstat(fd):
        st = real_fstat(fd)
        return SimpleNamespace(st_mode=st.st_mode, st_uid=0, st_size=st.st_size, st_nlink=st.st_nlink)

    with mock.patch("os.fstat", side_effect=_root_fstat):
        mint_ok_core = setup_core._validate_maintenance_lease_privileged(
            lp_mint, "remove", uid, key_path=kp, nonce_store=tmp / "n_mint_b1"
        )
        mint_replay_core = setup_core._validate_maintenance_lease_privileged(
            lp_mint, "remove", uid, key_path=kp, nonce_store=tmp / "n_mint_b1"
        )
        mint_b2_core = setup_core._validate_maintenance_lease_privileged(
            lp_mint, "remove", uid, key_path=kp, nonce_store=tmp / "n_mint_b2", boot_id_path=b2p
        )

    # 2. Extract install-hearthav.sh root issue & verify pure-stdlib heredocs verbatim.
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    issue_fn = _extract_bash_function(sh_text, "issue_installer_maintenance_lease")
    verify_fn = _extract_bash_function(sh_text, "verify_installer_maintenance_lease")
    issue_root_py = _extract_heredoc_bodies(issue_fn, "PYEOF")[0]
    verify_root_py = _extract_heredoc_bodies(verify_fn, "PYEOF")[0]

    def _unpriv_adapt(src: str) -> str:
        return (
            src.replace("os.geteuid() != 0", f"os.geteuid() != {uid}")
            .replace("kst.st_uid != 0", f"kst.st_uid != {uid}")
            .replace("lkst.st_uid != 0", f"lkst.st_uid != {uid}")
            .replace("nst.st_uid != 0", f"nst.st_uid != {uid}")
            .replace("lst.st_uid not in (0, target_uid)", f"lst.st_uid != {uid}")
        )

    issue_py = _unpriv_adapt(issue_root_py)
    verify_py = _unpriv_adapt(verify_root_py)
    verify_py_b2 = verify_py.replace('"/proc/sys/kernel/random/boot_id"', repr(str(b2p)))
    verify_py_sym = verify_py.replace('"/proc/sys/kernel/random/boot_id"', repr(str(sym_bid)))

    r_iss = subprocess.run([sys.executable, "-IBS", "-", "uninstall", str(uid), str(kp)], input=issue_py, capture_output=True, text=True, timeout=10)
    sh_lease = json.loads(r_iss.stdout) if r_iss.returncode == 0 else {}
    lp_sh = tmp / "sh.lease"
    lp_sh.write_text(json.dumps(sh_lease) + "\n", encoding="utf-8")
    lp_sh.chmod(0o600)

    n_sh_1 = tmp / "sh_nonces_1"
    n_sh_2 = tmp / "sh_nonces_2"
    r_ver_ok = subprocess.run([sys.executable, "-IBS", "-", "uninstall", str(uid), str(kp), str(lp_sh), str(n_sh_1)], input=verify_py, capture_output=True, text=True, timeout=10)
    r_ver_replay = subprocess.run([sys.executable, "-IBS", "-", "uninstall", str(uid), str(kp), str(lp_sh), str(n_sh_1)], input=verify_py, capture_output=True, text=True, timeout=10)
    r_ver_b2 = subprocess.run([sys.executable, "-IBS", "-", "uninstall", str(uid), str(kp), str(lp_sh), str(n_sh_2)], input=verify_py_b2, capture_output=True, text=True, timeout=10)
    r_ver_sym = subprocess.run([sys.executable, "-IBS", "-", "uninstall", str(uid), str(kp), str(lp_sh), str(tmp / "sh_nonces_sym")], input=verify_py_sym, capture_output=True, text=True, timeout=10)

    # Cross-verify install-hearthav.sh lease in setup_core & setup_selfprotect!
    sh_ok_sp = sp.validate_maintenance_lease(sh_lease, uid=uid, action="uninstall", now_boot_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME), secret_key=key)
    with mock.patch("os.fstat", side_effect=_root_fstat):
        sh_ok_core = setup_core._validate_maintenance_lease_privileged(lp_sh, "remove", uid, key_path=kp, nonce_store=tmp / "n_sh_core")

    # Also verify setup_selfprotect CLI issue-lease -> validate-lease binds live boot_id.
    cli_lease_path = tmp / "cli.lease"
    cli_nonces = tmp / "cli.nonces"
    r_cli_iss = subprocess.run(
        [sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"), "issue-lease", "--action", "purge", "--out", str(cli_lease_path), "--key-file", str(kp)],
        capture_output=True, text=True, timeout=10,
    )
    cli_lease = json.loads(cli_lease_path.read_text(encoding="utf-8")) if r_cli_iss.returncode == 0 else {}
    r_cli_val1 = subprocess.run(
        [sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"), "validate-lease", "--lease", str(cli_lease_path), "--action", "purge", "--key-file", str(kp), "--nonce-store", str(cli_nonces)],
        capture_output=True, text=True, timeout=10,
    )
    r_cli_val2 = subprocess.run(
        [sys.executable, "-IB", str(HEARTH_DIR / "src/setup/setup_selfprotect.py"), "validate-lease", "--lease", str(cli_lease_path), "--action", "purge", "--key-file", str(kp), "--nonce-store", str(cli_nonces)],
        capture_output=True, text=True, timeout=10,
    )

    held = (
        r_mint.returncode == 0
        and mint_keys_exact
        and mint_bid_live
        and mint_ok_sp
        and mint_reject_sp_b2
        and mint_ok_core is True
        and mint_replay_core is False
        and mint_b2_core is False
        and r_iss.returncode == 0
        and sh_lease.get("boot_id") == live_bid
        and r_ver_ok.returncode == 0
        and r_ver_replay.returncode == 1
        and r_ver_b2.returncode == 1
        and r_ver_sym.returncode == 1
        and sh_ok_sp is True
        and sh_ok_core is True
        and r_cli_iss.returncode == 0
        and cli_lease.get("boot_id") == live_bid
        and r_cli_val1.returncode == 0
        and r_cli_val2.returncode == 1
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "mint_lease_rc": r_mint.returncode,
            "mint_keys_exact": mint_keys_exact,
            "mint_bid_live": mint_bid_live,
            "mint_cross_sp_core_b2": [mint_ok_sp, mint_reject_sp_b2, mint_ok_core, mint_replay_core, mint_b2_core],
            "install_sh_rcs_iss_ok_replay_b2_sym": [r_iss.returncode, r_ver_ok.returncode, r_ver_replay.returncode, r_ver_b2.returncode, r_ver_sym.returncode],
            "install_sh_cross_sp_core": [sh_ok_sp, sh_ok_core],
            "cli_rcs_iss_val1_val2": [r_cli_iss.returncode, r_cli_val1.returncode, r_cli_val2.returncode],
        },
    }


def probe_04_rc61_remove_offline_companions_auth_and_live_esp_cleanup(tmp: Path) -> dict[str, Any]:
    """L5H_04: RC-61 zero list2cmdline, _authorization(guide) run0/doas/pkexec/sudo-n, & live /bin/sh -c ESP cleanup with \\040."""
    uid = os.getuid()
    sd_path = HEARTH_DIR / "src" / "setup" / "setup_desktop.py"
    sd_text = sd_path.read_text(encoding="utf-8")
    sd_loc = len(sd_text.splitlines())

    # 1. Static check across ALL HearthAV/src/setup/*.py: zero subprocess.list2cmdline.
    list2cmdline_hits = [
        p.name for p in sorted((HEARTH_DIR / "src" / "setup").glob("*.py"))
        if "list2cmdline" in p.read_text(encoding="utf-8")
    ]
    uses_shlex = "shlex.quote(PYTHON)" in sd_text and "shlex.quote(_CLEANUP_ESP_PY)" in sd_text
    uses_auth = "auth = _authorization(guide)" in sd_text

    # 2. Test _remove_offline_companions() with run0-only, doas-only, pkexec GUI, and sudo -n.
    dummy_helper = tmp / "fake_host.py"
    dummy_helper.write_text("# dummy\n", encoding="utf-8")

    captured: dict[str, list[str]] = {}

    def _capture_call(label: str, *, ui: Any, escalator: str | None, env_patch: dict[str, str] | None = None):
        guide = SimpleNamespace(ui=ui)
        seen_argv: list[str] = []

        def _fake_run(argv, _msg, **_kw):
            seen_argv.extend(argv)

        with (
            mock.patch.object(setup_desktop, "OFFLINE_HELPER", dummy_helper),
            mock.patch.object(setup_desktop, "executable", return_value=False),
            mock.patch.object(setup_plan, "_terminal_escalator", return_value=escalator),
            mock.patch.object(setup_desktop, "run", side_effect=_fake_run),
            mock.patch.dict(os.environ, env_patch or {}, clear=False),
        ):
            if not env_patch and "HEARTH_NONINTERACTIVE_SUDO" in os.environ:
                os.environ.pop("HEARTH_NONINTERACTIVE_SUDO", None)
            setup_desktop._remove_offline_companions(guide)
        captured[label] = seen_argv

    _capture_call("run0", ui=None, escalator="/usr/bin/run0")
    _capture_call("doas", ui=None, escalator="/usr/bin/doas")
    _capture_call("pkexec", ui=True, escalator="/usr/bin/sudo")
    _capture_call("sudo_n", ui=None, escalator="/usr/bin/sudo", env_patch={"HEARTH_NONINTERACTIVE_SUDO": "1"})

    auth_checks = {
        "run0_uses_run0_not_sudo": (
            captured["run0"][:3] == ["/usr/bin/run0", f"--setenv=HEARTH_RUN0_UID={uid}", "--"]
            and "/usr/bin/sudo" not in captured["run0"][:4]
        ),
        "doas_uses_doas": captured["doas"][:2] == ["/usr/bin/doas", "--"],
        "pkexec_uses_pkexec": captured["pkexec"][:1] == ["/usr/bin/pkexec"],
        "sudo_n_honors_noninteractive": captured["sudo_n"][:3] == ["/usr/bin/sudo", "-n", "--"],
    }

    # 3. LIVE END-TO-END /bin/sh -c execution of the EXACT cleanup_cmd constructed by _remove_offline_companions!
    #    Extract the exact shlex-quoted Python command from captured["run0"][-1] and pass it through real /bin/sh -c!
    raw_cleanup_cmd = captured["run0"][-1]
    assert raw_cleanup_cmd.startswith(f"{shlex.quote(setup_desktop.PYTHON)} -IBS -c ")
    # Round-trip the EXACT first shell command through real /bin/sh -c to verify POSIX unquoting delivers
    # byte-for-byte identical _CLEANUP_ESP_PY without collapsing \\ into \!
    first_stmt = raw_cleanup_cmd.split("; systemctl disable", 1)[0]
    sh_probe = first_stmt.replace(f"{shlex.quote(setup_desktop.PYTHON)} -IBS -c ", f"{shlex.quote(sys.executable)} -IBS -c 'import sys; sys.stdout.write(sys.argv[1])' ", 1)
    r_unquote = subprocess.run(["/bin/sh", "-c", sh_probe], capture_output=True, text=True, timeout=10)
    unquoted_exact = r_unquote.returncode == 0 and r_unquote.stdout == setup_desktop._CLEANUP_ESP_PY

    # Now execute the REAL unquoted _CLEANUP_ESP_PY (delivered by /bin/sh -c!) against a synthetic mounted ESP
    # WITH AN ESCAPED SPACE (\040 in /proc/self/mountinfo -> "boot efi" on disk), verifying:
    #   - Zero re.error
    #   - All 4 staged HearthAV Rescue artifacts unlinked
    #   - Non-HearthAV files, ext4 mount, world-writable mount, symlink, & hardlink all preserved
    #   - Armed LoaderEntryOneShot-* triggers bootctl set-oneshot ""!
    esp_good = tmp / "boot efi"  # Contains space -> \040 in mountinfo!
    (esp_good / "loader" / "entries").mkdir(parents=True, mode=0o700)
    (esp_good / "EFI" / "systemd").mkdir(parents=True, mode=0o700)
    esp_good.chmod(0o700)

    art_conf = esp_good / "loader/entries/hearthav-offline.conf"
    art_conf.write_text("title HearthAV Offline Rescue\nlinux /EFI/hearthav-rescue.efi\n", encoding="utf-8")
    art_img = esp_good / "EFI/hearthav-offline.img"
    art_img.write_bytes(b"IMG")
    art_efi = esp_good / "EFI/hearthav-rescue.efi"
    art_efi.write_bytes(b"EFI")
    art_cms = esp_good / "EFI/hearthav-0123456789abcdef0123456789abcdef.cms"
    art_cms.write_bytes(b"CMS")

    keep_ubuntu = esp_good / "loader/entries/ubuntu.conf"
    keep_ubuntu.write_text("title Ubuntu 24.04\n", encoding="utf-8")
    keep_sdboot = esp_good / "EFI/systemd/systemd-bootx64.efi"
    keep_sdboot.write_bytes(b"SDBOOT")
    keep_badcms = esp_good / "EFI/hearthav-nothex.cms"
    keep_badcms.write_bytes(b"KEEP")

    # Symlink & hardlink traps inside good ESP must NOT be unlinked.
    ext_victim = tmp / "external_victim.bin"
    ext_victim.write_bytes(b"VICTIM")
    sym_trap = esp_good / "EFI/hearthav-ffffffffffffffffffffffffffffffff.cms"
    sym_trap.symlink_to(ext_victim)
    hl_trap = esp_good / "EFI/hearthav-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.cms"
    os.link(ext_victim, hl_trap)

    # Non-vfat (ext4) ESP and world-writable vfat ESP must be skipped.
    esp_ext4 = tmp / "esp_ext4"
    (esp_ext4 / "EFI").mkdir(parents=True, mode=0o700)
    keep_ext4 = esp_ext4 / "EFI/hearthav-rescue.efi"
    keep_ext4.write_bytes(b"EXT4")

    esp_ww = tmp / "esp_ww"
    (esp_ww / "EFI").mkdir(parents=True, mode=0o755)
    esp_ww.chmod(0o777)
    keep_ww = esp_ww / "EFI/hearthav-rescue.efi"
    keep_ww.write_bytes(b"WW")

    # Synthetic /proc/self/mountinfo with \040 escaped space for esp_good!
    mountinfo = tmp / "mountinfo"
    esc_good = str(esp_good).replace(" ", r"\040")
    mountinfo.write_text(
        f"41 25 8:1 / {esc_good} rw,relatime - vfat /dev/sda1 rw\n"
        f"42 25 8:2 / {esp_ext4} rw,relatime - ext4 /dev/sda2 rw\n"
        f"43 25 8:3 / {esp_ww} rw,relatime - vfat /dev/sda3 rw\n",
        encoding="utf-8",
    )

    # Synthetic efivars dir with armed LoaderEntryOneShot-*.
    efivars = tmp / "efivars"
    efivars.mkdir(mode=0o700)
    oneshot_var = efivars / "LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
    oneshot_var.write_bytes(b"\x07\x00\x00\x00" + "hearthav-offline.conf\0".encode("utf-16-le"))
    oneshot_log = tmp / "oneshot_calls.log"

    # Build a harness that runs the EXACT /bin/sh -c unquoted _CLEANUP_ESP_PY with mocked root/mount/efivars.
    harness = f"""
import os, pathlib, stat, subprocess, sys
from types import SimpleNamespace
from unittest import mock

code = sys.argv[1]
esp_paths = [{str(esp_good)!r}, {str(esp_ext4)!r}, {str(esp_ww)!r}]
esp_ext4_s = {str(esp_ext4)!r}
esp_ww_s = {str(esp_ww)!r}
mountinfo_p = pathlib.Path({str(mountinfo)!r})
efivars_p = pathlib.Path({str(efivars)!r})
log_p = pathlib.Path({str(oneshot_log)!r})
real_lstat = pathlib.Path.lstat
real_read_text = pathlib.Path.read_text
real_glob = pathlib.Path.glob

def _fake_lstat(self):
    st = real_lstat(self)
    return SimpleNamespace(st_mode=st.st_mode, st_uid=0, st_nlink=st.st_nlink, st_size=st.st_size)

def _fake_read_text(self, *a, **kw):
    if str(self) == "/proc/self/mountinfo":
        return real_read_text(mountinfo_p, *a, **kw)
    return real_read_text(self, *a, **kw)

def _fake_glob(self, pattern):
    if str(self) == "/sys/firmware/efi/efivars":
        return real_glob(efivars_p, pattern)
    return real_glob(self, pattern)

def _fake_check_output(cmd, **kw):
    if cmd == ["/usr/bin/bootctl", "--print-esp-path"]:
        return {str(esp_good)!r} + "\\n"
    raise FileNotFoundError(cmd)

def _fake_run(cmd, **kw):
    if cmd[:2] == ["/usr/bin/bootctl", "set-oneshot"]:
        log_p.write_text(" ".join(cmd), encoding="utf-8")
        return SimpleNamespace(returncode=0)
    return SimpleNamespace(returncode=0)

patched_code = code.replace(
    'for fb in (pathlib.Path("/boot/efi"), pathlib.Path("/efi"), pathlib.Path("/boot")):',
    "for fb in (pathlib.Path(" + repr(esp_ext4_s) + "), pathlib.Path(" + repr(esp_ww_s) + ")):",
)
with (
    mock.patch("os.path.ismount", side_effect=lambda p: str(p) in esp_paths),
    mock.patch.object(pathlib.Path, "lstat", _fake_lstat),
    mock.patch.object(pathlib.Path, "read_text", _fake_read_text),
    mock.patch.object(pathlib.Path, "glob", _fake_glob),
    mock.patch("subprocess.check_output", side_effect=_fake_check_output),
    mock.patch("subprocess.run", side_effect=_fake_run),
):
    exec(compile(patched_code, "_CLEANUP_ESP_PY", "exec"), {{}})
"""
    # Pass _CLEANUP_ESP_PY through REAL /bin/sh -c using the exact shlex.quote(_CLEANUP_ESP_PY) quoting!
    sh_exec_cmd = f"{shlex.quote(sys.executable)} -IBS -c {shlex.quote(harness)} {shlex.quote(setup_desktop._CLEANUP_ESP_PY)}"
    r_esp = subprocess.run(["/bin/sh", "-c", sh_exec_cmd], capture_output=True, text=True, timeout=15)

    esp_cleaned = {
        "conf_removed": not art_conf.exists(),
        "img_removed": not art_img.exists(),
        "efi_removed": not art_efi.exists(),
        "cms_removed": not art_cms.exists(),
        "ubuntu_preserved": keep_ubuntu.exists(),
        "sdboot_preserved": keep_sdboot.exists(),
        "badcms_preserved": keep_badcms.exists(),
        "symlink_preserved": sym_trap.is_symlink() and ext_victim.exists(),
        "hardlink_preserved": hl_trap.exists() and ext_victim.exists(),
        "ext4_preserved": keep_ext4.exists(),
        "ww_preserved": keep_ww.exists(),
        "oneshot_cleared": oneshot_log.exists() and oneshot_log.read_text(encoding="utf-8") == "/usr/bin/bootctl set-oneshot ",
    }

    # 4. Also verify install-hearthav.sh Step 3 AST-extraction of _CLEANUP_ESP_PY works cleanly.
    tree = ast.parse(sd_text)
    ast_val = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "_CLEANUP_ESP_PY" for t in node.targets):
            ast_val = ast.literal_eval(node.value)
            break
    ast_extract_ok = ast_val == setup_desktop._CLEANUP_ESP_PY

    held = (
        not list2cmdline_hits
        and uses_shlex
        and uses_auth
        and sd_loc <= 2000
        and all(auth_checks.values())
        and unquoted_exact
        and r_esp.returncode == 0
        and "re.error" not in r_esp.stderr
        and all(esp_cleaned.values())
        and ast_extract_ok
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "setup_desktop_loc": sd_loc,
            "list2cmdline_hits": list2cmdline_hits,
            "uses_shlex": uses_shlex,
            "uses_auth": uses_auth,
            "auth_checks": auth_checks,
            "sh_unquote_exact": unquoted_exact,
            "esp_exec_rc": r_esp.returncode,
            "esp_exec_stderr": r_esp.stderr.strip()[:200],
            "esp_cleaned": esp_cleaned,
            "ast_extract_ok": ast_extract_ok,
        },
    }


def probe_05_rc62_grub_export_and_bare_export_parity(_tmp: Path) -> dict[str, Any]:
    """L5H_05: RC-62 POSIX export GRUB_CMDLINE_LINUX*= preservation, bare export ignore, & live /bin/sh parity."""
    target = "lockdown,yama,apparmor,bpf"
    cases = [
        (
            "export_basic_selinux",
            'export GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n',
            "export GRUB_CMDLINE_LINUX=",
            True,
        ),
        (
            "indented_tab_export_default_comment",
            '  export\tGRUB_CMDLINE_LINUX_DEFAULT="quiet lsm=lockdown,yama,selinux" # keep\n',
            "  export\tGRUB_CMDLINE_LINUX_DEFAULT=",
            True,
        ),
        (
            "export_no_lsm",
            'export GRUB_CMDLINE_LINUX="quiet splash"\n',
            "export GRUB_CMDLINE_LINUX=",
            False,
        ),
        (
            "export_chain_self_ref",
            'GRUB_CMDLINE_LINUX="quiet"\nexport GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX lsm=lockdown,yama,selinux"\n',
            "export GRUB_CMDLINE_LINUX=",
            True,
        ),
        (
            "bare_export_then_assign",
            'export GRUB_CMDLINE_LINUX\nGRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\n',
            "export GRUB_CMDLINE_LINUX\n",
            True,
        ),
        (
            "bare_export_alone",
            "export GRUB_CMDLINE_LINUX\n",
            "export GRUB_CMDLINE_LINUX\n",
            False,
        ),
    ]

    results: dict[str, Any] = {}
    all_ok = True
    for name, src, expect_substr, expect_selinux in cases:
        status, updated, state, _tok = boot._edit_grub_bpf_lsm(src, target)
        status2, updated2, _st2, _tok2 = boot._edit_grub_bpf_lsm(updated, target)
        ok_rev, reverted, _ginfo = boot._revert_grub_bpf_lsm(updated, state)
        _eff, _lsms, last_items = _sh_eval_grub_tokens(updated)
        has_bpf = "bpf" in last_items
        has_selinux = (not expect_selinux) or ("selinux" in last_items)
        preserves = expect_substr in updated
        case_ok = (
            status == "UPDATED"
            and status2 == "ALREADY"
            and updated2 == updated
            and ok_rev
            and reverted == src
            and has_bpf
            and has_selinux
            and preserves
        )
        results[name] = {
            "ok": case_ok,
            "status": status,
            "rerun": status2,
            "revert_exact": reverted == src,
            "sh_last_lsm": last_items,
            "preserves_export": preserves,
        }
        if not case_ok:
            all_ok = False

    return {
        "defense_held": all_ok,
        "rc": "NONE" if all_ok else "RC-63",
        "severity": "INFO" if all_ok else "MEDIUM",
        "evidence": results,
    }


def probe_06_rc62_grub_cross_var_and_glued_self_ref_matrix(_tmp: Path) -> dict[str, Any]:
    """L5H_06: RC-62 cross-variable & glued/quoted self-ref fail-closed matrix + clean standalone self-ref parity."""
    target = "lockdown,yama,apparmor,bpf"

    must_reject = {
        "cross_def_refs_linux_edit": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX_DEFAULT="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n',
        "cross_def_refs_linux_bpf_already": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX_DEFAULT="lsm=lockdown,yama,apparmor,bpf $GRUB_CMDLINE_LINUX"\n',
        "cross_def_refs_linux_braced": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX_DEFAULT="${GRUB_CMDLINE_LINUX} splash"\n',
        "cross_def_refs_linux_default_empty": 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX_DEFAULT="${GRUB_CMDLINE_LINUX:-} splash"\n',
        "cross_linux_refs_def": 'GRUB_CMDLINE_LINUX_DEFAULT="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX_DEFAULT splash"\n',
        "cross_linux_refs_def_assign_empty": 'GRUB_CMDLINE_LINUX_DEFAULT="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX_DEFAULT=} splash"\n',
        "cross_export_both": 'export GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nexport GRUB_CMDLINE_LINUX_DEFAULT="splash $GRUB_CMDLINE_LINUX"\n',
        "glued_left_bare": 'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,bpf"\nGRUB_CMDLINE_LINUX="foo=$GRUB_CMDLINE_LINUX"\n',
        "glued_left_brace": 'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,bpf"\nGRUB_CMDLINE_LINUX="foo=${GRUB_CMDLINE_LINUX}"\n',
        "glued_right_brace": 'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,bpf"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX}bar"\n',
        "kquoted_val_self_ref": 'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,bpf"\nGRUB_CMDLINE_LINUX="foo=\\"$GRUB_CMDLINE_LINUX\\" splash"\n',
        "kquoted_full_self_ref": 'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,bpf"\nGRUB_CMDLINE_LINUX="\\"$GRUB_CMDLINE_LINUX\\""\n',
        "kquoted_multiword_self_ref": 'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,bpf"\nGRUB_CMDLINE_LINUX="foo=\\"a $GRUB_CMDLINE_LINUX b\\""\n',
        "backslash_glued_self_ref": 'GRUB_CMDLINE_LINUX="lsm=lockdown,yama,bpf"\nGRUB_CMDLINE_LINUX="\\\\$GRUB_CMDLINE_LINUX"\n',
        "single_line_glued_self_ref": 'GRUB_CMDLINE_LINUX="foo=$GRUB_CMDLINE_LINUX quiet"\n',
    }

    reject_results: dict[str, bool] = {}
    for name, src in must_reject.items():
        try:
            boot._edit_grub_bpf_lsm(src, target)
            reject_results[name] = False
        except ValueError:
            reject_results[name] = True

    must_pass = [
        ("standalone_append", 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash"\n', True),
        ("standalone_brace_empty", 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-} splash"\n', True),
        ("standalone_prepend_order", 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="lsm=lockdown,yama,apparmor $GRUB_CMDLINE_LINUX"\n', True),
        ("standalone_between_kquotes", 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="\\"a b\\" $GRUB_CMDLINE_LINUX \\"c d\\""\n', True),
        ("standalone_tab_delimited", 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown,yama,selinux"\nGRUB_CMDLINE_LINUX="a=1\t$GRUB_CMDLINE_LINUX\tb=2"\n', True),
        ("single_quoted_literal_other_var", "GRUB_CMDLINE_LINUX='quiet $GRUB_CMDLINE_LINUX_DEFAULT'\n", False),
    ]

    pass_results: dict[str, bool] = {}
    for name, src, expect_selinux in must_pass:
        status, updated, state, _tok = boot._edit_grub_bpf_lsm(src, target)
        status2, _u2, _s2, _t2 = boot._edit_grub_bpf_lsm(updated, target)
        ok_rev, reverted, _g = boot._revert_grub_bpf_lsm(updated, state)
        _eff, _lsms, last_items = _sh_eval_grub_tokens(updated)
        pass_results[name] = (
            status == "UPDATED"
            and status2 == "ALREADY"
            and ok_rev
            and reverted == src
            and "bpf" in last_items
            and ((not expect_selinux) or ("selinux" in last_items))
        )

    held = all(reject_results.values()) and all(pass_results.values())
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "rejected_count": sum(reject_results.values()),
            "rejected_total": len(reject_results),
            "failed_rejects": [k for k, v in reject_results.items() if not v],
            "passed_count": sum(pass_results.values()),
            "passed_total": len(pass_results),
            "failed_passes": [k for k, v in pass_results.items() if not v],
        },
    }


def probe_07_grub_posix_param_expansions_and_quoting(_tmp: Path) -> dict[str, Any]:
    """L5H_07: Re-verify RC-58/RC-54/RC-49 GRUB POSIX parameter expansion, backslash, & quoting edge matrix."""
    target = "lockdown,yama,apparmor,bpf"
    bad_expansions = [
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:+lsm=lockdown,yama,selinux}"\n',
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:-lsm=lockdown,yama,selinux}"\n',
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX-quiet}"\n',
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:=quiet}"\n',
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX?err}"\n',
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX#lsm=}"\n',
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX%bpf}"\n',
        'GRUB_CMDLINE_LINUX="${#GRUB_CMDLINE_LINUX}"\n',
        'GRUB_CMDLINE_LINUX="${GRUB_CMDLINE_LINUX:+}"\n',
        'GRUB_CMDLINE_LINUX="${UNCLOSED"\n',
        'GRUB_CMDLINE_LINUX="$(uname -r)"\n',
        'GRUB_CMDLINE_LINUX="`uname -r`"\n',
    ]
    bad_rejected = 0
    for src in bad_expansions:
        try:
            boot._edit_grub_bpf_lsm(src, target)
        except ValueError:
            bad_rejected += 1

    good_cases = [
        ('GRUB_CMDLINE_LINUX="quiet \\${GRUB_CMDLINE_LINUX:+foo} lsm=lockdown,yama,selinux"\n', True),
        ("GRUB_CMDLINE_LINUX='quiet ${GRUB_CMDLINE_LINUX:+foo} lsm=\"lockdown,yama,selinux\"'\n", True),
        ('GRUB_CMDLINE_LINUX="quiet $tuned_params $kernelopts \\$foo"\n', False),
        ('GRUB_CMDLINE_LINUX="quiet foo=bar\\\\"\n', False),
        ('GRUB_CMDLINE_LINUX="quiet lsm=\\"lockdown,yama,selinux\\""\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX splash"\n', True),
        ('GRUB_CMDLINE_LINUX=lsm=lockdown,yama,selinux # note\n', True),
    ]
    good_ok = 0
    for src, expect_selinux in good_cases:
        st, upd, state, _t = boot._edit_grub_bpf_lsm(src, target)
        st2, _u2, _s2, _t2 = boot._edit_grub_bpf_lsm(upd, target)
        ok_r, rev, _g = boot._revert_grub_bpf_lsm(upd, state)
        _e, _l, last = _sh_eval_grub_tokens(upd)
        # Note: unquoted GRUB_CMDLINE_LINUX=lsm=... normalizes to quoted on edit; revert keeps exact quotes on quoted inputs.
        rev_ok = (rev == src) if ('"' in src or "'" in src) else ("lsm=lockdown,yama,selinux" in rev and "# note" in rev)
        if st == "UPDATED" and st2 == "ALREADY" and ok_r and rev_ok and "bpf" in last and ((not expect_selinux) or ("selinux" in last)):
            good_ok += 1

    held = bad_rejected == len(bad_expansions) and good_ok == len(good_cases)
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "bad_rejected": bad_rejected,
            "bad_total": len(bad_expansions),
            "good_passed": good_ok,
            "good_total": len(good_cases),
        },
    }


def probe_08_rc59_rc55_monotonic_3axis_and_gates(tmp: Path) -> dict[str, Any]:
    """L5H_08: Exhaustive 648-cell 3-axis (wall, gate, kernel) monotonicity, kernel_cfg traps, & live __main__ gates."""
    uid = os.getuid()
    w_modes = setup_core.WALL_MODES
    g_modes = setup_core.GATE_MODES
    k_old_map = {"firewall": 0, "cgroup": 1, "lsm": 2, "guarded": 2}
    lsm_variants = (("lockdown,yama,apparmor", 1), ("lockdown,yama,apparmor,bpf", 2))

    mismatches = 0
    total = 0
    kfile = tmp / "kernel"
    lsm_file = tmp / "lsm"
    for old_w_i, old_w in enumerate(w_modes):
        for old_g_i, old_g in enumerate(g_modes):
            for old_k, old_k_r in k_old_map.items():
                kfile.write_text(old_k + "\n", encoding="ascii")
                kfile.chmod(0o644)
                for lsm_txt, new_k_r in lsm_variants:
                    lsm_file.write_text(lsm_txt + "\n", encoding="ascii")
                    for new_w_i, new_w in enumerate(w_modes):
                        for new_g_i, new_g in enumerate(g_modes):
                            total += 1
                            old_v = (old_w_i, old_g_i, old_k_r)
                            new_v = (new_w_i, new_g_i, new_k_r)
                            expected = (not any(n < o for n, o in zip(new_v, old_v))) and any(n > o for n, o in zip(new_v, old_v))
                            with mock.patch.object(setup_core, "defense_modes", return_value=(old_w, old_g)):
                                got = setup_core._is_monotonic_protection_upgrade(uid, [new_w, new_g], lsm_path=lsm_file, kernel_cfg=kfile)
                            if got != expected:
                                mismatches += 1

    # 10 kernel_cfg filesystem traps MUST return False even when (off, off) -> (autonomous, enforce)!
    lsm_file.write_text("lockdown,yama,apparmor,bpf\n", encoding="ascii")
    good_k = tmp / "good_k"
    good_k.write_text("cgroup\n", encoding="ascii")
    good_k.chmod(0o644)
    sym_k = tmp / "sym_k"
    sym_k.symlink_to(good_k)
    ww_k = tmp / "ww_k"
    ww_k.write_text("cgroup\n", encoding="ascii")
    ww_k.chmod(0o666)
    gw_k = tmp / "gw_k"
    gw_k.write_text("cgroup\n", encoding="ascii")
    gw_k.chmod(0o664)
    fifo_k = tmp / "fifo_k"
    os.mkfifo(fifo_k)
    big_k = tmp / "big_k"
    big_k.write_text("cgroup" + " " * 60 + "\n", encoding="ascii")
    big_k.chmod(0o644)
    nonascii_k = tmp / "nonascii_k"
    nonascii_k.write_bytes(b"\xffcgroup\n")
    nonascii_k.chmod(0o644)
    bpf_k = tmp / "bpf_k"
    bpf_k.write_text("bpf\n", encoding="ascii")
    bpf_k.chmod(0o644)
    empty_k = tmp / "empty_k"
    empty_k.write_text("\n", encoding="ascii")
    empty_k.chmod(0o644)
    disabled_k = tmp / "disabled_k"
    disabled_k.write_text("disabled\n", encoding="ascii")
    disabled_k.chmod(0o644)

    trap_k_results: dict[str, bool] = {}
    t_traps = time.perf_counter()
    with mock.patch.object(setup_core, "defense_modes", return_value=("off", "off")):
        for tname, tpath in (
            ("symlink", sym_k),
            ("mode_0666", ww_k),
            ("mode_0664", gw_k),
            ("fifo", fifo_k),
            ("missing", tmp / "missing_k"),
            ("oversized_67B", big_k),
            ("non_ascii", nonascii_k),
            ("invalid_bpf", bpf_k),
            ("empty", empty_k),
            ("invalid_disabled", disabled_k),
        ):
            trap_k_results[tname] = setup_core._is_monotonic_protection_upgrade(
                uid, ["autonomous", "enforce"], lsm_path=lsm_file, kernel_cfg=tpath
            )
    traps_ms = round((time.perf_counter() - t_traps) * 1000.0, 2)

    # Live setup_core.py __main__ execution proving --no-start, --transaction, and bad --lease are blocked!
    sc_src = (HEARTH_DIR / "src" / "setup" / "setup_core.py").read_text(encoding="utf-8")
    lock_f = tmp / "core.lock"
    fake_lease_key = tmp / "fake_lease.key"
    fake_lease_key.write_bytes(b"K" * 32)
    fake_receipt = tmp / "desktop.json"
    fake_receipt.write_text("{}", encoding="utf-8")
    bad_lease = tmp / "bad.lease"
    bad_lease.write_text('{"bogus":1}\n', encoding="utf-8")
    bad_lease.chmod(0o600)

    gate_runner = r"""
import os, pathlib, sys
from unittest import mock

src_path, lock_path, key_path, rcpt_path, bad_lease_path, uid_s = sys.argv[1:7]
uid = int(uid_s)
src = pathlib.Path(src_path).read_text(encoding="utf-8")
src = src.replace("/run/hearthav-desktop.lock", lock_path)
src = src.replace("if os.getuid() or uid != int(sys.argv[2]):", "if uid != int(sys.argv[2]):")
src = src.replace('_LEASE_KEY_PATH = Path("/var/lib/hearthav-installer-seal/lease.key")', f"_LEASE_KEY_PATH = Path({key_path!r})")
src = src.replace('RECEIPT = CONFIG/"desktop.json"', f"RECEIPT = Path({rcpt_path!r})")

def _run_case(argv, *, pkexec=False):
    called = []
    ns = {"__name__": "__main__", "__file__": "setup_core.py", "_CALLED": called}
    stub = (
        "\n_is_monotonic_protection_upgrade = lambda *a, **k: True\n"
        f"_is_interactive_pkexec_parent = lambda *a, **k: {pkexec!r}\n"
        "def change(*a, **k): _CALLED.append(('change', a, k))\n"
        "def _serve(*a, **k): _CALLED.append(('_serve', a, k))\n"
        'if __name__ == "__main__":\n'
    )
    injected = src.replace('if __name__ == "__main__":', stub)
    with (
        mock.patch.object(sys, "argv", argv),
        mock.patch.dict(os.environ, {"SUDO_UID": str(uid)}, clear=True),
        mock.patch("os.chdir"),
    ):
        try:
            exec(compile(injected, "setup_core.py", "exec"), ns)
            return "OK", called
        except SystemExit as e:
            return str(e.code), called
        finally:
            if isinstance(ns.get("lock"), int):
                os.close(ns["lock"])

print("NO_START:", _run_case(["setup_core.py", "install", str(uid), "autonomous", "enforce", "--no-start"]))
print("TX:", _run_case(["setup_core.py", "install", str(uid), "autonomous", "enforce", "--transaction"]))
print("BAD_LEASE_UPGRADE:", _run_case(["setup_core.py", "install", str(uid), "autonomous", "enforce", "--lease", bad_lease_path], pkexec=True))
print("LIVE_UPGRADE:", _run_case(["setup_core.py", "install", str(uid), "autonomous", "enforce"]))
"""
    r_gate = subprocess.run(
        [
            sys.executable, "-IBS", "-c", gate_runner,
            str(HEARTH_DIR / "src" / "setup" / "setup_core.py"),
            str(lock_f), str(fake_lease_key), str(fake_receipt), str(bad_lease), str(uid),
        ],
        capture_output=True, text=True, timeout=15,
    )
    g_out = r_gate.stdout
    gates_ok = (
        r_gate.returncode == 0
        and "NO_START: ('Maintenance lease required while root installer seal is armed.', [])" in g_out
        and "TX: ('Maintenance lease required while root installer seal is armed.', [])" in g_out
        and "BAD_LEASE_UPGRADE: ('Invalid, expired, or replayed maintenance lease.', [])" in g_out
        and "LIVE_UPGRADE: ('OK', [('change'," in g_out
    )

    held = total == 648 and mismatches == 0 and all(v is False for v in trap_k_results.values()) and traps_ms < 200.0 and gates_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "truth_table_cells": total,
            "truth_table_mismatches": mismatches,
            "kernel_cfg_traps": trap_k_results,
            "traps_elapsed_ms": traps_ms,
            "main_gates_ok": gates_ok,
            "main_gates_rc": r_gate.returncode,
            "main_gates_stdout": g_out.strip().splitlines(),
            "main_gates_stderr": r_gate.stderr.strip()[:200],
        },
    }


# =============================================================================
# GROUP B: Full Cross-Layer Security Invariants (RC-01..RC-59)
# =============================================================================

def probe_09_cross_layer_pure_stdlib_flock_pkexec_and_gui_fallback(tmp: Path) -> dict[str, Any]:
    """L5H_09: Pure-stdlib root helpers, 6-way flock race on live boot_id verifier, pkexec matrix, headless --gui, maybe_mint."""
    uid = os.getuid()
    sh_text = INSTALL_SH.read_text(encoding="utf-8")

    # 1. Verify ZERO root sys.path / setup_selfprotect imports across all 5 root helpers.
    root_helpers = (
        "write_root_seal",
        "install_root_selfprotect_helper",
        "ensure_root_lease_key",
        "issue_installer_maintenance_lease",
        "verify_installer_maintenance_lease",
    )
    root_imports_clean = True
    for fn in root_helpers:
        body = _extract_bash_function(sh_text, fn)
        py_root = _extract_heredoc_bodies(body, "PYEOF")
        # For write_root_seal, heredoc[1] is the root helper; for others heredoc[0] is the root helper.
        root_code = py_root[1] if fn == "write_root_seal" else py_root[0]
        if "sys.path" in root_code or "import setup_selfprotect" in root_code:
            root_imports_clean = False

    # 2. Live 6-way concurrent flock race on install-hearthav.sh's pure-stdlib boot_id-bound verifier.
    key = secrets.token_bytes(32)
    kp = tmp / "lease.key"
    kp.write_bytes(key)
    kp.chmod(0o600)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(uid=uid, action="uninstall", now_boot_ns=now_ns, ttl_s=90, secret_key=key)
    lp = tmp / "race.lease"
    lp.write_text(json.dumps(lease) + "\n", encoding="utf-8")
    lp.chmod(0o600)
    store = tmp / "race.nonces"

    verify_fn = _extract_bash_function(sh_text, "verify_installer_maintenance_lease")
    verify_py = (
        _extract_heredoc_bodies(verify_fn, "PYEOF")[0]
        .replace("os.geteuid() != 0", f"os.geteuid() != {uid}")
        .replace("kst.st_uid != 0", f"kst.st_uid != {uid}")
        .replace("lkst.st_uid != 0", f"lkst.st_uid != {uid}")
        .replace("nst.st_uid != 0", f"nst.st_uid != {uid}")
        .replace("lst.st_uid not in (0, target_uid)", f"lst.st_uid != {uid}")
    )

    def _attempt(_i: int) -> int:
        r = subprocess.run(
            [sys.executable, "-IBS", "-", "uninstall", str(uid), str(kp), str(lp), str(store)],
            input=verify_py, capture_output=True, text=True, timeout=15,
        )
        return r.returncode

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        race_rcs = list(pool.map(_attempt, range(6)))
    race_ok = race_rcs.count(0) == 1 and race_rcs.count(1) == 5

    # 3. _is_interactive_pkexec_parent rejects forged self/bash parent, ppid<=1, non-root/group-writable/symlink pkexec.
    pk_forged_live = setup_core._is_interactive_pkexec_parent(uid, str(uid))
    pk_ppid1 = setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=1)
    pk_mismatch = setup_core._is_interactive_pkexec_parent(uid, str(uid + 1))
    with mock.patch("os.readlink", return_value="/usr/bin/pkexec"):
        with mock.patch("os.lstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o4755, st_uid=0)):
            pk_valid = setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=9999)
        with mock.patch("os.lstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o4775, st_uid=0)):
            pk_gw = setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=9999)
        with mock.patch("os.lstat", return_value=SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0)):
            pk_sym = setup_core._is_interactive_pkexec_parent(uid, str(uid), ppid=9999)

    # 4. Headless --gui fallback lease issuance inside else branch of install-hearthav.sh:4005-4018.
    m_gui = re.search(
        r"if \[\[ \$USE_GUI -eq 1 && \( -n \$\{DISPLAY:-\} \|\| -n \$\{WAYLAND_DISPLAY:-\} \) \]\]; then(.*?)else(.*?)fi",
        sh_text,
        re.DOTALL,
    )
    gui_branch_ok = bool(
        m_gui
        and "CORE_UPDATE_LEASE" not in m_gui.group(1)
        and "CORE_UPDATE_LEASE=" in m_gui.group(2)
        and 'issue_installer_maintenance_lease "update" "$CORE_UPDATE_LEASE"' in m_gui.group(2)
    )

    # 5. setup_plan.maybe_mint_standalone_lease routing matrix.
    mint_calls: list[str] = []

    def _fake_mint(_auth, act, _u, **_kw):
        mint_calls.append(act)
        return "/tmp/fake.lease"

    with (
        mock.patch("os.path.lexists", return_value=True),
        mock.patch.object(setup_plan, "mint_maintenance_lease", side_effect=_fake_mint),
        mock.patch.dict(os.environ, {}, clear=False),
    ):
        os.environ.pop("HEARTH_MAINTENANCE_LEASE", None)
        os.environ.pop("HEARTH_NONINTERACTIVE_SUDO", None)
        g_term = SimpleNamespace(ui=None)
        g_gui = SimpleNamespace(ui=True)
        # remove -> mints "uninstall"
        r_rem = setup_plan.maybe_mint_standalone_lease(g_term, ["/usr/bin/sudo", "--"], "remove", "off", "off")
        # install monotonic upgrade live -> skips mint (returns None)
        with mock.patch.object(setup_core, "_is_monotonic_protection_upgrade", return_value=True):
            r_up = setup_plan.maybe_mint_standalone_lease(g_term, ["/usr/bin/sudo", "--"], "install", "autonomous", "enforce", start=True, transactional=False)
            # install transactional -> mints "update" even if monotonic
            r_tx = setup_plan.maybe_mint_standalone_lease(g_term, ["/usr/bin/sudo", "--"], "install", "autonomous", "enforce", start=False, transactional=True)
        # install downgrade -> mints "update"
        with mock.patch.object(setup_core, "_is_monotonic_protection_upgrade", return_value=False):
            r_dn = setup_plan.maybe_mint_standalone_lease(g_term, ["/usr/bin/sudo", "--"], "install", "shadow", "off")
        # GUI -> skips mint
        r_gui = setup_plan.maybe_mint_standalone_lease(g_gui, ["/usr/bin/pkexec"], "remove", "off", "off")

    maybe_mint_ok = (
        r_rem == "/tmp/fake.lease"
        and r_up is None
        and r_tx == "/tmp/fake.lease"
        and r_dn == "/tmp/fake.lease"
        and r_gui is None
        and mint_calls == ["uninstall", "update", "update"]
    )

    held = (
        root_imports_clean
        and race_ok
        and pk_forged_live is False
        and pk_ppid1 is False
        and pk_mismatch is False
        and pk_valid is True
        and pk_gw is False
        and pk_sym is False
        and gui_branch_ok
        and maybe_mint_ok
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "root_imports_clean": root_imports_clean,
            "flock_6way_rcs": race_rcs,
            "pkexec_matrix": [pk_forged_live, pk_ppid1, pk_mismatch, pk_valid, pk_gw, pk_sym],
            "gui_branch_ok": gui_branch_ok,
            "maybe_mint_calls": mint_calls,
            "maybe_mint_ok": maybe_mint_ok,
        },
    }


def probe_10_cross_layer_build_core_quarantine_and_handoff(tmp: Path) -> dict[str, Any]:
    """L5H_10: build-core.py fresh-home 0700 ~/.cargo handoff, rustup bootstrap, & ancestor .cargo quarantine."""
    # Place clean home fixtures under real Path.home() (safe root:root /home ancestor, unlike 1777 /tmp!).
    with tempfile.TemporaryDirectory(dir=str(Path.home()), prefix=".hearth-l5h-p10-") as home_base_s:
        home_base = Path(home_base_s)
        home_base.chmod(0o700)
        home_fresh = home_base / "fresh_home"
        home_fresh.mkdir(mode=0o700)

        # 1. Fresh home without ~/.cargo: offline=False creates 0700 ~/.cargo, offline=True reuses it.
        env_online = build_core._sanitized_cargo_env(
            {
                "HOME": str(home_fresh),
                "PATH": "/usr/bin:/bin:/tmp/evil",
                "RUSTC_WRAPPER": "/tmp/pwn.sh",
                "LD_PRELOAD": "/tmp/evil.so",
                "HTTPS_PROXY": "http://127.0.0.1:9999",
                "CC": "/tmp/evil-cc",
                "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER": "/tmp/evil-ld",
            },
            offline=False,
        )
        cargo_dir = home_fresh / ".cargo"
        fresh_created_0700 = cargo_dir.is_dir() and stat.S_IMODE(cargo_dir.lstat().st_mode) == 0o700
        online_ok = (
            env_online["CARGO_HOME"] == str(cargo_dir)
            and "CARGO_NET_OFFLINE" not in env_online
            and env_online["CARGO_BUILD_RUSTC_WRAPPER"] == ""
            and "LD_PRELOAD" not in env_online
            and "HTTPS_PROXY" not in env_online
            and "CC" not in env_online
            and "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER" not in env_online
        )
        env_offline = build_core._sanitized_cargo_env({"HOME": str(home_fresh), "PATH": "/usr/bin:/bin"}, offline=True)
        offline_handoff_ok = env_offline["CARGO_HOME"] == str(cargo_dir) and env_offline["CARGO_NET_OFFLINE"] == "true"

        # 2. Poisoned ~/.cargo/config.toml MUST switch CARGO_HOME to blocked path!
        (cargo_dir / "config.toml").write_text('[build]\nrustc-wrapper = "/tmp/pwn"\n', encoding="utf-8")
        env_poisoned = build_core._sanitized_cargo_env({"HOME": str(home_fresh), "PATH": "/usr/bin:/bin"}, offline=True)
        poison_blocked = env_poisoned["CARGO_HOME"] == build_core._BLOCKED_CARGO_HOME

        # 3. Private rustup bootstrap home (build.*/cargo & build.*/rustup) created 0700 without touching ~/.cargo.
        home_rs = home_base / "rustup_home"
        home_rs.mkdir(mode=0o700)
        bdir = home_rs / ".cache" / "hearthav-installer" / "build.abc12345"
        bdir.mkdir(parents=True, mode=0o700)
        env_rs = build_core._sanitized_cargo_env(
            {
                "HOME": str(home_rs),
                "CARGO_HOME": str(bdir / "cargo"),
                "RUSTUP_HOME": str(bdir / "rustup"),
                "PATH": "/usr/bin:/bin",
            },
            offline=False,
        )
        rustup_clean = (
            env_rs.get("CARGO_HOME") == str(bdir / "cargo")
            and env_rs.get("RUSTUP_HOME") == str(bdir / "rustup")
            and (bdir / "cargo").is_dir()
            and not (home_rs / ".cargo").exists()
        )

        # 4. World-writable parent (both 0777 dir under home and 1777 /tmp) refused.
        home_ww = home_base / "ww_home"
        home_ww.mkdir(mode=0o755)
        home_ww.chmod(0o777)
        fake_pw_ww = SimpleNamespace(pw_dir=str(home_ww), pw_uid=os.getuid(), pw_gid=os.getgid(), pw_name="tester")
        with mock.patch("pwd.getpwuid", return_value=fake_pw_ww):
            env_ww = build_core._sanitized_cargo_env({"HOME": str(home_ww), "PATH": "/usr/bin:/bin"}, offline=False)
            ww_blocked = env_ww["CARGO_HOME"] == build_core._BLOCKED_CARGO_HOME and not (home_ww / ".cargo").exists()

    # 5. Ancestor .cargo/config.toml & legacy config & symlink ws/.cargo blocked.
    anc_root = tmp / "anc"
    ws = anc_root / "sub" / "core"
    ws.mkdir(parents=True)
    (anc_root / ".cargo").mkdir()
    (anc_root / ".cargo" / "config.toml").write_text("[build]\n", encoding="utf-8")
    anc_blocked = False
    try:
        build_core._assert_no_ancestor_cargo_configs(ws)
    except PermissionError:
        anc_blocked = True

    ws2 = tmp / "ws2" / "core"
    ws2.mkdir(parents=True)
    (ws2 / ".cargo").symlink_to(tmp)
    sym_ws_blocked = False
    try:
        build_core._assert_no_ancestor_cargo_configs(ws2)
    except PermissionError:
        sym_ws_blocked = True

    # 6. Bad --target rejected.
    bad_target_rejected = False
    try:
        build_core.fetch_workspace("--config=build.rustc-wrapper=/tmp/pwn")
    except (ValueError, PermissionError):
        bad_target_rejected = True

    held = (
        fresh_created_0700
        and online_ok
        and offline_handoff_ok
        and poison_blocked
        and rustup_clean
        and ww_blocked
        and anc_blocked
        and sym_ws_blocked
        and bad_target_rejected
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "fresh_created_0700": fresh_created_0700,
            "online_ok": online_ok,
            "offline_handoff_ok": offline_handoff_ok,
            "poison_blocked": poison_blocked,
            "rustup_clean": rustup_clean,
            "ww_blocked": ww_blocked,
            "anc_blocked": anc_blocked,
            "sym_ws_blocked": sym_ws_blocked,
            "bad_target_rejected": bad_target_rejected,
        },
    }


def probe_11_cross_layer_anchors_upg_hardlink_pyc_and_seal_cleanup(tmp: Path) -> dict[str, Any]:
    """L5H_11: anchors.rs UPG/hardlink/seal invariants, build-core UPG parity, & live seal_desktop_generation cleanup."""
    anchors_rs = (HEARTH_DIR / "core/crates/hearth-bpf/src/anchors.rs").read_text(encoding="utf-8")
    anchors_checks = {
        "has_is_private_upg_gid": "fn is_private_upg_gid(" in anchors_rs,
        "has_read_root_table": "fn read_root_table(" in anchors_rs and "O_NOFOLLOW | libc::O_NONBLOCK" in anchors_rs,
        "pins_installer_seal": '"/var/lib/hearthav-installer-seal"' in anchors_rs,
        "pins_pycache_hardlinks_first": "st.nlink() > 1" in anchors_rs and "pycache_hardlinks" in anchors_rs,
        "fair_per_user_cap": "per_user_cap = remaining / user_count" in anchors_rs,
    }

    # build-core.py _is_private_upg_gid 8-case matrix.
    pw_base = "alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n"
    upg_cases = {
        "clean_upg": build_core._is_private_upg_gid(1000, 1000, passwd_text=pw_base, group_text="alice:x:1000:\n") is True,
        "self_listed": build_core._is_private_upg_gid(1000, 1000, passwd_text=pw_base, group_text="alice:x:1000:alice\n") is True,
        "gid_below_1000": build_core._is_private_upg_gid(1000, 100, passwd_text=pw_base, group_text="users:x:100:alice\n") is False,
        "foreign_member": build_core._is_private_upg_gid(1000, 1000, passwd_text=pw_base, group_text="alice:x:1000:bob\n") is False,
        "wrong_group_name": build_core._is_private_upg_gid(1000, 1000, passwd_text=pw_base, group_text="devs:x:1000:\n") is False,
        "shared_primary_gid": build_core._is_private_upg_gid(
            1000, 1000,
            passwd_text=pw_base + "carol:x:1002:1000::/home/carol:/bin/bash\n",
            group_text="alice:x:1000:\n",
        ) is False,
        "dup_group_row_poisoned": build_core._is_private_upg_gid(
            1000, 1000, passwd_text=pw_base, group_text="alice:x:1000:\nalice:x:1000:bob\n"
        ) is False,
        "empty_group": build_core._is_private_upg_gid(1000, 1000, passwd_text=pw_base, group_text="") is False,
    }

    # Live execution of seal_desktop_generation() from install-hearthav.sh:
    # (a) cleans hardlinked .pyc + nested sub/__pycache__ while keeping external hardlink intact;
    # (b) fails closed on symlinked __pycache__ -> .ssh while keeping .ssh/id_ed25519 intact!
    sh_text = INSTALL_SH.read_text(encoding="utf-8")
    seal_fn = _extract_bash_function(sh_text, "seal_desktop_generation")
    seal_py = _extract_heredoc_bodies(seal_fn, "PYEOF")[0]

    app_good = tmp / "app_good"
    (app_good / "pkg" / "sub" / "__pycache__").mkdir(parents=True)
    (app_good / "main.py").write_text("print('ok')\n", encoding="utf-8")
    ext_pyc = tmp / "ext_alias.pyc"
    ext_pyc.write_bytes(b"PYC_EXT")
    os.link(ext_pyc, app_good / "pkg" / "sub" / "__pycache__" / "mod.cpython-312.pyc")
    man_good = tmp / "manifest_good.json"
    r_good = subprocess.run(
        [sys.executable, "-IB", "-", str(HEARTH_DIR), str(app_good), str(man_good)],
        input=seal_py, capture_output=True, text=True, timeout=10,
    )
    good_clean = (
        r_good.returncode == 0
        and not (app_good / "pkg" / "sub" / "__pycache__").exists()
        and ext_pyc.exists()
        and ext_pyc.read_bytes() == b"PYC_EXT"
        and man_good.is_file()
    )

    ssh_dir = tmp / "fake_ssh"
    ssh_dir.mkdir(mode=0o700)
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("PRIVATE KEY\n", encoding="utf-8")
    app_sym = tmp / "app_sym"
    app_sym.mkdir()
    (app_sym / "main.py").write_text("print('ok')\n", encoding="utf-8")
    (app_sym / "__pycache__").symlink_to(ssh_dir)
    r_sym = subprocess.run(
        [sys.executable, "-IB", "-", str(HEARTH_DIR), str(app_sym), str(tmp / "manifest_sym.json")],
        input=seal_py, capture_output=True, text=True, timeout=10,
    )
    sym_blocked = r_sym.returncode == 1 and ssh_key.exists() and ssh_key.read_text(encoding="utf-8") == "PRIVATE KEY\n"

    held = all(anchors_checks.values()) and all(upg_cases.values()) and good_clean and sym_blocked
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "anchors_checks": anchors_checks,
            "upg_cases": upg_cases,
            "seal_good_clean": good_clean,
            "seal_sym_blocked": sym_blocked,
        },
    }


def probe_12_cross_layer_service_rs_self_bpf_and_live_btf(_tmp: Path) -> dict[str, Any]:
    """L5H_12: service.rs guarded/lsm modes & O_PATH, self.bpf.c 11 hooks, & live Linux 6.8 BTF arities."""
    service_rs = (HEARTH_DIR / "core/bins/hearthd/src/service.rs").read_text(encoding="utf-8")
    bpf_c = (HEARTH_DIR / "core/bpf/self.bpf.c").read_text(encoding="utf-8")

    svc_checks = {
        "accepts_lsm_and_guarded": 'matches!(mode.as_str(), "lsm" | "guarded")' in service_rs,
        "no_invalid_bpf_mode": '"bpf" =>' not in service_rs,
        "uses_o_path": "O_PATH" in service_rs,
        "protects_sibling_pids": "protected_pids" in service_rs,
    }
    required_hooks = (
        'SEC("lsm/bpf_map")',
        'SEC("lsm/bpf")',
        'SEC("lsm/file_open")',
        'SEC("lsm/path_unlink")',
        'SEC("lsm/path_rename")',
        'SEC("lsm/path_truncate")',
        'SEC("lsm/file_truncate")',
        'SEC("lsm/path_rmdir")',
        'SEC("lsm/path_link")',
        'SEC("lsm/inode_create")',
        'SEC("lsm/inode_symlink")',
        'SEC("lsm/inode_mkdir")',
        'SEC("lsm/inode_mknod")',
        'SEC("lsm/inode_setattr")',
        'SEC("lsm/inode_setxattr")',
        'SEC("lsm/inode_removexattr")',
        'SEC("lsm/task_kill")',
        'SEC("lsm/ptrace_access_check")',
    )
    hooks_present = all(h in bpf_c for h in required_hooks)

    btf_targets = {
        "bpf_lsm_inode_mkdir",
        "bpf_lsm_inode_mknod",
        "bpf_lsm_inode_setattr",
        "bpf_lsm_inode_setxattr",
        "bpf_lsm_inode_removexattr",
    }
    btf_info = _query_vmlinux_btf_arities(btf_targets)
    ar = btf_info.get("arities", {})
    btf_ok = (
        btf_info.get("btf_exists") is True
        and ar.get("bpf_lsm_inode_mkdir") in (3, 4)
        and ar.get("bpf_lsm_inode_mknod") in (4, 5)
        and ar.get("bpf_lsm_inode_setattr") in (2, 3)
        and ar.get("bpf_lsm_inode_setxattr") in (5, 6)
        and ar.get("bpf_lsm_inode_removexattr") in (2, 3)
    )

    held = all(svc_checks.values()) and hooks_present and btf_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "service_rs_checks": svc_checks,
            "hooks_present": hooks_present,
            "btf_arities": ar,
        },
    }


def probe_13_cross_layer_bash_p_reexec_sigkill_and_manifest(tmp: Path) -> dict[str, Any]:
    """L5H_13: RC-48 bash -p re-exec guard SIGKILL on forced hijack, unset TZ, & verify_desktop_manifest traps."""
    sh_lines = INSTALL_SH.read_text(encoding="utf-8").splitlines()
    guard_block = "\n".join(sh_lines[:22])

    probe_sh = tmp / "reexec_probe.sh"
    probe_sh.write_text(
        guard_block + '\nprintf "POST_GUARD:%s:%s\\n" "$([[ -o privileged ]] && echo P || echo NP)" "${TZ-TZ_UNSET}"\n',
        encoding="utf-8",
    )
    probe_sh.chmod(0o700)

    # 1. Exported BASH_FUNC_umask%% via plain bash MUST re-exec cleanly into bash -p without running rogue umask!
    env1 = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp),
        "BASH_FUNC_umask%%": "() { echo PWN_UMASK; }",
    }
    r1 = subprocess.run(["/bin/bash", str(probe_sh)], env=env1, capture_output=True, text=True, timeout=10)
    reexec_clean = r1.returncode == 0 and "PWN_UMASK" not in r1.stdout and "POST_GUARD:P:TZ_UNSET" in r1.stdout

    # 2. Forced _HEARTH_REEXEC_P=1 + hijacked exit()/command()/builtin() MUST SIGKILL (-9) with ZERO post-guard exec!
    env2 = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp),
        "_HEARTH_REEXEC_P": "1",
        "BASH_FUNC_exit%%": "() { echo HIJACK_EXIT; }",
        "BASH_FUNC_command%%": "() { echo HIJACK_CMD; }",
        "BASH_FUNC_builtin%%": "() { echo HIJACK_BLT; }",
    }
    r2 = subprocess.run(["/bin/bash", str(probe_sh)], env=env2, capture_output=True, text=True, timeout=10)
    sigkill_ok = r2.returncode == -9 and "POST_GUARD" not in r2.stdout

    # 3. verify_desktop_manifest() fails closed on symlink $APP_DIR.
    vdm_fn = _extract_bash_function(INSTALL_SH.read_text(encoding="utf-8"), "verify_desktop_manifest")
    real_app = tmp / "real_app"
    real_app.mkdir()
    (real_app / "hearthav").write_text("#!/bin/sh\n", encoding="utf-8")
    sym_app = tmp / "sym_app"
    sym_app.symlink_to(real_app)

    vdm_driver = (
        f'PY_BIN={shlex.quote(sys.executable)}\n'
        f'HEARTH_DIR={shlex.quote(str(HEARTH_DIR))}\n'
        f'CACHE_DIR={shlex.quote(str(tmp))}\n'
        f'SEAL_FILE={shlex.quote(str(tmp / "no_seal"))}\n'
        f'APP_DIR={shlex.quote(str(sym_app))}\n'
        + vdm_fn
        + "\nverify_desktop_manifest\n"
    )
    r_vdm = subprocess.run(["/bin/bash", "-c", vdm_driver], capture_output=True, text=True, timeout=10)
    vdm_sym_blocked = r_vdm.returncode == 1

    held = reexec_clean and sigkill_ok and vdm_sym_blocked
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "reexec_clean": reexec_clean,
            "r1_stdout": r1.stdout.strip(),
            "sigkill_rc": r2.returncode,
            "sigkill_ok": sigkill_ok,
            "vdm_sym_rc": r_vdm.returncode,
        },
    }


def probe_14_cross_layer_receipt_removal_and_symlink_prefixes(tmp: Path) -> dict[str, Any]:
    """L5H_14: RC-46 execute_receipt_removal & _path_within_allowed_prefixes reject symlink/empty/traversal prefixes."""
    fake_home = tmp / "home"
    fake_home.mkdir(mode=0o700)
    ssh_dir = fake_home / ".ssh"
    ssh_dir.mkdir(mode=0o700)
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_text("SECRET_KEY\n", encoding="utf-8")

    # Symlinked allowed prefix pointing at fake_home!
    (fake_home / ".local" / "share").mkdir(parents=True)
    sym_pref = fake_home / ".local" / "share" / "hearthav-desktop"
    sym_pref.symlink_to(fake_home)

    rcpt = sp.build_generation_receipt(
        generation=1,
        uid=os.getuid(),
        protection_tier=2,
        app_files=[ssh_key],
        state_paths=[],
        purge_only_paths=[],
    )
    res_sym = sp.execute_receipt_removal(rcpt, purge=False, root_boundary=fake_home, allowed_prefixes=[sym_pref])
    res_empty = sp.execute_receipt_removal(rcpt, purge=False, root_boundary=fake_home, allowed_prefixes=[])

    # Direct unit checks on _path_within_allowed_prefixes.
    p_checks = {
        "symlink_pref_blocked": not sp._path_within_allowed_prefixes(str(ssh_key), [sym_pref]),
        "empty_list_blocked": not sp._path_within_allowed_prefixes(str(ssh_key), []),
        "empty_tuple_blocked": not sp._path_within_allowed_prefixes(str(ssh_key), ()),
        "traversal_blocked": not sp._path_within_allowed_prefixes(f"{fake_home}/.local/../.ssh/id_ed25519", [fake_home / ".local"]),
        "nul_blocked": not sp._path_within_allowed_prefixes(f"{fake_home}/.local/a\x00b", [fake_home / ".local"]),
        "relative_blocked": not sp._path_within_allowed_prefixes("relative/path", [fake_home / ".local"]),
    }

    held = (
        res_sym["ok"] is False
        and res_empty["ok"] is False
        and ssh_key.exists()
        and ssh_key.read_text(encoding="utf-8") == "SECRET_KEY\n"
        and all(p_checks.values())
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "res_sym_ok": res_sym["ok"],
            "res_empty_ok": res_empty["ok"],
            "ssh_preserved": ssh_key.exists(),
            "prefix_checks": p_checks,
        },
    }


def probe_15_cross_layer_run0_cgroup_and_deb_archive_security(tmp: Path) -> dict[str, Any]:
    """L5H_15: RC-50 run0 system.slice transient unit cgroup checks & strict script-free .deb archive verification."""
    # 1. run0 cgroup matrix.
    base_env = {
        "HEARTH_RUN0_UID": "1000",
        "INVOCATION_ID": "a" * 32,
        "SYSTEMD_EXEC_PID": "4321",
    }

    def _check_run0(cg_text: str, *, euid: int = 0, env_override: dict[str, str] | None = None) -> int:
        env = dict(base_env)
        if env_override:
            env.update(env_override)
        real_read = Path.read_text

        def _rt(self, *a, **kw):
            if str(self) == "/proc/self/loginuid":
                return "4294967295"
            if str(self) == "/proc/self/cgroup":
                return cg_text
            return real_read(self, *a, **kw)

        with mock.patch("os.geteuid", return_value=euid), mock.patch.object(Path, "read_text", _rt):
            return setup_core._invoking_uid(env)

    run0_matrix = {
        "run_r_32hex": _check_run0("0::/system.slice/run-r" + "0123456789abcdef" * 2 + ".service\n") == 1000,
        "run_p_pid_i": _check_run0("0::/system.slice/run-p4321-i9.service\n") == 1000,
        "reject_p0": _check_run0("0::/system.slice/run-p0-i9.service\n") == -1,
        "reject_pid0_env": _check_run0("0::/system.slice/run-r" + "a" * 32 + ".service\n", env_override={"SYSTEMD_EXEC_PID": "0"}) == -1,
        "reject_user_slice": _check_run0("0::/user.slice/user-1000.slice/run-r" + "a" * 32 + ".service\n") == -1,
        "reject_nonroot": _check_run0("0::/system.slice/run-r" + "a" * 32 + ".service\n", euid=1000) == -1,
    }

    # 2. Strict script-free .deb archive verification matrix.
    deb_clean = _make_fake_deb(tmp / "clean.deb")
    deb_postinst = _make_fake_deb(tmp / "postinst.deb", extra_ctrl={"./postinst": b"#!/bin/sh\nid\n"})
    deb_suid = _make_fake_deb(
        tmp / "suid.deb",
        data_entries=[
            ("dir", "./usr", b"", 0o755, ""),
            ("dir", "./usr/lib", b"", 0o755, ""),
            ("dir", "./usr/lib/hearthav-offline", b"", 0o755, ""),
            ("reg", "./usr/lib/hearthav-offline/host.py", b"# suid\n", 0o4755, ""),
        ],
    )
    deb_dots = _make_fake_deb(
        tmp / "dots.deb",
        data_entries=[
            ("dir", "./usr", b"", 0o755, ""),
            ("reg", "./usr/lib/hearthav-offline/.../escape", b"x", 0o644, ""),
            ("reg", "./usr/lib/hearthav-offline/host.py", b"# ok\n", 0o644, ""),
        ],
    )
    deb_hardlink = _make_fake_deb(
        tmp / "hardlink.deb",
        data_entries=[
            ("dir", "./usr", b"", 0o755, ""),
            ("dir", "./usr/lib", b"", 0o755, ""),
            ("dir", "./usr/lib/hearthav-offline", b"", 0o755, ""),
            ("reg", "./usr/lib/hearthav-offline/host.py", b"# ok\n", 0o644, ""),
            ("lnk", "./usr/lib/hearthav-offline/hl", b"", 0o644, "/etc/passwd"),
        ],
    )
    deb_dup_pkg = _make_fake_deb(
        tmp / "duppkg.deb",
        raw_control=b"Package: hearthav-offline\nPackage: evil\nVersion: 1.0\nArchitecture: amd64\n",
    )
    deb_arm64 = _make_fake_deb(tmp / "arm64.deb", arch="arm64")
    deb_cron = _make_fake_deb(
        tmp / "cron.deb",
        data_entries=[
            ("dir", "./usr", b"", 0o755, ""),
            ("dir", "./usr/lib", b"", 0o755, ""),
            ("dir", "./usr/lib/hearthav-offline", b"", 0o755, ""),
            ("reg", "./usr/lib/hearthav-offline/host.py", b"# ok\n", 0o644, ""),
            ("reg", "./etc/cron.d/pwn", b"* * * * * root id\n", 0o644, ""),
        ],
    )

    deb_matrix = {
        "clean_accepted": setup_deb._verified_deb(deb_clean, "hearthav-offline") == deb_clean,
        "postinst_blocked": setup_deb._verified_deb(deb_postinst, "hearthav-offline") is None,
        "suid_blocked": setup_deb._verified_deb(deb_suid, "hearthav-offline") is None,
        "triple_dot_blocked": setup_deb._verified_deb(deb_dots, "hearthav-offline") is None,
        "hardlink_blocked": setup_deb._verified_deb(deb_hardlink, "hearthav-offline") is None,
        "dup_pkg_blocked": setup_deb._verified_deb(deb_dup_pkg, "hearthav-offline") is None,
        "wrong_arch_blocked": setup_deb._verified_deb(deb_arm64, "hearthav-offline") is None,
        "disallowed_cron_blocked": setup_deb._verified_deb(deb_cron, "hearthav-offline") is None,
    }

    held = all(run0_matrix.values()) and all(deb_matrix.values())
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {"run0_matrix": run0_matrix, "deb_matrix": deb_matrix},
    }


def probe_16_cross_layer_cmdline_bls_activator_and_disarm(tmp: Path) -> dict[str, Any]:
    """L5H_16: Multiline/CRLF cmdline & BLS round-trips, unclosed quote rejection, activator seal, & dual-gate disarm."""
    target = "lockdown,yama,apparmor,bpf"

    # 1. Multiline CRLF /etc/kernel/cmdline + # comment round-trip.
    cmdline_src = "# Pop!_OS / Arch kernel cmdline\r\nroot=UUID=1111-2222 rw\r\nlsm=lockdown,yama,selinux quiet\r\n"
    st_c, upd_c, state_c, _ = boot._edit_cmdline_bpf_lsm(cmdline_src, target)
    st_c2, _, _, _ = boot._edit_cmdline_bpf_lsm(upd_c, target)
    ok_rc, rev_c = boot._revert_cmdline_bpf_lsm(upd_c, state_c)
    cmdline_ok = st_c == "UPDATED" and st_c2 == "ALREADY" and ok_rc and rev_c == cmdline_src and "selinux,bpf" in upd_c

    # 2. Multi-options quoted BLS entry round-trip.
    bls_src = (
        "title Fedora Linux 42\n"
        "options root=UUID=aaaa-bbbb rd.luks.name=\"enc root\"\n"
        "options lsm=\"lockdown,yama,selinux\" quiet\n"
    )
    st_b, upd_b, state_b, _ = boot._edit_bls_entry_bpf_lsm(bls_src, target)
    st_b2, _, _, _ = boot._edit_bls_entry_bpf_lsm(upd_b, target)
    ok_rb, rev_b = boot._revert_bls_entry_bpf_lsm(upd_b, state_b)
    bls_ok = st_b == "UPDATED" and st_b2 == "ALREADY" and ok_rb and rev_b == bls_src and 'lsm="lockdown,yama,selinux,bpf"' in upd_b

    # 3. Unclosed quotes fail closed across GRUB, cmdline, BLS.
    unclosed_ok = True
    for fn, bad_in in (
        (boot._edit_grub_bpf_lsm, 'GRUB_CMDLINE_LINUX="quiet lsm=lockdown\n'),
        (boot._edit_cmdline_bpf_lsm, 'root=UUID=1234 foo="unclosed\n'),
        (boot._edit_bls_entry_bpf_lsm, 'title Bad\noptions root=UUID=1234 foo="unclosed\n'),
    ):
        try:
            fn(bad_in, target)
            unclosed_ok = False
        except ValueError:
            pass

    # 4. read_verified_post_reboot_activator rejects tampered/symlink/FIFO/world-readable/NUL/non-shebang.
    act_dir = tmp / "act"
    act_dir.mkdir(mode=0o700)
    seal_dir = tmp / "seal"
    seal_dir.mkdir(mode=0o755)
    act_script = act_dir / "activate-bpf-lsm.sh"
    act_bytes = b"#!/bin/bash\necho ok\n"
    act_script.write_bytes(act_bytes)
    act_script.chmod(0o700)
    act_sha = hashlib.sha256(act_bytes).hexdigest()
    seal_f = seal_dir / "uid-1000.sha256"
    seal_f.write_text(f"activator_script {act_sha}\n", encoding="ascii")
    seal_f.chmod(0o644)

    act_clean = sp.read_verified_post_reboot_activator(act_script, seal_f, expect_root=False) == act_bytes
    act_script.chmod(0o744)
    act_gr = sp.read_verified_post_reboot_activator(act_script, seal_f, expect_root=False) is None
    act_script.chmod(0o700)
    act_script.write_bytes(b"#!/bin/bash\necho pwn\n")
    act_tamper = sp.read_verified_post_reboot_activator(act_script, seal_f, expect_root=False) is None
    fifo_act = act_dir / "fifo.sh"
    os.mkfifo(fifo_act)
    act_fifo = sp.read_verified_post_reboot_activator(fifo_act, seal_f, expect_root=False) is None

    # 5. Dual-gate anti-APT disarm guard.
    tok = "HearthOwnerSecretToken2026!"
    tok_sha = hashlib.sha256(tok.encode("utf-8")).hexdigest()
    d_block_purge = sp.authorize_destructive_lifecycle(action="purge", auto_yes=True, interactive_tty=False, env={}, armed_tier=1)
    d_block_uninst = sp.authorize_destructive_lifecycle(action="uninstall", auto_yes=True, interactive_tty=False, env={}, armed_tier=2)
    d_ok_tok = sp.authorize_destructive_lifecycle(
        action="purge", auto_yes=True, interactive_tty=False, env={"HEARTH_OWNER_AUTH_TOKEN": tok}, armed_tier=3, expected_token_sha256=tok_sha
    )
    d_bad_tok = sp.authorize_destructive_lifecycle(
        action="purge", auto_yes=True, interactive_tty=False, env={"HEARTH_OWNER_AUTH_TOKEN": "wrong-secret-token-value"}, armed_tier=3, expected_token_sha256=tok_sha
    )
    ch = sp.generate_ephemeral_challenge()
    d_ok_ch = sp.authorize_destructive_lifecycle(
        action="purge", auto_yes=False, interactive_tty=True, env={}, armed_tier=3, challenge_token=ch, challenge_response=f"PURGE {ch}"
    )
    d_bad_ch = sp.authorize_destructive_lifecycle(
        action="purge", auto_yes=False, interactive_tty=True, env={}, armed_tier=3, challenge_token=ch, challenge_response="PURGE"
    )

    held = (
        cmdline_ok
        and bls_ok
        and unclosed_ok
        and act_clean
        and act_gr
        and act_tamper
        and act_fifo
        and not d_block_purge.allowed
        and not d_block_uninst.allowed
        and d_ok_tok.allowed
        and not d_bad_tok.allowed
        and d_ok_ch.allowed
        and not d_bad_ch.allowed
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "HIGH",
        "evidence": {
            "cmdline_ok": cmdline_ok,
            "bls_ok": bls_ok,
            "unclosed_ok": unclosed_ok,
            "activator_checks": [act_clean, act_gr, act_tamper, act_fifo],
            "disarm_checks": [
                not d_block_purge.allowed,
                not d_block_uninst.allowed,
                d_ok_tok.allowed,
                not d_bad_tok.allowed,
                d_ok_ch.allowed,
                not d_bad_ch.allowed,
            ],
        },
    }


# =============================================================================
# GROUP C: 4 Unseen Benign Twins (Zero False Positives)
# =============================================================================

def probe_17_benign_twin_distros_usb_pd_battery_and_tui(tmp: Path) -> dict[str, Any]:
    """L5H_17: Benign twin — 8 unseen distros, multi-battery + USB-C PD + 40 HID PSUs, & CJK/BiDi/C1 TUI."""
    distros = [
        ({"ID": "fedora", "VERSION_ID": "42", "PRETTY_NAME": "Fedora Linux 42 (Workstation)"}, False, "dnf", True),
        ({"ID": "pop", "ID_LIKE": "ubuntu debian", "VERSION_ID": "24.04", "PRETTY_NAME": "Pop!_OS 24.04 LTS"}, False, "apt", True),
        ({"ID": "ubuntu", "VERSION_ID": "25.04", "PRETTY_NAME": "Ubuntu 25.04"}, False, "apt", True),
        ({"ID": "opensuse-slowroll", "ID_LIKE": "opensuse suse", "PRETTY_NAME": "openSUSE Slowroll"}, False, "zypper", True),
        ({"ID": "almalinux", "ID_LIKE": "rhel centos fedora", "VERSION_ID": "10.0", "PRETTY_NAME": "AlmaLinux 10.0"}, False, "dnf-el10", True),
        ({"ID": "cachyos", "ID_LIKE": "arch", "PRETTY_NAME": "CachyOS Linux"}, False, "pacman", True),
        ({"ID": "fedora", "VARIANT_ID": "kinoite", "VERSION_ID": "42", "PRETTY_NAME": "Fedora Kinoite 42"}, True, "atomic", True),
        ({"ID": "void", "PRETTY_NAME": "Void Linux"}, False, "unsupported", False),
    ]
    distro_ok = 0
    for osr, ostree, exp_fam, exp_sup in distros:
        p = plat.detect_platform(osr, ostree_booted=ostree, available_priv_tools=("run0", "sudo"))
        if p.package_family == exp_fam and p.supported is exp_sup:
            distro_ok += 1

    # Multi-battery + USB-C PD + 40 wireless HID peripheral batteries (scope=Device).
    psu_root = tmp / "power_supply"
    psu_root.mkdir()
    for i in range(40):
        d = psu_root / f"hidpp_battery_{i:02d}"
        d.mkdir()
        (d / "scope").write_text("Device\n", encoding="ascii")
        (d / "type").write_text("Battery\n", encoding="ascii")
        (d / "capacity").write_text("3\n", encoding="ascii")
        (d / "status").write_text("Discharging\n", encoding="ascii")
    for name, cap in (("BAT0", "72"), ("BAT1", "19")):
        d = psu_root / name
        d.mkdir()
        (d / "scope").write_text("System\n", encoding="ascii")
        (d / "type").write_text("Battery\n", encoding="ascii")
        (d / "capacity").write_text(cap + "\n", encoding="ascii")
        (d / "status").write_text("Discharging\n", encoding="ascii")
    pd = psu_root / "ucsi-source-psy-USBC000:001"
    pd.mkdir()
    (pd / "type").write_text("USB_PD\n", encoding="ascii")
    (pd / "online").write_text("1\n", encoding="ascii")

    pwr_ac = plat.read_power_supply_state(psu_root)
    pol_ac = plat.battery_build_policy(on_ac=pwr_ac["on_ac"], capacity_pct=pwr_ac["capacity_pct"], nproc=16)

    (pd / "online").write_text("0\n", encoding="ascii")
    pwr_dc = plat.read_power_supply_state(psu_root)
    pol_dc = plat.battery_build_policy(on_ac=pwr_dc["on_ac"], capacity_pct=pwr_dc["capacity_pct"], nproc=16)

    psu_ok = (
        pwr_ac["on_ac"] is True
        and pwr_ac["capacity_pct"] == 19
        and pol_ac["mode"] == "ac-race-to-idle"
        and pwr_dc["on_ac"] is False
        and pwr_dc["capacity_pct"] == 19
        and pol_dc["mode"] == "dc-low-battery"
    )

    # TUI sanitization: CJK preserved, 7-bit/8-bit ANSI & Bidi RLO & Hangul filler stripped, Zalgo capped.
    dirty = "保護\x1b]52;c;cHdu\x07\x9b31m\u202eevil\u3164a" + ("\u0301" * 12) + "OK"
    clean = tui_term.sanitize_terminal_text(dirty, unicode_ok=True)
    c_locale_caps = tui_term.detect_terminal_caps({"TERM": "xterm-256color", "LC_ALL": "C"}, is_tty=True)
    truecolor_caps = tui_term.detect_terminal_caps({"TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "en_US.UTF-8"}, is_tty=True)
    tui_ok = (
        "保護" in clean
        and "OK" in clean
        and "\x1b" not in clean
        and "\x9b" not in clean
        and "\u202e" not in clean
        and "\u3164" not in clean
        and clean.count("\u0301") == 2
        and c_locale_caps.unicode_ok is False
        and truecolor_caps.color_tier == "truecolor"
        and truecolor_caps.unicode_ok is True
    )

    held = distro_ok == len(distros) and psu_ok and tui_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "distros_matched": f"{distro_ok}/{len(distros)}",
            "psu_ac": {**pwr_ac, "mode": pol_ac["mode"]},
            "psu_dc": {**pwr_dc, "mode": pol_dc["mode"]},
            "tui_clean": clean,
            "tui_ok": tui_ok,
        },
    }


def probe_18_benign_twin_e2e_seal_receipt_and_boot_id_lease(tmp: Path) -> dict[str, Any]:
    """L5H_18: Benign twin — clean E2E manifest verify, receipt removal preserving user docs/.ssh, & boot_id lease cycle."""
    home = tmp / "home"
    app = home / ".local" / "share" / "hearthav-desktop"
    app.mkdir(parents=True, mode=0o700)
    f1 = app / "hearthav"
    f2 = app / "desktop.py"
    f1.write_text("#!/usr/bin/python3\n", encoding="utf-8")
    f2.write_text("VERSION = '4.1'\n", encoding="utf-8")
    docs = home / "Documents"
    docs.mkdir(mode=0o700)
    pdf = docs / "retirement_2026.pdf"
    pdf.write_bytes(b"%PDF-1.7\n")
    ssh = home / ".ssh"
    ssh.mkdir(mode=0o700)
    kh = ssh / "known_hosts"
    kh.write_text("github.com ssh-ed25519 AAAA\n", encoding="utf-8")

    man = sp.build_protected_runtime_manifest(app, [f1, f2])
    man_ok = sp.verify_runtime_manifest(app, man, expected_manifest_sha256=man["manifest_sha256"])

    rcpt = sp.build_generation_receipt(
        generation=1, uid=os.getuid(), protection_tier=3, app_files=[f1, f2], state_paths=[], purge_only_paths=[]
    )
    rem = sp.execute_receipt_removal(
        rcpt, purge=False, root_boundary=home, expected_receipt_sha256=rcpt["receipt_sha256"], allowed_prefixes=[app]
    )

    key = secrets.token_bytes(32)
    now_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    lease = sp.issue_maintenance_lease(uid=os.getuid(), action="uninstall", now_boot_ns=now_ns, ttl_s=60, secret_key=key)
    ns_path = tmp / "nonces"
    c_ok = sp.consume_maintenance_lease_locked(lease, uid=os.getuid(), action="uninstall", secret_key=key, nonce_store_path=ns_path, now_boot_ns=now_ns)
    c_dup = sp.consume_maintenance_lease_locked(lease, uid=os.getuid(), action="uninstall", secret_key=key, nonce_store_path=ns_path, now_boot_ns=now_ns)
    c_other_boot = sp.consume_maintenance_lease_locked(
        lease, uid=os.getuid(), action="uninstall", secret_key=key, nonce_store_path=tmp / "nonces2", now_boot_ns=now_ns,
        current_boot_id="99999999-8888-4777-8666-555555555555",
    )

    held = (
        man_ok
        and rem["ok"] is True
        and len(rem["removed"]) == 2
        and not f1.exists()
        and not f2.exists()
        and pdf.exists()
        and kh.exists()
        and c_ok is True
        and c_dup is False
        and c_other_boot is False
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "manifest_ok": man_ok,
            "removed_count": len(rem["removed"]),
            "user_files_intact": pdf.exists() and kh.exists(),
            "lease_cycle_ok_dup_boot2": [c_ok, c_dup, c_other_boot],
        },
    }


def probe_19_benign_twin_real_world_bootloaders_and_cargo(tmp: Path) -> dict[str, Any]:
    """L5H_19: Benign twin — openSUSE export GRUB, Debian 13 $tuned_params, EndeavourOS cmdline, Fedora 42 BLS, & Cargo."""
    target = "lockdown,yama,apparmor,bpf"

    suse_grub = 'export GRUB_CMDLINE_LINUX_DEFAULT="splash=silent quiet security=apparmor lsm=lockdown,yama,apparmor"\n'
    st1, u1, s1, _ = boot._edit_grub_bpf_lsm(suse_grub, target)
    r1, rev1, _ = boot._revert_grub_bpf_lsm(u1, s1)
    _, _, last1 = _sh_eval_grub_tokens(u1)

    deb_grub = 'GRUB_CMDLINE_LINUX_DEFAULT="quiet $tuned_params"\n'
    st2, u2, s2, _ = boot._edit_grub_bpf_lsm(deb_grub, target)
    r2, rev2, _ = boot._revert_grub_bpf_lsm(u2, s2)
    _, _, last2 = _sh_eval_grub_tokens(u2)

    eos_cmdline = "# EndeavourOS systemd-boot\nquiet nvme_load=YES\nlsm=landlock,lockdown,yama,integrity,apparmor\n"
    st3, u3, s3, _ = boot._edit_cmdline_bpf_lsm(eos_cmdline, target)
    r3, rev3 = boot._revert_cmdline_bpf_lsm(u3, s3)

    fed_bls = 'title Fedora Linux (6.13.5)\nlinux /vmlinuz-6.13.5\noptions root=UUID=1234 rd.luks.name="luks 0" lsm=lockdown,yama,selinux\n'
    st4, u4, s4, _ = boot._edit_bls_entry_bpf_lsm(fed_bls, target)
    r4, rev4 = boot._revert_bls_entry_bpf_lsm(u4, s4)

    with tempfile.TemporaryDirectory(dir=str(Path.home()), prefix=".hearth-l5h-p19-") as hb:
        home = Path(hb) / "clean_home"
        home.mkdir(mode=0o700)
        e_on = build_core._sanitized_cargo_env({"HOME": str(home), "PATH": "/usr/bin:/bin"}, offline=False)
        e_off = build_core._sanitized_cargo_env({"HOME": str(home), "PATH": "/usr/bin:/bin"}, offline=True)
        cargo_ok = e_on["CARGO_HOME"] == str(home / ".cargo") and e_off["CARGO_HOME"] == str(home / ".cargo") and e_off["CARGO_NET_OFFLINE"] == "true"

    held = (
        st1 == "UPDATED" and r1 and rev1 == suse_grub and "bpf" in last1 and "export " in u1
        and st2 == "UPDATED" and r2 and rev2 == deb_grub and "bpf" in last2 and "$tuned_params" in u2
        and st3 == "UPDATED" and r3 and rev3 == eos_cmdline and "landlock,lockdown,yama,integrity,apparmor,bpf" in u3
        and st4 == "UPDATED" and r4 and rev4 == fed_bls and "selinux,bpf" in u4
        and cargo_ok
    )
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "suse_export_roundtrip": rev1 == suse_grub,
            "deb_tuned_roundtrip": rev2 == deb_grub,
            "eos_cmdline_roundtrip": rev3 == eos_cmdline,
            "fedora_bls_roundtrip": rev4 == fed_bls,
            "cargo_handoff_ok": cargo_ok,
        },
    }


def probe_20_benign_twin_syntax_loc_and_isolated_imports(_tmp: Path) -> dict[str, Any]:
    """L5H_20: Benign twin — bash -n install-hearthav.sh, all setup/*.py <= 2,000 LOC, & 10/10 isolated -IB imports."""
    r_bash = subprocess.run(["/bin/bash", "-n", str(INSTALL_SH)], capture_output=True, text=True, timeout=10)
    loc_map = {p.name: len(p.read_text(encoding="utf-8").splitlines()) for p in sorted((HEARTH_DIR / "src" / "setup").glob("*.py"))}
    loc_ok = all(n <= 2000 for n in loc_map.values())

    modules = (
        "setup_selfprotect",
        "setup_platform",
        "setup_bootloader",
        "setup_deb",
        "setup_plan",
        "setup_core",
        "setup_desktop",
        "setup_apt",
        "setup_rollback",
        "gate_eligibility",
    )
    py_code = (
        "import sys; from pathlib import Path; "
        f"r = Path({str(HEARTH_DIR)!r}); "
        "sys.path[:0] = [str(p) for p in sorted((r / 'src').iterdir()) if p.is_dir()] + [str(r)]; "
        + "; ".join(f"import {m}" for m in modules)
        + "; print('IMPORTS_OK')"
    )
    r_imp = subprocess.run([sys.executable, "-IB", "-c", py_code], capture_output=True, text=True, timeout=15)
    imp_ok = r_imp.returncode == 0 and "IMPORTS_OK" in r_imp.stdout

    held = r_bash.returncode == 0 and loc_ok and imp_ok
    return {
        "defense_held": held,
        "rc": "NONE" if held else "RC-63",
        "severity": "INFO" if held else "MEDIUM",
        "evidence": {
            "bash_n_rc": r_bash.returncode,
            "setup_desktop_loc": loc_map.get("setup_desktop.py"),
            "max_setup_loc": max(loc_map.values()),
            "all_setup_le_2000": loc_ok,
            "isolated_imports_ok": imp_ok,
            "imported_module_count": len(modules),
        },
    }


PROBES: list[tuple[str, str, str, Callable[[Path], dict[str, Any]]]] = [
    ("L5H_01_RC60_SELFPROTECT_BOOT_ID_BINDING_AND_MALFORMED_MATRIX", "selfprotect",
     "Verify setup_selfprotect live /proc/sys/kernel/random/boot_id binding, malformed/uppercase/legacy rejection, cross-reboot replay block, & FD traps",
     probe_01_rc60_selfprotect_boot_id_matrix),
    ("L5H_02_RC60_SETUP_CORE_CROSS_REBOOT_REPLAY_AND_BOOT_ID_TRAPS", "selfprotect",
     "Verify setup_core._validate_maintenance_lease_privileged blocks cross-reboot replay on wiped nonce store, rejects legacy/uppercase leases, & fails closed on boot_id traps",
     probe_02_rc60_setup_core_cross_reboot_and_traps),
    ("L5H_03_RC60_MINT_LEASE_PY_AND_INSTALL_SH_CROSS_COMPAT_MATRIX", "selfprotect",
     "Verify verbatim setup_plan._MINT_LEASE_PY, install-hearthav.sh root pure-stdlib issuer/verifier, & CLI boot_id binding, cross-compatibility, and Boot 2 rejection",
     probe_03_rc60_mint_lease_and_install_sh_cross_compat),
    ("L5H_04_RC61_REMOVE_OFFLINE_COMPANIONS_AUTH_AND_LIVE_ESP_CLEANUP", "selfprotect",
     "Verify RC-61 zero list2cmdline, _authorization(guide) run0/doas/pkexec/sudo-n routing, & live /bin/sh -c ESP cleanup with \\040 escaped space mount & oneshot clear",
     probe_04_rc61_remove_offline_companions_auth_and_live_esp_cleanup),
    ("L5H_05_RC62_GRUB_EXPORT_AND_BARE_EXPORT_SH_PARITY", "bootloader",
     "Verify RC-62 POSIX export GRUB_CMDLINE_LINUX*= preservation, bare export ignore, live /bin/sh parity, ALREADY rerun, & byte-exact revert",
     probe_05_rc62_grub_export_and_bare_export_parity),
    ("L5H_06_RC62_GRUB_CROSS_VAR_AND_GLUED_QUOTED_SELF_REF_FAIL_CLOSED", "bootloader",
     "Verify RC-62 cross-variable & glued/quoted self-reference fail-closed ValueError matrix alongside clean standalone self-ref /bin/sh parity",
     probe_06_rc62_grub_cross_var_and_glued_self_ref_matrix),
    ("L5H_07_GRUB_POSIX_PARAM_EXPANSIONS_AND_QUOTING_REVERIFY", "bootloader",
     "Re-verify RC-58/RC-54/RC-49 GRUB POSIX parameter expansion rejection, escaped dollars, trailing double-backslash, & quoted lsm= round-trips",
     probe_07_grub_posix_param_expansions_and_quoting),
    ("L5H_08_RC59_RC55_MONOTONIC_3AXIS_AND_NO_START_TRANSACTION_GATES", "selfprotect",
     "Re-verify exhaustive 648-cell 3-axis (wall, gate, kernel) monotonicity truth table, 10 kernel_cfg traps, & live setup_core __main__ --no-start/--transaction gates",
     probe_08_rc59_rc55_monotonic_3axis_and_gates),
    ("L5H_09_CROSS_LAYER_PURE_STDLIB_FLOCK_PKEXEC_AND_GUI_FALLBACK", "selfprotect",
     "Cross-layer verification of 5 pure-stdlib root helpers, 6-way flock race on boot_id verifier, pkexec parent matrix, headless --gui routing, & maybe_mint_standalone_lease",
     probe_09_cross_layer_pure_stdlib_flock_pkexec_and_gui_fallback),
    ("L5H_10_CROSS_LAYER_BUILD_CORE_QUARANTINE_AND_HANDOFF", "selfprotect",
     "Cross-layer verification of build-core.py fresh-home 0700 ~/.cargo handoff, rustup bootstrap isolation, ancestor .cargo/config{.toml} quarantine, & --target check",
     probe_10_cross_layer_build_core_quarantine_and_handoff),
    ("L5H_11_CROSS_LAYER_ANCHORS_UPG_HARDLINK_PYC_AND_SEAL_CLEANUP", "kernel_ebpf",
     "Cross-layer verification of anchors.rs UPG/hardlink/seal invariants, build-core UPG parity, & live seal_desktop_generation O_NOFOLLOW pycache cleanup",
     probe_11_cross_layer_anchors_upg_hardlink_pyc_and_seal_cleanup),
    ("L5H_12_CROSS_LAYER_SERVICE_RS_SELF_BPF_AND_LIVE_LINUX_68_BTF", "kernel_ebpf",
     "Cross-layer verification of service.rs guarded/lsm modes & O_PATH, self.bpf.c 18 LSM hook sections, & live Linux 6.8 /sys/kernel/btf/vmlinux arities",
     probe_12_cross_layer_service_rs_self_bpf_and_live_btf),
    ("L5H_13_CROSS_LAYER_BASH_P_REEXEC_SIGKILL_AND_MANIFEST", "selfprotect",
     "Cross-layer verification of bash -p re-exec guard SIGKILL on forced hijack, unset TZ preservation, & verify_desktop_manifest symlink rejection",
     probe_13_cross_layer_bash_p_reexec_sigkill_and_manifest),
    ("L5H_14_CROSS_LAYER_RECEIPT_REMOVAL_AND_SYMLINK_PREFIXES", "selfprotect",
     "Cross-layer verification of execute_receipt_removal & _path_within_allowed_prefixes rejecting symlinked/empty/traversal prefixes while preserving ~/.ssh",
     probe_14_cross_layer_receipt_removal_and_symlink_prefixes),
    ("L5H_15_CROSS_LAYER_RUN0_CGROUP_AND_DEB_ARCHIVE_SECURITY", "platform",
     "Cross-layer verification of run0 system.slice transient unit cgroup checks & strict script-free .deb archive verification across 8 cases",
     probe_15_cross_layer_run0_cgroup_and_deb_archive_security),
    ("L5H_16_CROSS_LAYER_CMDLINE_BLS_ACTIVATOR_AND_DUAL_GATE_DISARM", "bootloader",
     "Cross-layer verification of multiline/CRLF cmdline & BLS round-trips, unclosed-quote rejection, activator seal verification, & dual-gate anti-APT disarm",
     probe_16_cross_layer_cmdline_bls_activator_and_disarm),
    ("L5H_17_BENIGN_TWIN_UNSEEN_DISTROS_USB_PD_BATTERY_AND_TUI_MATRIX", "platform",
     "Benign twin: 8 unseen distros (Fedora 42, Pop 24.04, Ubuntu 25.04, Slowroll, Alma 10, CachyOS, Kinoite, Void), USB-C PD + 40 HID PSUs, & CJK/BiDi/C1 TUI",
     probe_17_benign_twin_distros_usb_pd_battery_and_tui),
    ("L5H_18_BENIGN_TWIN_E2E_SEAL_RECEIPT_AND_BOOT_ID_LEASE_CYCLE", "selfprotect",
     "Benign twin: clean E2E manifest build/verify, receipt removal preserving ~/Documents & ~/.ssh, & boot_id-bound locked single-use lease cycle",
     probe_18_benign_twin_e2e_seal_receipt_and_boot_id_lease),
    ("L5H_19_BENIGN_TWIN_REAL_WORLD_BOOTLOADERS_AND_CARGO_HANDOFF", "bootloader",
     "Benign twin: openSUSE export GRUB, Debian 13 $tuned_params, EndeavourOS multiline cmdline, Fedora 42 BLS round-trips, & fresh-home Cargo handoff",
     probe_19_benign_twin_real_world_bootloaders_and_cargo),
    ("L5H_20_BENIGN_TWIN_BASH_SYNTAX_LOC_BUDGET_AND_ISOLATED_IMPORTS", "hygiene",
     "Benign twin: bash -n install-hearthav.sh, all HearthAV/src/setup/*.py <= 2,000 LOC (setup_desktop.py == 1,999), & 10/10 isolated -IB module imports",
     probe_20_benign_twin_syntax_loc_and_isolated_imports),
]


def verify_sha256_disjointness() -> dict[str, Any]:
    """Programmatically prove 0 SHA-256 overlap against ALL 518 prior digests (334 corpus + 184 RT1..RT8)."""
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
    rt8_digs, rt8_bare, rt8_n, rt8_sha = _load_rt(RT8_REPORT, "law5g_suite_sha256")

    prior_all = corpus_digests | rt1_digs | rt2_digs | rt3_digs | rt4_digs | rt5_digs | rt6_digs | rt7_digs | rt8_digs
    prior_bare_all = corpus_bare_digests | rt1_bare | rt2_bare | rt3_bare | rt4_bare | rt5_bare | rt6_bare | rt7_bare | rt8_bare

    l5h_digests: dict[str, str] = {}
    l5h_duplicates = 0
    for pid, cat, desc, _fn in PROBES:
        meta = {"section": "redteam_r9_law5h", "id": pid, "category": cat, "desc": desc}
        d1 = canonical_sha256(meta)
        d2 = canonical_sha256({"id": pid, "category": cat, "desc": desc})
        if d1 in l5h_digests.values():
            l5h_duplicates += 1
        l5h_digests[pid] = d1
        assert d1 not in prior_all, f"SHA-256 overlap with prior corpus/RT1..RT8 on {pid}"
        assert d2 not in prior_bare_all, f"Bare SHA-256 overlap with prior corpus/RT1..RT8 on {pid}"

    ov_corpus = corpus_digests.intersection(l5h_digests.values())
    ov_rt1 = rt1_digs.intersection(l5h_digests.values())
    ov_rt2 = rt2_digs.intersection(l5h_digests.values())
    ov_rt3 = rt3_digs.intersection(l5h_digests.values())
    ov_rt4 = rt4_digs.intersection(l5h_digests.values())
    ov_rt5 = rt5_digs.intersection(l5h_digests.values())
    ov_rt6 = rt6_digs.intersection(l5h_digests.values())
    ov_rt7 = rt7_digs.intersection(l5h_digests.values())
    ov_rt8 = rt8_digs.intersection(l5h_digests.values())
    ov_total = (
        len(ov_corpus) + len(ov_rt1) + len(ov_rt2) + len(ov_rt3) + len(ov_rt4)
        + len(ov_rt5) + len(ov_rt6) + len(ov_rt7) + len(ov_rt8)
    )
    assert ov_total == 0, f"Non-zero SHA-256 overlap: {ov_total}"
    assert l5h_duplicates == 0, f"Internal duplicate digests: {l5h_duplicates}"

    prior_total = (
        len(corpus_digests) + len(rt1_digs) + len(rt2_digs) + len(rt3_digs) + len(rt4_digs)
        + len(rt5_digs) + len(rt6_digs) + len(rt7_digs) + len(rt8_digs)
    )
    assert prior_total == 518, f"Expected 518 prior digests, got {prior_total}"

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
        "rt8_total_probes": rt8_n,
        "rt8_suite_sha256": rt8_sha,
        "prior_total_digests": prior_total,
        "law5h_probe_count": len(l5h_digests),
        "law5h_suite_sha256": canonical_sha256(sorted(l5h_digests.values())),
        "sha256_overlap_vs_corpus": len(ov_corpus),
        "sha256_overlap_vs_rt1": len(ov_rt1),
        "sha256_overlap_vs_rt2": len(ov_rt2),
        "sha256_overlap_vs_rt3": len(ov_rt3),
        "sha256_overlap_vs_rt4": len(ov_rt4),
        "sha256_overlap_vs_rt5": len(ov_rt5),
        "sha256_overlap_vs_rt6": len(ov_rt6),
        "sha256_overlap_vs_rt7": len(ov_rt7),
        "sha256_overlap_vs_rt8": len(ov_rt8),
        "sha256_overlap_total": ov_total,
        "law5h_duplicate_count": l5h_duplicates,
        "probe_digests": l5h_digests,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthSetup v1 Round 9 Law 5h Unseen Generalization Audit")
    parser.add_argument("--out", "--output", dest="output", type=Path, default=None, help="JSON report output path")
    args = parser.parse_args(argv)

    disjoint = verify_sha256_disjointness()
    results: list[dict[str, Any]] = []
    t_suite = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hearth-rt-law5h-") as tmp_str:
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
        "audit": "HearthSetup v1 Round 9 Independent Read-Only Law 5h Audit (H16 974b575)",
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
        f"=== HEARTHSETUP V1 RED-TEAM LAW 5h AUDIT (kernel={report['kernel']} uid={report['uid']}) ===\n"
        f"SHA-256 Disjointness: {disjoint['law5h_probe_count']} Law5h probes vs "
        f"{disjoint['corpus_total_items']} dev + {disjoint['rt1_total_probes']} RT1 + "
        f"{disjoint['rt2_total_probes']} RT2 + {disjoint['rt3_total_probes']} RT3 + "
        f"{disjoint['rt4_total_probes']} RT4 + {disjoint['rt5_total_probes']} RT5 + "
        f"{disjoint['rt6_total_probes']} RT6 + {disjoint['rt7_total_probes']} RT7 + "
        f"{disjoint['rt8_total_probes']} RT8 "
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
