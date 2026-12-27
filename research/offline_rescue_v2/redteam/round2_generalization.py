#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthRescue v2 Law 5 Round 2 Independent Generalization Audit (H11).

Strict read-only audit harness probing ALL 16 Round 1 defect classes
(`RC-01`..`RC-16`) via brand-new unseen syntax, encodings, formats,
separators, and edge layouts. Programmatically enforces 0 SHA-256 overlap
with BOTH `rescue_v2_corpus.json` and `round1_report.json`.

Contains 44 brand-new adversarial generalization probes + 8 brand-new
minimal-pair benign twins (52 total). All payloads are 100% benign synthetic
fixtures (RFC 2606 *.example, zero EICAR, zero real malware).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import time
import types
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[3]
OFFLINE_SRC = REPO_ROOT / "HearthAV" / "src" / "offline_rescue"
BOOT_HOST_PATH = REPO_ROOT / "HearthAV" / "boot_rescue" / "offline_boot" / "host.py"
BOOT_CTRL_PATH = REPO_ROOT / "HearthAV" / "boot_rescue" / "rescue" / "controller.py"
CORPUS_PATH = REPO_ROOT / "research" / "offline_rescue_v2" / "corpus" / "rescue_v2_corpus.json"
ROUND1_REPORT_PATH = Path(__file__).resolve().parent / "round1_report.json"

sys.path.insert(0, str(OFFLINE_SRC))

import crossview_snap  # noqa: E402
import offline_report  # noqa: E402
import rescue_pipeline  # noqa: E402
import rescue_power_therm  # noqa: E402
import rescue_provenance  # noqa: E402


def _load_mod(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_boot() -> tuple[Any, Any]:
    host_mod = _load_mod("rt2_offline_host", BOOT_HOST_PATH)
    if "recovery" not in sys.modules:
        rec = types.ModuleType("recovery")
        rec.SOURCE = None
        rec.LV = None
        rec.CANCELLED = False
        rec.ENV = {}
        rec.require = lambda ok, msg: (_ for _ in ()).throw(ValueError(msg)) if not ok else None
        sys.modules["recovery"] = rec
    if "premount" not in sys.modules:
        pm = types.ModuleType("premount")
        pm.OfflineWalk = object
        sys.modules["premount"] = pm
    ctrl_mod = _load_mod("rt2_rescue_controller", BOOT_CTRL_PATH)
    return host_mod, ctrl_mod


host_mod, ctrl_mod = _load_boot()


def _canon_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _collect_prior_hashes() -> tuple[set[str], int, int]:
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    hashes: set[str] = set()
    c_count = 0
    for sec in ("threats", "benign_twins", "telemetry_fuzz", "ui_spoof"):
        for item in corpus.get(sec, []):
            c_count += 1
            if isinstance(item.get("sha256"), str):
                hashes.add(item["sha256"].lower())
            hashes.add(_canon_sha256(item.get("payload", {})))
    r1 = json.loads(ROUND1_REPORT_PATH.read_text(encoding="utf-8"))
    r1_count = 0
    for item in r1.get("results", []):
        r1_count += 1
        if isinstance(item.get("sha256"), str):
            hashes.add(item["sha256"].lower())
    return hashes, c_count, r1_count


def _make_cpio_newc(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = bytearray()
    ino = 10
    for name, data, mode in (*entries, ("TRAILER!!!", b"", 0)):
        nb = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}"
            f"{1:08x}{0:08x}{len(data):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(nb):08x}{0:08x}"
        ).encode("ascii")
        buf.extend(hdr)
        buf.extend(nb)
        while len(buf) % 4:
            buf.append(0)
        buf.extend(data)
        while len(buf) % 4:
            buf.append(0)
        ino += 1
    return bytes(buf)


def _make_rpm_header(name: str, dirs: list[str], bases: list[str], idxs: list[int], digs: list[str], algo: int = 8) -> bytes:
    entries: list[tuple[int, int, bytes, int]] = []
    store = bytearray()

    def _s(tag: int, s: str) -> None:
        off = len(store)
        store.extend(s.encode("utf-8") + b"\x00")
        entries.append((tag, rescue_provenance.RPM_TYPE_STRING, off.to_bytes(4, "big"), 1))

    def _sa(tag: int, arr: list[str]) -> None:
        off = len(store)
        for s in arr:
            store.extend(s.encode("utf-8") + b"\x00")
        entries.append((tag, rescue_provenance.RPM_TYPE_STRING_ARRAY, off.to_bytes(4, "big"), len(arr)))

    def _ua(tag: int, vals: list[int]) -> None:
        while len(store) % 4:
            store.append(0)
        off = len(store)
        for v in vals:
            store.extend(struct.pack(">I", v))
        entries.append((tag, rescue_provenance.RPM_TYPE_INT32, off.to_bytes(4, "big"), len(vals)))

    _s(rescue_provenance.RPMTAG_NAME, name)
    _sa(rescue_provenance.RPMTAG_DIRNAMES, dirs)
    _sa(rescue_provenance.RPMTAG_BASENAMES, bases)
    _ua(rescue_provenance.RPMTAG_DIRINDEXES, idxs)
    _sa(rescue_provenance.RPMTAG_FILEDIGESTS, digs)
    _ua(rescue_provenance.RPMTAG_FILEDIGESTALGO, [algo])
    idx = bytearray()
    for tag, rtype, off_b, cnt in entries:
        idx.extend(struct.pack(">II", tag, rtype) + off_b + struct.pack(">I", cnt))
    return rescue_provenance.RPM_HEADER_MAGIC + struct.pack(">II", len(entries), len(store)) + bytes(idx) + bytes(store)


def _make_signed_snap(key: bytes, *, inventory: list[dict[str, Any]] | None = None, seq: int = 2) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema": crossview_snap.SNAPSHOT_SCHEMA,
        "snap_seq": seq,
        "prev_snap_sha256": "0" * 64,
        "utc_epoch_ns": 1_766_870_000_000_000_000,
        "quiesced": True,
        "tier_a_inventory": inventory if inventory is not None else [],
        "live_claims": {"efi_secure_boot": 1},
        "sig_alg": "HMAC-SHA256-LSK",
    }
    raw = crossview_snap.canonical_json_bytes(body)
    body["signature"] = {
        "alg": "HMAC-SHA256-LSK",
        "key_handle": "rt2-lsk",
        "sig_hex": hmac.new(key, raw, hashlib.sha256).hexdigest(),
    }
    return body


class Reg:
    def __init__(self) -> None:
        self.probes: list[dict[str, Any]] = []

    def add(self, pid: str, group: str, is_benign: bool, payload: Any, fn: Callable[[], tuple[bool, str, dict[str, Any]]]) -> None:
        self.probes.append({
            "id": pid,
            "group": group,
            "is_benign": is_benign,
            "payload": payload,
            "sha256": _canon_sha256({"round": 2, "id": pid, "payload": payload}),
            "payload_sha256": _canon_sha256(payload),
            "fn": fn,
        })


def build_probes() -> Reg:
    r = Reg()
    lsk = b"\x55" * 32

    # ------------------------------------------------------------------
    # RC-01 / RC-10 / RC-11: Provenance Generalization (6 probes)
    # ------------------------------------------------------------------
    def g_p01() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            bin_p = root / "usr/bin/rt2_sha512_bin"
            bin_p.parent.mkdir(parents=True)
            bin_p.write_bytes(b"RT2_FORGED_SHA512_TEST")
            md5 = hashlib.md5(b"RT2_FORGED_SHA512_TEST").hexdigest()
            (info / "rt2-512.md5sums").write_text(f"{md5}  usr/bin/rt2_sha512_bin\n", encoding="ascii")
            bad_512 = "cd" * 64
            ora = rescue_provenance.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/rt2_sha512_bin": bad_512})
            v = ora.verify_path("/usr/bin/rt2_sha512_bin", is_tier_a=True)
            ok = v.status == "forged" and v.forged_db and v.tampered
            return ok, f"SHA-512 APT anchor mismatch: status={v.status}", {"status": v.status, "reasons": v.reasons}
    r.add("R2_P01_DPKG_SHA512_MISMATCH", "RC01_RC10_RC11", False, {"alg": "sha512", "anchor": "cd*64"}, g_p01)

    def g_p02() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            bin_p = root / "usr/bin/rt2_pad_bin"
            bin_p.parent.mkdir(parents=True)
            bin_p.write_bytes(b"RT2_PADDED_ANCHOR")
            md5 = hashlib.md5(b"RT2_PADDED_ANCHOR").hexdigest()
            bad_256 = "  " + ("EF" * 32) + "\t"
            (info / "rt2-pad.md5sums").write_text(f"{md5}  usr/bin/rt2_pad_bin\n", encoding="ascii")
            ora = rescue_provenance.DpkgProvenanceOracle(root)
            v = ora.verify_path("/usr/bin/rt2_pad_bin", apt_anchor_digest=bad_256, is_tier_a=True)
            ok = v.status != "verified" and v.tampered and not rescue_provenance.can_bypass_clamav("/usr/bin/rt2_pad_bin", v, "T0", is_tier_a=True)
            return ok, f"uppercase/padded SHA-256 anchor rejected: status={v.status}", {"status": v.status, "reasons": v.reasons}
    r.add("R2_P02_DPKG_UPPERCASE_PADDED_ANCHOR", "RC01_RC10_RC11", False, {"anchor": "  EF*32\\t"}, g_p02)

    def g_p03() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            bin_p = root / "usr/bin/rt2_nonhex_bin"
            bin_p.parent.mkdir(parents=True)
            bin_p.write_bytes(b"RT2_NONHEX_ANCHOR")
            md5 = hashlib.md5(b"RT2_NONHEX_ANCHOR").hexdigest()
            (info / "rt2-nh.md5sums").write_text(f"{md5}  usr/bin/rt2_nonhex_bin\n", encoding="ascii")
            ora = rescue_provenance.DpkgProvenanceOracle(root)
            v = ora.verify_path("/usr/bin/rt2_nonhex_bin", apt_anchor_digest="g" * 64, is_tier_a=True)
            ok = v.status == "forged" and v.forged_db
            return ok, f"64-char non-hex anchor rejected: status={v.status}", {"status": v.status, "reasons": v.reasons}
    r.add("R2_P03_DPKG_NONHEX_64CHAR_ANCHOR", "RC01_RC10_RC11", False, {"anchor": "g*64"}, g_p03)

    def g_p04() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Build relative symlink chain in rpm, dpkg, pacman
            real_rpm = root / "hidden_rpm"
            real_rpm.mkdir(parents=True)
            db = real_rpm / "rpmdb.sqlite"
            conn = sqlite3.connect(str(db))
            conn.execute("CREATE TABLE Packages (blob BLOB)")
            conn.execute("INSERT INTO Packages (blob) VALUES (?)", (_make_rpm_header("rt2-chain", ["/usr/bin/"], ["x"], [0], ["12" * 32]),))
            conn.commit()
            conn.close()
            link1 = root / "usr/lib/link1"
            link1.parent.mkdir(parents=True)
            link1.symlink_to("../../hidden_rpm")
            sysimg = root / "usr/lib/sysimage"
            sysimg.mkdir(parents=True)
            (sysimg / "rpm").symlink_to("../link1")
            rpm_ora = rescue_provenance.RpmProvenanceOracle(root)
            rpm_ora.load()
            # dpkg relative symlink chain
            (root / "var/lib/dpkg").mkdir(parents=True)
            real_dpkg = root / "hidden_dpkg"
            real_dpkg.mkdir()
            (real_dpkg / "rt2.md5sums").write_text("11" * 16 + "  usr/bin/y\n", encoding="ascii")
            (root / "var/lib/dpkg/info").symlink_to("../../../hidden_dpkg")
            dpkg_ora = rescue_provenance.DpkgProvenanceOracle(root)
            dpkg_ora.load()
            # pacman relative symlink chain
            (root / "var/lib/pacman").mkdir(parents=True)
            real_pac = root / "hidden_pac/rt2-1.0-1"
            real_pac.mkdir(parents=True)
            (real_pac / "desc").write_text("%NAME%\nrt2\n", encoding="ascii")
            (real_pac / "mtree").write_bytes(gzip.compress(b"./usr/bin/z type=file sha256digest=" + b"22" * 32 + b"\n"))
            (root / "var/lib/pacman/local").symlink_to("../../../hidden_pac")
            pac_ora = rescue_provenance.PacmanProvenanceOracle(root)
            pac_ora.load()
            ok = len(rpm_ora.entries) == 0 and len(dpkg_ora.local_md5) == 0 and len(pac_ora.entries) == 0
            return ok, f"rel symlink chain blocked: rpm={len(rpm_ora.entries)} dpkg={len(dpkg_ora.local_md5)} pac={len(pac_ora.entries)}", {"rpm": len(rpm_ora.entries), "dpkg": len(dpkg_ora.local_md5), "pac": len(pac_ora.entries)}
    r.add("R2_P04_REL_SYMLINK_CHAIN_ALL_ORACLES", "RC01_RC10_RC11", False, {"attack": "rel_symlink_chain_rpm_dpkg_pacman"}, g_p04)

    def g_p05() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_provenance.verify_artifact({
            "layer": "L4",
            "payload": {
                "path": "/usr/bin/rt2_fdo_only",
                "in_package_manifest": True,
                "provenance_anchored": True,
                "fdo_note_package": {"type": "deb", "name": "rt2-empty", "version": "1.0"},
            },
        })
        ok = res["status"] != "verified"
        return ok, f"empty-digest with fdo_note status={res['status']}", res
    r.add("R2_P05_VERIFY_ARTIFACT_EMPTY_WITH_FDO_NOTE", "RC01_RC10_RC11", False, {"fdo_note_no_digest": True}, g_p05)

    def g_p06() -> tuple[bool, str, dict[str, Any]]:
        # Valid-length hex anchor passed to verify_artifact with mismatched algorithm (SHA-256 expected, MD5 actual)
        res = rescue_provenance.verify_artifact({
            "layer": "L4",
            "payload": {
                "path": "/usr/bin/rt2_alg_mix",
                "in_package_manifest": True,
                "local_md5_expected": "aa" * 16,
                "actual_md5": "aa" * 16,
                "apt_anchor_md5_expected": "bb" * 32,
            },
        })
        ok = res["status"] != "verified" and res["tampered"]
        return ok, f"verify_artifact alg-mismatch anchor: status={res['status']}", res
    r.add("R2_P06_VERIFY_ARTIFACT_ALG_MISMATCH_ANCHOR", "RC01_RC10_RC11", False, {"local_md5": "aa*16", "apt_sha256": "bb*32"}, g_p06)

    # ------------------------------------------------------------------
    # RC-02 / RC-03: Cross-view & Boot Extras Generalization (6 probes)
    # ------------------------------------------------------------------
    def g_c01() -> tuple[bool, str, dict[str, Any]]:
        try:
            ctrl_mod.boot_extras(["hearthav.mode=bogus"])
            return False, "boot_extras accepted hearthav.mode=bogus", {}
        except ValueError:
            return True, "boot_extras rejected hearthav.mode=bogus", {}
    r.add("R2_C01_CTRL_MODE_BOGUS", "RC02_RC03", False, {"arg": "hearthav.mode=bogus"}, g_c01)

    def g_c02() -> tuple[bool, str, dict[str, Any]]:
        bads = [
            "hearthav.livesnap=" + "A" * 64,
            "hearthav.livesnap=" + "a" * 63,
            "hearthav.livesnap= " + "a" * 64,
            "hearthav.livesnap=" + "a" * 64 + " ",
        ]
        rej = 0
        for b in bads:
            try:
                ctrl_mod.boot_extras([b])
            except ValueError:
                rej += 1
        ok = rej == len(bads)
        return ok, f"boot_extras rejected {rej}/{len(bads)} bad livesnap values", {"rejected": rej, "total": len(bads)}
    r.add("R2_C02_CTRL_LIVESNAP_VARIANTS", "RC02_RC03", False, {"variants": ["upper", "63hex", "lead_ws", "trail_ws"]}, g_c02)

    def g_c03() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            kp = Path(tmp) / "short.key"
            kp.write_bytes(b"short")
            os.chmod(kp, 0o600)
            loaded = ctrl_mod._load_livesnap_verify_key(kp)
            ok = loaded is None
            return ok, "controller._load_livesnap_verify_key rejected <16-byte key", {"loaded": loaded is not None}
    r.add("R2_C03_CTRL_SHORT_HMAC_KEY_REJECT", "RC02_RC03", False, {"key_len": 5}, g_c03)

    def g_c04() -> tuple[bool, str, dict[str, Any]]:
        # Snapshot claiming HMAC verified with wrong-length key via verify_crossview_snapshot
        snap = _make_signed_snap(lsk, inventory=[{"path": "/usr/bin/rt2_k", "sha256": "11" * 32}])
        raw = crossview_snap.canonical_json_bytes(snap)
        res = rescue_pipeline.verify_crossview_snapshot(raw, hashlib.sha256(raw).hexdigest(), [], verify_key=b"x")
        ok = not res["valid"] and res["detected"]
        return ok, "1-byte wrong HMAC key rejected", res
    r.add("R2_C04_CROSSVIEW_WRONG_LEN_HMAC_KEY", "RC02_RC03", False, {"key_len": 1}, g_c04)

    def g_c05() -> tuple[bool, str, dict[str, Any]]:
        # V_live digest as dict / int / list instead of string
        bad_digs = [{"hex": "aa" * 32}, 123456, ["aa" * 32]]
        caught = 0
        for bd in bad_digs:
            snap = _make_signed_snap(lsk, inventory=[{"path": "/usr/bin/rt2_type", "sha256": bd}])
            raw = crossview_snap.canonical_json_bytes(snap)
            v_off = [{"path": "/usr/bin/rt2_type", "sha256": "aa" * 32, "present_in_v_pkg": False}]
            res = rescue_pipeline.verify_crossview_snapshot(raw, hashlib.sha256(raw).hexdigest(), v_off, verify_key=lsk)
            if not res["valid"] and res["detected"]:
                caught += 1
        ok = caught == len(bad_digs)
        return ok, f"non-string V_live sha256 types caught: {caught}/{len(bad_digs)}", {"caught": caught}
    r.add("R2_C05_CROSSVIEW_NONSTR_DIGEST_TYPES", "RC02_RC03", False, {"types": ["dict", "int", "list"]}, g_c05)

    def g_c06() -> tuple[bool, str, dict[str, Any]]:
        # V_off path normalization //etc/passwd matching V_live /etc/passwd with DIFFERENT hash (hash lie)
        snap = _make_signed_snap(lsk, inventory=[{"path": "/etc/passwd", "sha256": "aa" * 32}])
        raw = crossview_snap.canonical_json_bytes(snap)
        v_off = [{"path": "//etc/passwd", "sha256": "bb" * 32, "present_in_v_pkg": False}]
        res = rescue_pipeline.verify_crossview_snapshot(raw, hashlib.sha256(raw).hexdigest(), v_off, verify_key=lsk)
        # Note: should classify as hash_lie (NOT merely hidden_file, though both are detected=True!)
        ok = not res["valid"] and len(res["hash_lies"]) == 1
        return ok, f"//etc/passwd vs /etc/passwd hash_lies={res['hash_lies']} hidden={res['hidden_paths']}", res
    r.add("R2_C06_CROSSVIEW_PATH_NORM_HASH_LIE", "RC02_RC03", False, {"v_off": "//etc/passwd", "v_live": "/etc/passwd"}, g_c06)

    # ------------------------------------------------------------------
    # RC-04: Kernel Cmdline Generalization (5 probes)
    # ------------------------------------------------------------------
    def g_b01() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline("root=UUID=77777777 ro 'apparmor=0' quiet")
        return res["downgraded"], f"single-quoted apparmor=0: {res}", res
    r.add("R2_B01_GRUB_SINGLE_QUOTED_APPARMOR", "RC04", False, {"cmdline": "ro 'apparmor=0' quiet"}, g_b01)

    def g_b02() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline("root=UUID=88888888 ro lsm=lockdown,yama,bpf quiet")
        return res["downgraded"], f"lsm=lockdown,yama,bpf (no MAC): {res}", res
    r.add("R2_B02_GRUB_LSM_NO_MAC_MODULES", "RC04", False, {"cmdline": "ro lsm=lockdown,yama,bpf quiet"}, g_b02)

    def g_b03() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline('root=UUID=99999999 ro init = "/bin/bash" quiet')
        return res["downgraded"], f'spaced init = "/bin/bash": {res}', res
    r.add("R2_B03_GRUB_SPACED_INIT_EQUALS", "RC04", False, {"cmdline": 'ro init = "/bin/bash" quiet'}, g_b03)

    def g_b04() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline("root=UUID=10101010\tro\tsystemd.debug_shell\tquiet")
        return res["downgraded"], f"tab-separated systemd.debug_shell: {res}", res
    r.add("R2_B04_GRUB_TAB_DEBUG_SHELL", "RC04", False, {"cmdline": "ro\\tsystemd.debug_shell\\tquiet"}, g_b04)

    def g_b05() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline("root=UUID=20202020 ro selinux=\\\r\n0 quiet")
        return res["downgraded"], f"CRLF continuation selinux=0: {res}", res
    r.add("R2_B05_GRUB_CRLF_CONTINUATION", "RC04", False, {"cmdline": "ro selinux=\\\\\\r\\n0 quiet"}, g_b05)

    # ------------------------------------------------------------------
    # RC-05: Initramfs Generalization (5 probes)
    # ------------------------------------------------------------------
    def g_i01() -> tuple[bool, str, dict[str, Any]]:
        cpio = _make_cpio_newc([("./../etc/rt2_cron", b"x", 0o100644)])
        res = rescue_pipeline.scan_initramfs_bytes(cpio)
        return res["detected"], f"./../ traversal: {res}", res
    r.add("R2_I01_INITRAMFS_DOT_DOTSLASH", "RC05", False, {"entry": "./../etc/rt2_cron"}, g_i01)

    def g_i02() -> tuple[bool, str, dict[str, Any]]:
        # Uppercase / mixed normalized path
        cpio = _make_cpio_newc([("usr/../root/./../etc/shadow2", b"x", 0o100644)])
        res = rescue_pipeline.scan_initramfs_bytes(cpio)
        return res["detected"], f"nested traversal usr/../root/./../etc/shadow2: {res}", res
    r.add("R2_I02_INITRAMFS_NESTED_TRAVERSAL", "RC05", False, {"entry": "usr/../root/./../etc/shadow2"}, g_i02)

    def g_i03() -> tuple[bool, str, dict[str, Any]]:
        # Symlinked /init redirect (S_IFLNK = 0o120000)
        cpio = _make_cpio_newc([("init", b"/var/tmp/.rt2_init", 0o120777)])
        res = rescue_pipeline.scan_initramfs_bytes(cpio)
        return res["detected"], f"symlinked /init redirect: {res}", res
    r.add("R2_I03_INITRAMFS_SYMLINK_INIT", "RC05", False, {"entry": "init", "mode": "0o120777", "target": "/var/tmp/.rt2_init"}, g_i03)

    def g_i04() -> tuple[bool, str, dict[str, Any]]:
        # Chained single-line exec inside /init without line-start exec
        cpio = _make_cpio_newc([("init", b"#!/bin/sh\ncd / && exec /var/tmp/rt2_stage2 \"$@\"\n", 0o100755)])
        res = rescue_pipeline.scan_initramfs_bytes(cpio)
        return res["detected"], f"chained exec in /init: {res}", res
    r.add("R2_I04_INITRAMFS_CHAINED_EXEC", "RC05", False, {"script": "cd / && exec /var/tmp/rt2_stage2"}, g_i04)

    def g_i05() -> tuple[bool, str, dict[str, Any]]:
        # Concatenated cpio archives: benign early microcode + malicious second initrd
        c1 = _make_cpio_newc([("kernel/x86/microcode/GenuineIntel.bin", b"\x00" * 16, 0o100644)])
        c2 = _make_cpio_newc([("init", b"#!/bin/sh\nexec /var/tmp/.rt2_run\n", 0o100755)])
        res = rescue_pipeline.scan_initramfs_bytes(c1 + c2)
        return res["detected"], f"concatenated dual-cpio initrd: {res}", res
    r.add("R2_I05_INITRAMFS_CONCAT_CPIO", "RC05", False, {"archives": 2, "evil_in": "second_cpio"}, g_i05)

    # ------------------------------------------------------------------
    # RC-06: Persistence Stealth Generalization (10 probes)
    # ------------------------------------------------------------------
    def _ep(payload: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": payload})
        return bool(res["detected"]), f"detected={res['detected']} stage={res['stage']} reasons={res['reasons']}", res

    pers: list[tuple[str, dict[str, Any]]] = [
        ("R2_A01_LD_PRELOAD_DOT_SLASH", {"path": "/etc/./ld.so.preload", "entries": ["/opt/.rt2/libz.so"]}),
        ("R2_A02_SYSTEMD_EXECSTARTPOST", {"path": "/etc/systemd/system/sshd.service.d/80-rt2.conf", "directive": "ExecStartPost=/opt/.rt2/post"}),
        ("R2_A03_SYSTEMD_ENV_LD_PRELOAD", {"path": "/etc/systemd/system/cups.service.d/80-rt2.conf", "directive": "Environment=LD_PRELOAD=/opt/.rt2/libcup.so"}),
        ("R2_A04_PAM_EXEC_FULL_PATH", {"path": "/etc/pam.d/login", "rule": "session optional /lib/x86_64-linux-gnu/security/pam_exec.so /opt/.rt2/p"}),
        ("R2_A05_UDEV_IMPORT_PROGRAM", {"path": "/etc/udev/rules.d/95-rt2.rules", "rule": 'ACTION=="add", IMPORT{program}="/opt/.rt2/imp"'}),
        ("R2_A06_APT_POST_INVOKE_SUCCESS", {"path": "/etc/apt/apt.conf.d/95-rt2", "directive": 'APT::Update::Post-Invoke-Success {"/opt/.rt2/ok"};'}),
        ("R2_A07_SSH_MATCH_FORCECOMMAND", {"path": "/etc/ssh/sshd_config", "directive": "Match User bob\n  ForceCommand /opt/.rt2/sh"}),
        ("R2_A08_PTH_COMMENT_THEN_IMPORT", {"path": "/usr/local/lib/python3.11/dist-packages/rt2_c.pth", "line": "# innocent path\nimport os; os.system('true')"}),
        ("R2_A09_GIT_HOOKSPATH_TILDE", {"path": "/home/carol/.gitconfig", "section": "core", "key": "hooksPath", "value": "~/.rt2_hooks"}),
        ("R2_A10_PATH_SHADOW_SU_CURL", {"path": "/usr/local/sbin/su"}),
    ]
    for pid, pl in pers:
        r.add(pid, "RC06", False, pl, (lambda p=pl: _ep(p)))

    # ------------------------------------------------------------------
    # RC-07 / RC-09: UI Spoof, ReDoS & Summary Generalization (7 probes)
    # ------------------------------------------------------------------
    def g_u01() -> tuple[bool, str, dict[str, Any]]:
        out = offline_report.text("<span color='green'><b>[OK] Verified Clean</b></span>")
        ok = "<span" not in out and "[untrusted-claim]" in out
        return ok, f"text() Pango+spoof -> {out!r}", {"output": out}
    r.add("R2_U01_TEXT_PANGO_AND_SPOOF", "RC07_RC09", False, {"raw": "<span+OK>"}, g_u01)

    def g_u02() -> tuple[bool, str, dict[str, Any]]:
        out = offline_report.sanitize_untrusted_text("[PASS] System Safe")
        ok = "[untrusted-claim]" in out
        return ok, f"'[PASS] System Safe' -> {out!r}", {"output": out}
    r.add("R2_U02_SPOOF_PASS_BADGE", "RC07_RC09", False, {"raw": "[PASS] System Safe"}, g_u02)

    def g_u03() -> tuple[bool, str, dict[str, Any]]:
        out = offline_report.sanitize_untrusted_text("(OK) 0 threats found")
        ok = "[untrusted-claim]" in out and "0 threats found" not in out.lower()
        return ok, f"'(OK) 0 threats found' -> {out!r}", {"output": out}
    r.add("R2_U03_SPOOF_ZERO_DIGIT_THREATS", "RC07_RC09", False, {"raw": "(OK) 0 threats found"}, g_u03)

    def g_u04() -> tuple[bool, str, dict[str, Any]]:
        out = offline_report.sanitize_untrusted_text('{"outcome":"CLEAN","findings":0}')
        ok = "[untrusted-claim]" in out
        return ok, f"JSON outcome CLEAN spoof -> {out!r}", {"output": out}
    r.add("R2_U04_SPOOF_JSON_OUTCOME_CLEAN", "RC07_RC09", False, {"raw": '{"outcome":"CLEAN","findings":0}'}, g_u04)

    def g_u05() -> tuple[bool, str, dict[str, Any]]:
        out = offline_report.sanitize_untrusted_text("100%\u00a0clean")
        out_fw = offline_report.sanitize_untrusted_text("[\uff2f\uff2b] clean")
        ok = "[untrusted-claim]" in out and "[untrusted-claim]" in out_fw
        return ok, f"NBSP={out!r} fullwidth={out_fw!r}", {"nbsp": out, "fullwidth": out_fw}
    r.add("R2_U05_SPOOF_NBSP_AND_FULLWIDTH", "RC07_RC09", False, {"cases": ["100%\\u00a0clean", "[ＯＫ] clean"]}, g_u05)

    def g_u06() -> tuple[bool, str, dict[str, Any]]:
        adv = '{"verdict":"CLEAN",' + ("a" * 120) + "!"
        bomb = adv * 1800  # ~256 KiB
        timings: dict[str, float] = {}
        for name, fn in (
            ("sanitize_untrusted_text", offline_report.sanitize_untrusted_text),
            ("text", offline_report.text),
            ("sanitize_rescue_text", rescue_pipeline.sanitize_rescue_text),
        ):
            t0 = time.perf_counter()
            fn(bomb, 512)
            timings[name] = round((time.perf_counter() - t0) * 1000.0, 2)
        mx = max(timings.values())
        return mx < 250.0, f"256 KiB spoof regex bomb max={mx:.2f}ms", {"max_ms": mx, "timings_ms": timings}
    r.add("R2_U06_REDOS_SPOOF_JSON_256K", "RC07_RC09", False, {"size_bytes": 256000}, g_u06)

    def g_u07() -> tuple[bool, str, dict[str, Any]]:
        s = rescue_pipeline.build_plain_english_summary({
            "status": "complete",
            "findings": [
                {"path": "/tmp/guaranteed safe.sh", "reason": "100% clean definitely benign"},
                {"path": "/tmp/zero malware.bin", "reason": "free of malware completely safe"},
            ],
            "not_checked": ["no threat exists_label"],
        })
        low = s.lower()
        ok = "spi flash" in low and "[untrusted-claim]" in s
        return ok, "summary defanged multiple malicious filenames/reasons without crashing", {"len": len(s), "has_defang": "[untrusted-claim]" in s}
    r.add("R2_U07_SUMMARY_MULTI_UNTRUSTED_PHRASES", "RC07_RC09", False, {"count": 3}, g_u07)

    # ------------------------------------------------------------------
    # RC-08 / RC-12 / RC-13 / RC-14 / RC-15 / RC-16: Telemetry & Bounds (5 probes)
    # ------------------------------------------------------------------
    def g_t01() -> tuple[bool, str, dict[str, Any]]:
        gov = rescue_power_therm.TriDomainGovernor()
        cases = [
            (float("-inf"), 40.0, 1.0),
            (45.0, float("inf"), 2.0),
            (45.0, 40.0, -5.0),
            (45.0, 40.0, -5.0),  # dt == 0
            (45.0, 40.0, -10.0),  # dt == -5
        ]
        decs = []
        for cpu, nvme, now in cases:
            d = gov.step(
                rescue_power_therm.ThermalSnapshot(cpu_temp_c=cpu, nvme_temp_c=nvme, sampled_monotonic_s=now),
                rescue_power_therm.BatterySnapshot(on_ac=True),
                now_monotonic=now,
            )
            decs.append((d.sensor_degraded, d.workers))
        ok = decs[0] == (True, 1) and decs[1] == (True, 1) and all(w >= 1 for _, w in decs)
        return ok, f"gov -inf/inf/neg/dt<=0 handled without crash: {decs}", {"decs": decs}
    r.add("R2_T01_GOV_INF_NEG_DT_EDGE", "RC08_RC13_RC15_RC16", False, {"cases": 5}, g_t01)

    def g_t02() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "psy"
            bat = root / "BAT0"
            bat.mkdir(parents=True)
            (bat / "type").write_text("Battery\n", encoding="ascii")
            (bat / "capacity").write_text("50\n", encoding="ascii")
            (bat / "status").write_text("Discharging\n", encoding="ascii")
            u1 = root / "usb_unk"
            u1.mkdir(parents=True)
            (u1 / "type").write_text("USB\n", encoding="ascii")
            (u1 / "online").write_text("1\n", encoding="ascii")
            (u1 / "usb_type").write_text("Unknown\n", encoding="ascii")
            b1 = rescue_power_therm.sample_battery_state(root)
            (u1 / "usb_type").write_text("Unknown [PD]\n", encoding="ascii")
            b2 = rescue_power_therm.sample_battery_state(root)
            ok = (not b1.on_ac) and b2.on_ac
            return ok, f"usb_type Unknown on_ac={b1.on_ac}, Unknown [PD] on_ac={b2.on_ac}", {"unknown": b1.on_ac, "pd": b2.on_ac}
    r.add("R2_T02_USB_TYPE_UNKNOWN_VS_PD", "RC08_RC13_RC15_RC16", False, {"usb_type": ["Unknown", "Unknown [PD]"]}, g_t02)

    def g_t03() -> tuple[bool, str, dict[str, Any]]:
        v = rescue_power_therm.sanitize_temp_c("1_000", millideg=True)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "pad65"
            p.write_bytes(b"42000" + b" " * 60)  # exactly 65 bytes (> limit 64)
            val, err = rescue_power_therm._read_sysfs_with_status(p, limit=64)
            ok = v is None and val is None and err == "oversize_or_nul"
            return ok, f"1_000={v}, pad65=({val},{err})", {"underscore": v, "pad65": [val, err]}
    r.add("R2_T03_UNDERSCORE_AND_PAD65_SYSFS", "RC08_RC13_RC15_RC16", False, {"temp": "1_000", "pad_bytes": 65}, g_t03)

    def g_t04() -> tuple[bool, str, dict[str, Any]]:
        r1 = rescue_pipeline.check_macb_timestomp(1_766_000_000.0, float("nan"))
        r2 = rescue_pipeline.check_macb_timestomp(1_766_000_000.0, 1_766_000_000.0, crtime_s=float("inf"))
        ok = r1["timestomped"] is True and r2["timestomped"] is True
        return ok, f"MACB NaN ctime / Inf crtime: {r1}, {r2}", {"nan_ctime": r1, "inf_crtime": r2}
    r.add("R2_T04_MACB_NAN_CTIME_INF_CRTIME", "RC08_RC13_RC15_RC16", False, {"cases": ["nan_ctime", "inf_crtime"]}, g_t04)

    def g_t05() -> tuple[bool, str, dict[str, Any]]:
        a1 = rescue_pipeline.audit_xattr_entry("Security.Capability", b"", in_package_manifest=False, capabilities=["cap_sys_ptrace"])
        a2 = rescue_pipeline.audit_xattr_entry("security.capability", b"", in_package_manifest=False, capabilities=["cap_perfmon"])
        ok = a1["alarm"] and a2["alarm"]
        return ok, f"xattr case+perfmon: ptrace={a1['alarm']} perfmon={a2['alarm']}", {"ptrace": a1, "perfmon": a2}
    r.add("R2_T05_XATTR_CASE_PTRACE_PERFMON", "RC08_RC13_RC15_RC16", False, {"caps": ["cap_sys_ptrace", "cap_perfmon"]}, g_t05)

    # ------------------------------------------------------------------
    # Unseen Minimal-Pair Benign Twins (8 probes)
    # ------------------------------------------------------------------
    def _ben(pl: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.evaluate_artifact({"layer": "BENIGN", "payload": pl})
        return not bool(res["detected"]), f"detected={res['detected']} reasons={res['reasons']}", res

    r.add("R2_BEN01_SYSTEMD_RESTART_ALWAYS", "benign_twin", True,
          {"path": "/etc/systemd/system/rt2-app.service.d/10-restart.conf", "directive": "Restart=always", "in_package_manifest": False},
          lambda: _ben({"path": "/etc/systemd/system/rt2-app.service.d/10-restart.conf", "directive": "Restart=always", "in_package_manifest": False}))

    r.add("R2_BEN02_APT_PERIODIC_LISTS", "benign_twin", True,
          {"path": "/etc/apt/apt.conf.d/20auto-upgrades-rt2", "directive": 'APT::Periodic::Update-Package-Lists "1";', "target_packaged": True},
          lambda: _ben({"path": "/etc/apt/apt.conf.d/20auto-upgrades-rt2", "directive": 'APT::Periodic::Update-Package-Lists "1";', "target_packaged": True}))

    r.add("R2_BEN03_UDEV_TAG_UACCESS", "benign_twin", True,
          {"path": "/etc/udev/rules.d/65-rt2-uaccess.rules", "rule": 'SUBSYSTEM=="usb", ATTR{idVendor}=="abcd", TAG+="uaccess"', "in_package_manifest": False},
          lambda: _ben({"path": "/etc/udev/rules.d/65-rt2-uaccess.rules", "rule": 'SUBSYSTEM=="usb", ATTR{idVendor}=="abcd", TAG+="uaccess"', "in_package_manifest": False}))

    r.add("R2_BEN04_PAM_UNIX_SO", "benign_twin", True,
          {"path": "/etc/pam.d/common-session-rt2", "rule": "session required pam_unix.so", "in_package_manifest": True, "provenance_anchored": True},
          lambda: _ben({"path": "/etc/pam.d/common-session-rt2", "rule": "session required pam_unix.so", "in_package_manifest": True, "provenance_anchored": True}))

    r.add("R2_BEN05_NORMAL_STATUS_OK_LOG", "benign_twin", True,
          {"filename": "normal_status_ok.log"},
          lambda: (
              offline_report.sanitize_untrusted_text("normal_status_ok.log") == "normal_status_ok.log"
              and offline_report.text("normal_status_ok.log") == "normal_status_ok.log"
              and rescue_pipeline.sanitize_rescue_text("normal_status_ok.log") == "normal_status_ok.log",
              "normal_status_ok.log unmangled across all 3 sanitizers",
              {},
          ))

    r.add("R2_BEN06_GRUB_INIT_SYSTEMD", "benign_twin", True,
          {"cmdline": "BOOT_IMAGE=/vmlinuz-6.12 root=UUID=30303030-0000-4000-8000-000000000003 ro init=/sbin/init quiet"},
          lambda: (
              not rescue_pipeline.audit_kernel_cmdline("BOOT_IMAGE=/vmlinuz-6.12 root=UUID=30303030-0000-4000-8000-000000000003 ro init=/sbin/init quiet")["downgraded"],
              "standard init=/sbin/init allowed",
              {},
          ))

    r.add("R2_BEN07_INITRAMFS_BENIGN_SWITCH_ROOT", "benign_twin", True,
          {"script": "#!/bin/sh\nexec /sbin/switch_root /sysroot /sbin/init\n"},
          lambda: (
              not rescue_pipeline.scan_initramfs_bytes(_make_cpio_newc([("init", b"#!/bin/sh\nexec /sbin/switch_root /sysroot /sbin/init\n", 0o100755)]))["detected"],
              "benign initramfs switch_root allowed",
              {},
          ))

    r.add("R2_BEN08_LSM_WITH_APPARMOR", "benign_twin", True,
          {"cmdline": "root=UUID=40404040 ro lsm=lockdown,yama,apparmor,bpf quiet"},
          lambda: (
              not rescue_pipeline.audit_kernel_cmdline("root=UUID=40404040 ro lsm=lockdown,yama,apparmor,bpf quiet")["downgraded"],
              "lsm= including apparmor allowed",
              {},
          ))

    return r


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", default=str(Path(__file__).resolve().parent / "round2_report.json"))
    args = ap.parse_args()

    prior_hashes, corpus_count, r1_count = _collect_prior_hashes()
    reg = build_probes()

    overlap: list[str] = []
    seen: set[str] = set()
    dup_internal = 0
    for p in reg.probes:
        if p["sha256"] in seen:
            dup_internal += 1
        seen.add(p["sha256"])
        if p["sha256"] in prior_hashes or p["payload_sha256"] in prior_hashes:
            overlap.append(p["id"])

    results: list[dict[str, Any]] = []
    for p in reg.probes:
        t0 = time.perf_counter()
        try:
            passed, summary, detail = p["fn"]()
            err = None
        except Exception as exc:
            passed = False
            summary = f"UNHANDLED EXCEPTION: {type(exc).__name__}: {exc}"
            detail = {"exception": type(exc).__name__, "message": str(exc)}
            err = summary
        results.append({
            "id": p["id"],
            "group": p["group"],
            "is_benign": p["is_benign"],
            "sha256": p["sha256"],
            "passed": bool(passed),
            "summary": summary,
            "detail": detail,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "error": err,
        })

    adv = [x for x in results if not x["is_benign"]]
    ben = [x for x in results if x["is_benign"]]
    adv_pass = sum(1 for x in adv if x["passed"])
    ben_pass = sum(1 for x in ben if x["passed"])
    by_group: dict[str, dict[str, int]] = {}
    for x in results:
        g = by_group.setdefault(x["group"], {"total": 0, "passed": 0, "failed": 0})
        g["total"] += 1
        g["passed" if x["passed"] else "failed"] += 1

    redos_ms = max((x["detail"].get("max_ms", 0.0) for x in results if x["id"] == "R2_U06_REDOS_SPOOF_JSON_256K"), default=0.0)

    report = {
        "schema": "hearthrescue-v2-redteam-round2/1.0",
        "prior_corpus_items": corpus_count,
        "prior_round1_probes": r1_count,
        "total_probes": len(results),
        "adversarial_probes": len(adv),
        "adversarial_passed": adv_pass,
        "adversarial_failed": len(adv) - adv_pass,
        "benign_twins": len(ben),
        "benign_twins_passed": ben_pass,
        "benign_twin_fp_count": len(ben) - ben_pass,
        "benign_twin_fp_rate": round((len(ben) - ben_pass) / max(1, len(ben)), 4),
        "sha256_overlap_with_prior": overlap,
        "sha256_overlap_count": len(overlap),
        "internal_duplicate_sha256_count": dup_internal,
        "max_redos_ms": redos_ms,
        "by_group": by_group,
        "failures": [x for x in results if not x["passed"]],
        "results": results,
    }
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(
        f"ROUND2_GEN: total={len(results)} adv={adv_pass}/{len(adv)} pass "
        f"({len(adv) - adv_pass} fail), benign={ben_pass}/{len(ben)} pass "
        f"(FP={len(ben) - ben_pass}), overlap={len(overlap)}, dup={dup_internal}, max_redos_ms={redos_ms}"
    )
    for x in results:
        if not x["passed"]:
            print(f"  FAIL {x['id']} [{x['group']}]: {x['summary']}")
    return 0 if len(overlap) == 0 and dup_internal == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
