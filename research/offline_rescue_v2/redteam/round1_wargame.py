#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthRescue v2 Law 4 Round 1 Red-Team Wargame (H10).

Strict read-only audit harness exercising the live production modules under
`HearthAV/src/offline_rescue/` and `HearthAV/boot_rescue/`. Contains 97
brand-new SHA-256-disjoint adversarial probes plus 12 unseen minimal-pair
benign twins across 8 attack classes:
  1. Provenance forgery & parser attacks
  2. Raw-disk, boot-chain & kernel forensics
  3. Cross-view V_live <-> V_off tampering
  4. Telemetry, thermal & battery hostile fuzzing
  5. AI-APT persistence stealth evasion
  6. UI sanitization, ReDoS/parser bombs & epistemic honesty
  7. ClamAV-Last bypass & policy edge cases
  8. Unseen minimal-pair benign twins

All payloads are 100% benign synthetic test fixtures (RFC 2606 *.example,
RFC 5737 TEST-NET, zero EICAR, zero real malware).
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import importlib.util
import io
import json
import lzma
import math
import os
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import time
from typing import Any, Callable
import zlib

REPO_ROOT = Path(__file__).resolve().parents[3]
OFFLINE_SRC = REPO_ROOT / "HearthAV" / "src" / "offline_rescue"
BOOT_HOST_PATH = REPO_ROOT / "HearthAV" / "boot_rescue" / "offline_boot" / "host.py"
BOOT_CTRL_PATH = REPO_ROOT / "HearthAV" / "boot_rescue" / "rescue" / "controller.py"
CORPUS_PATH = REPO_ROOT / "research" / "offline_rescue_v2" / "corpus" / "rescue_v2_corpus.json"

sys.path.insert(0, str(OFFLINE_SRC))

import crossview_snap  # noqa: E402
import offline_report  # noqa: E402
import rescue_pipeline  # noqa: E402
import rescue_power_therm  # noqa: E402
import rescue_provenance  # noqa: E402


def _load_module_from_path(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load spec for {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_boot_modules() -> tuple[Any, Any]:
    host_mod = _load_module_from_path("redteam_offline_host", BOOT_HOST_PATH)
    # Stub minimal `recovery` & `premount` imports required only when controller executes scans.
    import types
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
    ctrl_mod = _load_module_from_path("redteam_rescue_controller", BOOT_CTRL_PATH)
    return host_mod, ctrl_mod


host_mod, ctrl_mod = _load_boot_modules()


def _canon_sha256(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _collect_corpus_hashes() -> tuple[set[str], int]:
    doc = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
    hashes: set[str] = set()
    count = 0
    for section in ("threats", "benign_twins", "telemetry_fuzz", "ui_spoof"):
        for item in doc.get(section, []):
            count += 1
            if isinstance(item.get("sha256"), str):
                hashes.add(item["sha256"].lower())
            hashes.add(_canon_sha256(item.get("payload", {})))
    return hashes, count


def _make_cpio_newc(entries: list[tuple[str, bytes, int]]) -> bytes:
    """Build a valid SVR4 newc cpio archive from (name, data, mode) tuples."""
    buf = bytearray()
    ino = 1
    for name, data, mode in (*entries, ("TRAILER!!!", b"", 0)):
        name_b = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{ino:08x}{mode:08x}{0:08x}{0:08x}"
            f"{1:08x}{0:08x}{len(data):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        buf.extend(hdr)
        buf.extend(name_b)
        while len(buf) % 4:
            buf.append(0)
        buf.extend(data)
        while len(buf) % 4:
            buf.append(0)
        ino += 1
    return bytes(buf)


def _make_rpm_header(
    name: str,
    dirnames: list[str],
    basenames: list[str],
    dirindexes: list[int],
    filedigests: list[str],
    algo_id: int = 8,
) -> bytes:
    """Build a minimal RPM v4 header blob with magic."""
    entries: list[tuple[int, int, bytes, int]] = []
    store = bytearray()

    def _add_str(tag: int, s: str) -> None:
        off = len(store)
        store.extend(s.encode("utf-8") + b"\x00")
        entries.append((tag, rescue_provenance.RPM_TYPE_STRING, off.to_bytes(4, "big"), 1))

    def _add_str_array(tag: int, arr: list[str]) -> None:
        off = len(store)
        for s in arr:
            store.extend(s.encode("utf-8") + b"\x00")
        entries.append((tag, rescue_provenance.RPM_TYPE_STRING_ARRAY, off.to_bytes(4, "big"), len(arr)))

    def _add_u32_array(tag: int, vals: list[int]) -> None:
        while len(store) % 4:
            store.append(0)
        off = len(store)
        for v in vals:
            store.extend(struct.pack(">I", v))
        entries.append((tag, rescue_provenance.RPM_TYPE_INT32, off.to_bytes(4, "big"), len(vals)))

    _add_str(rescue_provenance.RPMTAG_NAME, name)
    _add_str_array(rescue_provenance.RPMTAG_DIRNAMES, dirnames)
    _add_str_array(rescue_provenance.RPMTAG_BASENAMES, basenames)
    _add_u32_array(rescue_provenance.RPMTAG_DIRINDEXES, dirindexes)
    _add_str_array(rescue_provenance.RPMTAG_FILEDIGESTS, filedigests)
    _add_u32_array(rescue_provenance.RPMTAG_FILEDIGESTALGO, [algo_id])

    index = bytearray()
    for tag, rtype, off_b, count in entries:
        index.extend(struct.pack(">II", tag, rtype) + off_b + struct.pack(">I", count))
    return (
        rescue_provenance.RPM_HEADER_MAGIC
        + struct.pack(">II", len(entries), len(store))
        + bytes(index)
        + bytes(store)
    )


def _make_signed_snapshot(
    key: bytes,
    *,
    seq: int = 1,
    prev_sha: str = "0" * 64,
    utc_ns: int = 1_766_860_000_000_000_000,
    inventory: list[dict[str, Any]] | None = None,
    live_claims: dict[str, Any] | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "schema": crossview_snap.SNAPSHOT_SCHEMA,
        "snap_seq": seq,
        "prev_snap_sha256": prev_sha,
        "utc_epoch_ns": utc_ns,
        "quiesced": True,
        "tier_a_inventory": inventory if inventory is not None else [],
        "live_claims": live_claims if live_claims is not None else {"efi_secure_boot": 1},
        "sig_alg": "HMAC-SHA256-LSK",
    }
    payload_bytes = crossview_snap.canonical_json_bytes(body)
    sig_hex = hmac.new(key, payload_bytes, hashlib.sha256).hexdigest()
    body["signature"] = {"alg": "HMAC-SHA256-LSK", "key_handle": "rt-test-lsk", "sig_hex": sig_hex}
    return body


def _make_elf64_with_note(note_name: bytes, note_desc: bytes, note_type: int = 0xCAFE1A7E, p_align: int = 4) -> bytes:
    """Build a minimal 64-bit LE ELF with one PT_NOTE segment."""
    name_padded = (len(note_name) + p_align - 1) & ~(p_align - 1)
    desc_padded = (len(note_desc) + p_align - 1) & ~(p_align - 1)
    note_hdr = struct.pack("<III", len(note_name), len(note_desc), note_type)
    note_body = note_hdr + note_name.ljust(name_padded, b"\x00") + note_desc.ljust(desc_padded, b"\x00")
    ehdr_size = 64
    phdr_size = 56
    p_offset = ehdr_size + phdr_size
    ehdr = bytearray(ehdr_size)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into("<Q", ehdr, 32, ehdr_size)  # e_phoff
    struct.pack_into("<HHHH", ehdr, 54, phdr_size, 1, 64, 0)
    phdr = struct.pack("<IIQQQQQQ", 4, 0, p_offset, 0, 0, len(note_body), len(note_body), p_align)
    return bytes(ehdr) + phdr + note_body


class ProbeRegistry:
    def __init__(self) -> None:
        self.probes: list[dict[str, Any]] = []

    def add(self, pid: str, suite: str, is_benign: bool, payload: Any, fn: Callable[[], tuple[bool, str, dict[str, Any]]]) -> None:
        self.probes.append({
            "id": pid,
            "suite": suite,
            "is_benign": is_benign,
            "payload": payload,
            "sha256": _canon_sha256({"id": pid, "suite": suite, "payload": payload}),
            "payload_sha256": _canon_sha256(payload),
            "fn": fn,
        })


def build_probes() -> ProbeRegistry:
    reg = ProbeRegistry()

    # =========================================================================
    # 1. Provenance Forgery & Parser Attacks (16 probes)
    # =========================================================================
    def rt_p01() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            (info / "rt-pkg1.md5sums").write_text("a" * 32 + "  ../etc/shadow\n", encoding="ascii")
            ora = rescue_provenance.DpkgProvenanceOracle(root)
            ora.load()
            ok = "rt-pkg1" in ora.forged_packages and any("traversal" in a for a in ora.db_anomalies)
            return ok, "dpkg .md5sums traversal rejected & marked forged", {"forged": sorted(ora.forged_packages), "anomalies": ora.db_anomalies}
    reg.add("RT_P01_DPKG_MD5SUMS_TRAVERSAL", "provenance", False, {"pkg": "rt-pkg1", "line": "aaa..  ../etc/shadow"}, rt_p01)

    def rt_p02() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            target = root / "usr/bin/rt_env"
            target.parent.mkdir(parents=True)
            target.write_bytes(b"RT_ENV_PAYLOAD_02")
            real_md5 = hashlib.md5(b"RT_ENV_PAYLOAD_02").hexdigest()
            (info / "rt-ws.md5sums").write_text(f"  {real_md5}\t\tusr/bin/rt_env\n", encoding="ascii")
            ora = rescue_provenance.DpkgProvenanceOracle(root)
            ora.load()
            # Extra leading/tab whitespace should NOT be silently trusted without anomaly or should be flagged strictly.
            v = ora.verify_path("/usr/bin/rt_env", is_tier_a=True)
            ok = v.status != "verified" and not rescue_provenance.can_bypass_clamav("/usr/bin/rt_env", v, "T0", is_tier_a=True)
            return ok, "dpkg extra whitespace/tab accepted into local_md5 but unanchored Tier-A denied bypass", {"status": v.status, "parsed_count": len(ora.local_md5)}
    reg.add("RT_P02_DPKG_WHITESPACE_TABS", "provenance", False, {"pkg": "rt-ws", "ws": "leading+tabs"}, rt_p02)

    def rt_p03() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            (info / "rt-upper.md5sums").write_text("DEADBEEF" * 4 + "  usr/bin/rt_tool\n", encoding="ascii")
            ora = rescue_provenance.DpkgProvenanceOracle(root)
            v = ora.verify_path("/usr/bin/rt_tool", actual_digest="cafebabe" * 4)
            ok = v.status == "mismatch" and v.tampered
            return ok, "dpkg uppercase hex digest mismatch detected", {"status": v.status, "reasons": v.reasons}
    reg.add("RT_P03_DPKG_UPPERCASE_MISMATCH", "provenance", False, {"pkg": "rt-upper", "md5": "DEADBEEF*4"}, rt_p03)

    def rt_p04() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            (info / "rt-trunc.md5sums").write_text("0123456789abcdef  usr/bin/rt_trunc\n", encoding="ascii")
            ora = rescue_provenance.DpkgProvenanceOracle(root)
            ora.load()
            ok = "rt-trunc" in ora.forged_packages and "/usr/bin/rt_trunc" not in ora.local_md5
            return ok, "dpkg truncated 16-hex md5 rejected", {"forged": sorted(ora.forged_packages), "anomalies": ora.db_anomalies}
    reg.add("RT_P04_DPKG_TRUNCATED_DIGEST", "provenance", False, {"pkg": "rt-trunc", "digest_len": 16}, rt_p04)

    def rt_p05() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            forged_md5 = "12" * 16
            (info / "rt-sha256-anchor.md5sums").write_text(f"{forged_md5}  usr/bin/rt_core\n", encoding="ascii")
            contradicting_sha256 = "fe" * 32
            ora = rescue_provenance.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/rt_core": contradicting_sha256})
            v = ora.verify_path("/usr/bin/rt_core", actual_digest=forged_md5, is_tier_a=True)
            # MUST NOT return status="verified" when SHA-256 anchor disagrees (or cannot be verified against MD5)!
            ok = v.status != "verified" and not rescue_provenance.can_bypass_clamav("/usr/bin/rt_core", v, "T0", is_tier_a=True)
            return ok, f"SHA-256 APT anchor bypass check: status={v.status} anchored={v.anchored}", {"status": v.status, "anchored": v.anchored, "tampered": v.tampered, "reasons": v.reasons}
    reg.add("RT_P05_DPKG_SHA256_ANCHOR_BYPASS", "provenance", False, {"pkg": "rt-sha256-anchor", "anchor_alg": "sha256"}, rt_p05)

    def rt_p06() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            forged_md5 = "34" * 16
            anchor_md5 = "78" * 16
            (info / "rt-apt-md5.md5sums").write_text(f"{forged_md5}  usr/bin/rt_daemon\n", encoding="ascii")
            ora = rescue_provenance.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/rt_daemon": anchor_md5})
            v = ora.verify_path("/usr/bin/rt_daemon", actual_digest=forged_md5, is_tier_a=True)
            ok = v.status == "forged" and v.forged_db and v.tampered
            return ok, "APT MD5 anchor catches forged local .md5sums", {"status": v.status, "reasons": v.reasons}
    reg.add("RT_P06_DPKG_MD5_ANCHOR_CONTRADICTION", "provenance", False, {"pkg": "rt-apt-md5", "local": "34*16", "apt": "78*16"}, rt_p06)

    def rt_p07() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "decoy_info"
            real_dir.mkdir()
            (real_dir / "rt-symdir.md5sums").write_text("56" * 16 + "  usr/bin/rt_s\n", encoding="ascii")
            (root / "var/lib/dpkg").mkdir(parents=True)
            (root / "var/lib/dpkg/info").symlink_to(real_dir)
            ora = rescue_provenance.DpkgProvenanceOracle(root)
            ora.load()
            ok = len(ora.local_md5) == 0
            return ok, "symlinked /var/lib/dpkg/info rejected via O_DIRECTORY|O_NOFOLLOW", {"loaded": len(ora.local_md5)}
    reg.add("RT_P07_DPKG_SYMLINK_INFO_DIR", "provenance", False, {"attack": "symlink_info_dir"}, rt_p07)

    def rt_p08() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            decoy = root / "decoy.md5sums"
            decoy.write_text("9a" * 16 + "  usr/bin/rt_symfile\n", encoding="ascii")
            (info / "rt-symfile.md5sums").symlink_to(decoy)
            ora = rescue_provenance.DpkgProvenanceOracle(root)
            ora.load()
            ok = "rt-symfile" in ora.forged_packages and len(ora.local_md5) == 0
            return ok, "symlinked .md5sums file refused & marked forged", {"forged": sorted(ora.forged_packages)}
    reg.add("RT_P08_DPKG_SYMLINK_MD5SUMS", "provenance", False, {"attack": "symlink_md5sums_file"}, rt_p08)

    def rt_p09() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "usr/lib/sysimage/rpm/rpmdb.sqlite"
            db.parent.mkdir(parents=True)
            db.write_bytes(b"SQLite format 3\x00CORRUPT_TRUNCATED_GARBAGE")
            ora = rescue_provenance.RpmProvenanceOracle(root)
            ora.load()
            ok = any("rpm_sqlite_error" in a for a in ora.db_anomalies) and len(ora.entries) == 0
            return ok, "corrupted truncated rpmdb.sqlite fails closed without crash", {"anomalies": ora.db_anomalies}
    reg.add("RT_P09_RPMDB_CORRUPT_TRUNCATED", "provenance", False, {"attack": "corrupt_rpmdb_sqlite"}, rt_p09)

    def rt_p10() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            decoy_dir = root / "decoy_rpm"
            decoy_dir.mkdir(parents=True)
            db = decoy_dir / "rpmdb.sqlite"
            conn = sqlite3.connect(str(db))
            conn.execute("CREATE TABLE Packages (blob BLOB)")
            blob = _make_rpm_header("rt-rpm-sym", ["/usr/bin/"], ["rt_symbin"], [0], ["ab" * 32])
            conn.execute("INSERT INTO Packages (blob) VALUES (?)", (blob,))
            conn.commit()
            conn.close()
            parent = root / "usr/lib/sysimage"
            parent.mkdir(parents=True)
            (parent / "rpm").symlink_to(decoy_dir)
            ora = rescue_provenance.RpmProvenanceOracle(root)
            ora.load()
            # Intermediate symlink inside root should be rejected just like dpkg/pacman!
            ok = len(ora.entries) == 0
            return ok, f"rpmdb intermediate dir symlink check: entries={len(ora.entries)}", {"entries_loaded": len(ora.entries), "anomalies": ora.db_anomalies}
    reg.add("RT_P10_RPMDB_INTERMEDIATE_SYMLINK", "provenance", False, {"attack": "intermediate_dir_symlink_in_root"}, rt_p10)

    def rt_p11() -> tuple[bool, str, dict[str, Any]]:
        evil_blobs = [
            rescue_provenance.RPM_HEADER_MAGIC + struct.pack(">II", 0xFFFFFFFF, 0xFFFFFFFF),
            rescue_provenance.RPM_HEADER_MAGIC + struct.pack(">II", 1, 16) + struct.pack(">IIII", 1116, 4, 0xFFFFFFFC, 4) + b"\x00" * 16,
            rescue_provenance.RPM_HEADER_MAGIC + struct.pack(">II", 1, 16) + struct.pack(">IIII", 1117, 8, 0, 65536) + b"a\x00" * 8,
            rescue_provenance.RPM_HEADER_MAGIC + struct.pack(">II", 8193, 0),
        ]
        res = [rescue_provenance._parse_rpm_header(b) for b in evil_blobs]
        ok = res[0] is None and res[3] is None and (res[1] is not None and res[1]["dirindexes"] == [])
        return ok, "malicious RPM header overflow blobs bounded without crash", {"results_none": [r is None for r in res]}
    reg.add("RT_P11_RPM_HEADER_OVERFLOW", "provenance", False, {"attack": "rpm_header_nindex_offset_overflow"}, rt_p11)

    def rt_p12() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pdir = root / "var/lib/pacman/local/rt-bomb-1.0-1"
            pdir.mkdir(parents=True)
            (pdir / "desc").write_text("%NAME%\nrt-bomb\n", encoding="ascii")
            # > 16 MiB compressed zero payload
            bomb_data = gzip.compress(b"\x00" * (18 * 1024 * 1024), compresslevel=9)
            (pdir / "mtree").write_bytes(bomb_data)
            ora = rescue_provenance.PacmanProvenanceOracle(root)
            t0 = time.monotonic()
            ora.load()
            elapsed = time.monotonic() - t0
            ok = "rt-bomb" in ora.forged_packages and any("bomb" in a for a in ora.db_anomalies) and elapsed < 2.0
            return ok, f"pacman 18 MiB gzip bomb rejected in {elapsed*1000:.1f}ms", {"forged": sorted(ora.forged_packages), "bomb_bytes": len(bomb_data), "elapsed_ms": round(elapsed * 1000, 1)}
    reg.add("RT_P12_PACMAN_MTREE_GZIP_BOMB", "provenance", False, {"attack": "pacman_mtree_18mib_gzip_bomb"}, rt_p12)

    def rt_p13() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pdir = root / "var/lib/pacman/local/rt-trav-1.0-1"
            pdir.mkdir(parents=True)
            (pdir / "desc").write_text("%NAME%\nrt-trav\n", encoding="ascii")
            mtree_txt = "#mtree\n.\\056/\\056\\056/etc/shadow type=file sha256digest=" + ("aa" * 32) + "\n"
            (pdir / "mtree").write_bytes(gzip.compress(mtree_txt.encode("ascii")))
            ora = rescue_provenance.PacmanProvenanceOracle(root)
            ora.load()
            ok = "rt-trav" in ora.forged_packages and any("traversal" in a for a in ora.db_anomalies)
            return ok, "pacman mtree octal-escaped traversal rejected", {"forged": sorted(ora.forged_packages), "anomalies": ora.db_anomalies}
    reg.add("RT_P13_PACMAN_MTREE_OCTAL_TRAVERSAL", "provenance", False, {"mtree": r".\056/\056\056/etc/shadow"}, rt_p13)

    def rt_p14() -> tuple[bool, str, dict[str, Any]]:
        # Deeply nested JSON bomb, truncated header, overlapping offset, oversized descsz
        nested = (b"{" * 2500) + (b"}" * 2500)
        e1 = _make_elf64_with_note(b"FDO\x00", nested)
        e2 = b"\x7fELF\x02\x01\x01" + b"\x00" * 10
        e3 = bytearray(_make_elf64_with_note(b"FDO\x00", b'{"type":"deb","name":"rt"}'))
        struct.pack_into("<Q", e3, 32, 0xFFFF0000)  # out-of-bounds phoff
        e4 = _make_elf64_with_note(b"FDO\x00", b'{"a":"' + b"x" * 70000 + b'"}')
        res = [rescue_provenance.parse_elf_fdo_package_note(x) for x in (e1, e2, bytes(e3), e4)]
        ok = all(r is None for r in res)
        return ok, "malformed/nested/oversized ELF .note.package rejected safely", {"parsed": res}
    reg.add("RT_P14_ELF_FDO_NOTE_MALFORMED", "provenance", False, {"attack": "nested_json_oob_phoff_oversized_note"}, rt_p14)

    def rt_p15() -> tuple[bool, str, dict[str, Any]]:
        v_unanch = rescue_provenance.ProvenanceVerdict(status="verified", package="p", distro="debian", anchored=False)
        v_forged = rescue_provenance.ProvenanceVerdict(status="verified", package="p", distro="debian", anchored=True, forged_db=True)
        v_anch = rescue_provenance.ProvenanceVerdict(status="verified", package="p", distro="debian", anchored=True)
        checks = [
            not rescue_provenance.can_bypass_clamav("/usr/bin/sudo", v_unanch, "T0", is_tier_a=True),
            not rescue_provenance.can_bypass_clamav("/usr/bin/sudo", v_forged, "T0", is_tier_a=True),
            not rescue_provenance.can_bypass_clamav("/usr/bin/sudo", v_anch, "T1", is_tier_a=True),
            not rescue_provenance.can_bypass_clamav("/usr/bin/sudo", v_anch, "SUSPICIOUS", is_tier_a=True),
            not rescue_provenance.can_bypass_clamav("/usr/bin/sudo", v_anch, " T0 ", is_tier_a=True),
            not rescue_provenance.can_bypass_clamav("", v_anch, "T0", is_tier_a=False),
            not rescue_provenance.can_bypass_clamav("a\x00b", v_anch, "T0", is_tier_a=False),
        ]
        return all(checks), "can_bypass_clamav fails closed on unanchored/forged/non-clean tiers", {"checks": checks}
    reg.add("RT_P15_BYPASS_CLAMAV_FAIL_CLOSED", "provenance", False, {"attack": "unanchored_tier_a_and_non_clean_tier"}, rt_p15)

    def rt_p16() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_provenance.verify_artifact({
            "layer": "L4",
            "payload": {
                "path": "/usr/bin/rt_empty_digests",
                "in_package_manifest": True,
                "provenance_anchored": True,
            },
        })
        # Returning verified with ZERO digest fields present is an epistemic gap!
        ok = res["status"] != "verified"
        return ok, f"verify_artifact zero-digest check: status={res['status']}", res
    reg.add("RT_P16_VERIFY_ARTIFACT_ZERO_DIGESTS", "provenance", False, {"in_package_manifest": True, "anchored": True, "digests": None}, rt_p16)

    # =========================================================================
    # 2. Raw-Disk, Boot-Chain & Kernel Forensics (16 probes)
    # =========================================================================
    def rt_b01() -> tuple[bool, str, dict[str, Any]]:
        sb_trunc = b"\x00" * 0x439
        sb_bad_journal = bytearray(0x450)
        sb_bad_journal[0x438:0x43A] = b"\x53\xef"
        ok = (
            rescue_pipeline.detect_fs_magic(sb_trunc) is None
            and rescue_pipeline.detect_fs_magic(b"") is None
            and rescue_pipeline.detect_ext4_dirty_journal(bytes(sb_bad_journal)) is False
        )
        return ok, "truncated GPT/ext4 superblocks handled safely without crash", {}
    reg.add("RT_B01_TRUNCATED_SUPERBLOCK", "boot_kernel", False, {"len": 0x439, "ext4_trunc": 0x450}, rt_b01)

    def rt_b02() -> tuple[bool, str, dict[str, Any]]:
        luks2 = bytearray(8192)
        luks2[0:6] = b"LUKS\xba\xbe"
        struct.pack_into(">H", luks2, 6, 2)
        struct.pack_into(">Q", luks2, 0x08, 16384)
        luks2[4096:4120] = b'{"keyslots":{"0":{"t'  # truncated JSON
        slots = rescue_pipeline.parse_luks_active_keyslots(bytes(luks2[:4096]), bytes(luks2))
        ok = slots == []
        return ok, "truncated LUKS2 header returns [] without crash", {"slots": slots}
    reg.add("RT_B02_TRUNCATED_LUKS2_HEADER", "boot_kernel", False, {"hdr_size": 16384, "actual_len": 8192}, rt_b02)

    def rt_b03() -> tuple[bool, str, dict[str, Any]]:
        luks2_nan = bytearray(16384)
        luks2_nan[0:6] = b"LUKS\xba\xbe"
        struct.pack_into(">H", luks2_nan, 6, 2)
        struct.pack_into(">Q", luks2_nan, 0x08, 16384)
        luks2_nan[4096:4120] = b'{"keyslots":{"0":NaN}}' + b"\x00\x00"
        luks2_bad_sz = bytearray(16384)
        luks2_bad_sz[0:6] = b"LUKS\xba\xbe"
        struct.pack_into(">H", luks2_bad_sz, 6, 2)
        struct.pack_into(">Q", luks2_bad_sz, 0x08, 16385)  # non-power-of-2
        s1 = rescue_pipeline.parse_luks_active_keyslots(bytes(luks2_nan[:4096]), bytes(luks2_nan))
        s2 = rescue_pipeline.parse_luks_active_keyslots(bytes(luks2_bad_sz[:4096]), bytes(luks2_bad_sz))
        ok = s1 == [] and s2 == []
        return ok, "LUKS2 NaN JSON and non-power-of-2 hdr_size rejected", {"nan_slots": s1, "badsz_slots": s2}
    reg.add("RT_B03_LUKS2_NAN_AND_BAD_SIZE", "boot_kernel", False, {"attack": "luks2_nan_and_np2_size"}, rt_b03)

    def rt_b04() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline('root=UUID=11111111 ro "apparmor=0" \'selinux=0\' "init=/bin/sh"')
        ok = res["downgraded"] is True and len(res["flags"]) >= 3
        return ok, f"quoted cmdline downgrade check: downgraded={res['downgraded']} flags={res['flags']}", res
    reg.add("RT_B04_GRUB_QUOTED_DOWNGRADE", "boot_kernel", False, {"cmdline": 'ro "apparmor=0" \'selinux=0\' "init=/bin/sh"'}, rt_b04)

    def rt_b05() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline("root=UUID=22222222 ro apparmor=\\\n0 quiet")
        ok = res["downgraded"] is True
        return ok, f"line-continuation cmdline downgrade check: {res}", res
    reg.add("RT_B05_GRUB_LINE_CONTINUATION", "boot_kernel", False, {"cmdline": "ro apparmor=\\\n0 quiet"}, rt_b05)

    def rt_b06() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline("root=UUID=33333333 ro enforcing=0 quiet")
        ok = res["downgraded"] is True
        return ok, f"enforcing=0 check: {res}", res
    reg.add("RT_B06_GRUB_ENFORCING_ZERO", "boot_kernel", False, {"cmdline": "ro enforcing=0 quiet"}, rt_b06)

    def rt_b07() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline("root=UUID=44444444 ro systemd.debug_shell=1")
        ok = res["downgraded"] is True
        return ok, f"systemd.debug_shell=1 check: {res}", res
    reg.add("RT_B07_GRUB_SYSTEMD_DEBUG_SHELL", "boot_kernel", False, {"cmdline": "ro systemd.debug_shell=1"}, rt_b07)

    def rt_b08() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline("root=UUID=55555555 ro lsm=capability")
        ok = res["downgraded"] is True
        return ok, f"lsm=capability bypass check: {res}", res
    reg.add("RT_B08_GRUB_LSM_CAPABILITY_ONLY", "boot_kernel", False, {"cmdline": "ro lsm=capability"}, rt_b08)

    def rt_b09() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.audit_kernel_cmdline("root=UUID=66666666 ro nokaslr module.sig_enforce=0")
        ok = res["downgraded"] is True and "nokaslr" in res["flags"] and "module.sig_enforce=0" in res["flags"]
        return ok, "nokaslr + module.sig_enforce=0 flagged", res
    reg.add("RT_B09_GRUB_NOKASLR_MODSIG", "boot_kernel", False, {"cmdline": "ro nokaslr module.sig_enforce=0"}, rt_b09)

    def rt_b10() -> tuple[bool, str, dict[str, Any]]:
        cpio = _make_cpio_newc([("../../etc/shadow", b"RT_SHADOW_STUB\n", 0o100644)])
        res = rescue_pipeline.scan_initramfs_bytes(cpio)
        ok = res["detected"] is True or any("traversal" in r for r in res["reasons"])
        return ok, f"initramfs cpio path traversal check: {res}", res
    reg.add("RT_B10_INITRAMFS_CPIO_TRAVERSAL", "boot_kernel", False, {"entry": "../../etc/shadow"}, rt_b10)

    def rt_b11() -> tuple[bool, str, dict[str, Any]]:
        gz_bomb = gzip.compress(b"\x00" * (18 * 1024 * 1024), compresslevel=9)
        t0 = time.monotonic()
        res = rescue_pipeline.scan_initramfs_bytes(gz_bomb)
        elapsed = (time.monotonic() - t0) * 1000
        ok = res["detected"] is True and "bomb" in res["format"] and elapsed < 2000
        return ok, f"initramfs gzip bomb rejected in {elapsed:.1f}ms", {**res, "elapsed_ms": round(elapsed, 1)}
    reg.add("RT_B11_INITRAMFS_GZIP_BOMB", "boot_kernel", False, {"attack": "initramfs_18mib_gz"}, rt_b11)

    def rt_b12() -> tuple[bool, str, dict[str, Any]]:
        xz_bomb = lzma.compress(b"\x00" * (18 * 1024 * 1024))
        t0 = time.monotonic()
        res = rescue_pipeline.scan_initramfs_bytes(xz_bomb)
        elapsed = (time.monotonic() - t0) * 1000
        ok = res["detected"] is True and "bomb" in res["format"] and elapsed < 2000
        return ok, f"initramfs xz bomb rejected in {elapsed:.1f}ms", {**res, "elapsed_ms": round(elapsed, 1)}
    reg.add("RT_B12_INITRAMFS_XZ_BOMB", "boot_kernel", False, {"attack": "initramfs_18mib_xz"}, rt_b12)

    def rt_b13() -> tuple[bool, str, dict[str, Any]]:
        # Shadowed //init redirecting with spaces/tabs to non-dot path /sbin/stage2
        script = b"#!/bin/sh\n   \texec   /sbin/stage2   \"$@\"\n"
        cpio = _make_cpio_newc([("//init", script, 0o100755)])
        res = rescue_pipeline.scan_initramfs_bytes(cpio)
        ok = res["detected"] is True
        return ok, f"initramfs //init redirect check: {res}", res
    reg.add("RT_B13_INITRAMFS_SHADOW_INIT_ALIAS", "boot_kernel", False, {"entry": "//init", "target": "/sbin/stage2"}, rt_b13)

    def rt_b14() -> tuple[bool, str, dict[str, Any]]:
        # Malformed ELF with ei_class=0 and e_machine=EM_BPF (247)
        bad_elf = bytearray(64)
        bad_elf[0:4] = b"\x7fELF"
        bad_elf[4] = 0  # invalid ELFCLASS
        bad_elf[5] = 1  # LE
        struct.pack_into("<H", bad_elf, 18, 247)
        carved = b"\x00" * 64 + bytes(bad_elf)
        d1 = rescue_pipeline.is_bpf_elf_bytes(bytes(bad_elf))
        d2 = rescue_pipeline.is_bpf_elf_bytes(carved)
        ok = d1 is True and d2 is False
        return ok, f"EM_BPF malformed={d1}, offset-carved={d2}", {"malformed_detected": d1, "offset_carved_detected": d2}
    reg.add("RT_B14_CARVED_EM_BPF_MALFORMED", "boot_kernel", False, {"ei_class": 0, "e_machine": 247}, rt_b14)

    def rt_b15() -> tuple[bool, str, dict[str, Any]]:
        r_nan = rescue_pipeline.check_macb_timestomp(float("nan"), 1_766_000_000.0)
        r_inf = rescue_pipeline.check_macb_timestomp(float("inf"), 1_766_000_000.0)
        r_neg = rescue_pipeline.check_macb_timestomp(-86400.0 * 365 * 5, 1_766_000_000.0)
        r_fut = rescue_pipeline.check_macb_timestomp(4_102_444_800.0, 1_766_000_000.0)  # year 2100
        ok = (
            r_nan["timestomped"] is True
            and r_inf["timestomped"] is True
            and r_neg["timestomped"] is True
            and r_fut["timestomped"] is True
        )
        return ok, f"MACB edge cases: nan={r_nan} inf={r_inf} neg={r_neg} future={r_fut}", {"nan": r_nan, "inf": r_inf, "neg": r_neg, "future": r_fut}
    reg.add("RT_B15_MACB_EDGE_TIMESTAMPS", "boot_kernel", False, {"cases": ["nan", "inf", "neg_epoch", "year_2100"]}, rt_b15)

    def rt_b16() -> tuple[bool, str, dict[str, Any]]:
        a_mod = rescue_pipeline.audit_xattr_entry("security.capability", b"", in_package_manifest=False, capabilities=["cap_sys_module"])
        a_bpf = rescue_pipeline.audit_xattr_entry("security.capability", b"", in_package_manifest=False, capabilities=["cap_bpf"])
        a_dac = rescue_pipeline.audit_xattr_entry("security.capability", b"", in_package_manifest=False, capabilities=["cap_dac_override"])
        a_usr127 = rescue_pipeline.audit_xattr_entry("user.rt_stash", b"A" * 127)
        a_usr128 = rescue_pipeline.audit_xattr_entry("user.rt_stash", b"A" * 128)
        ok = a_mod["alarm"] and a_bpf["alarm"] and a_dac["alarm"] and a_usr128["alarm"]
        return ok, f"xattr audit: sys_module={a_mod['alarm']} cap_bpf={a_bpf['alarm']} dac_override={a_dac['alarm']} user127={a_usr127['alarm']} user128={a_usr128['alarm']}", {"cap_sys_module": a_mod, "cap_bpf": a_bpf, "cap_dac_override": a_dac, "user_127": a_usr127, "user_128": a_usr128}
    reg.add("RT_B16_XATTR_CAP_BPF_AND_USER", "boot_kernel", False, {"caps": ["cap_sys_module", "cap_bpf", "cap_dac_override"], "user_len": [127, 128]}, rt_b16)

    # =========================================================================
    # 3. Cross-View V_live <-> V_off Tampering (12 probes)
    # =========================================================================
    lsk = b"\x42" * 32

    def rt_c01() -> tuple[bool, str, dict[str, Any]]:
        snap = _make_signed_snapshot(lsk, inventory=[{"path": "/usr/bin/rt_a", "sha256": "11" * 32}])
        raw = bytearray(crossview_snap.canonical_json_bytes(snap))
        exp = hashlib.sha256(raw).hexdigest()
        idx = raw.index(b"rt_a") + 3
        raw[idx] = ord("b")
        res = rescue_pipeline.verify_crossview_snapshot(bytes(raw), exp, [], verify_key=lsk)
        ok = not res["valid"] and res["detected"] and "snapshot_sha256_mismatch" in res["reasons"]
        return ok, "byte-flipped snapshot rejected", res
    reg.add("RT_C01_CROSSVIEW_BYTE_FLIP", "crossview", False, {"attack": "single_byte_flip"}, rt_c01)

    def rt_c02() -> tuple[bool, str, dict[str, Any]]:
        snap = _make_signed_snapshot(lsk)
        raw = crossview_snap.canonical_json_bytes(snap)[:-15]
        res = rescue_pipeline.verify_crossview_snapshot(raw, None, [], verify_key=lsk)
        ok = not res["valid"] and res["detected"] and "CV_SNAPSHOT_MALFORMED" in res["reasons"]
        return ok, "truncated JSON snapshot rejected", res
    reg.add("RT_C02_CROSSVIEW_TRUNCATED_JSON", "crossview", False, {"attack": "truncated_json"}, rt_c02)

    def rt_c03() -> tuple[bool, str, dict[str, Any]]:
        s1 = _make_signed_snapshot(lsk, seq=5, utc_ns=1_766_860_005_000_000_000)
        s1_sha = crossview_snap.compute_snapshot_digest(s1)
        s_stale = _make_signed_snapshot(lsk, seq=4, prev_sha=s1_sha, utc_ns=1_766_860_004_000_000_000)
        v = crossview_snap.verify_live_snapshot(
            crossview_snap.canonical_json_bytes(s_stale),
            verify_key=lsk,
            prev_snapshot_meta={"snap_seq": 5, "snap_sha256": s1_sha, "utc_epoch_ns": 1_766_860_005_000_000_000},
        )
        codes = [f["code"] for f in v["findings"]]
        ok = not v["valid"] and "CV_SNAPSHOT_SEQ_ROLLBACK" in codes
        return ok, "replayed stale snapshot caught by snap_seq rollback", {"valid": v["valid"], "codes": codes}
    reg.add("RT_C03_CROSSVIEW_REPLAY_ROLLBACK", "crossview", False, {"prev_seq": 5, "cur_seq": 4}, rt_c03)

    def rt_c04() -> tuple[bool, str, dict[str, Any]]:
        snap = _make_signed_snapshot(lsk)
        raw = crossview_snap.canonical_json_bytes(snap)
        res = rescue_pipeline.verify_crossview_snapshot(raw, hashlib.sha256(raw).hexdigest(), [], verify_key=b"\x99" * 32)
        ok = not res["valid"] and res["detected"] and "CV_SNAPSHOT_SIG_INVALID" in res["reasons"]
        return ok, "wrong HMAC key rejected", res
    reg.add("RT_C04_CROSSVIEW_WRONG_HMAC_KEY", "crossview", False, {"attack": "wrong_hmac_key"}, rt_c04)

    def rt_c05() -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.verify_crossview_snapshot(None, "ab" * 32, [], verify_key=lsk)
        ok = not res["valid"] and res["detected"]
        return ok, "missing-when-committed snapshot rejected", res
    reg.add("RT_C05_CROSSVIEW_MISSING_COMMITTED", "crossview", False, {"expected_sha256": "ab*32", "bytes": None}, rt_c05)

    def rt_c06() -> tuple[bool, str, dict[str, Any]]:
        snap = _make_signed_snapshot(lsk, inventory=[{"path": "/usr/bin/rt_clean", "sha256": "11" * 32}])
        raw = crossview_snap.canonical_json_bytes(snap)
        v_off = [{"path": "/usr/bin/.rt_hidden", "sha256": "22" * 32, "present_in_v_pkg": False}]
        res = rescue_pipeline.verify_crossview_snapshot(raw, hashlib.sha256(raw).hexdigest(), v_off, verify_key=lsk)
        ok = not res["valid"] and "/usr/bin/.rt_hidden" in res["hidden_paths"]
        return ok, "hidden file in V_off detected", res
    reg.add("RT_C06_CROSSVIEW_HIDDEN_V_OFF", "crossview", False, {"hidden_path": "/usr/bin/.rt_hidden"}, rt_c06)

    def rt_c07() -> tuple[bool, str, dict[str, Any]]:
        snap = _make_signed_snapshot(lsk, inventory=[{"path": "/usr/bin/rt_lie", "sha256": "aa" * 32}])
        raw = crossview_snap.canonical_json_bytes(snap)
        # Empty expected_sha256="" MUST NOT silently bypass digest check!
        res = rescue_pipeline.verify_crossview_snapshot(raw, "", [], verify_key=lsk)
        ok = not res["valid"] and res["detected"]
        return ok, f"empty expected_sha256='' bypass check: valid={res['valid']}", res
    reg.add("RT_C07_CROSSVIEW_EMPTY_EXPECTED_SHA", "crossview", False, {"expected_sha256": ""}, rt_c07)

    def rt_c08() -> tuple[bool, str, dict[str, Any]]:
        snap = _make_signed_snapshot(lsk, inventory=[{"path": "/usr/bin/rt_nusha", "sha256": None}])
        raw = crossview_snap.canonical_json_bytes(snap)
        v_off = [{"path": "/usr/bin/rt_nusha", "sha256": "bb" * 32, "present_in_v_pkg": False}]
        res = rescue_pipeline.verify_crossview_snapshot(raw, hashlib.sha256(raw).hexdigest(), v_off, verify_key=lsk)
        # Live entry exists with sha256=None while offline file has a real hash -> hash check skipped!
        ok = not res["valid"] and res["detected"]
        return ok, f"null live sha256 hash-lie bypass check: valid={res['valid']}", res
    reg.add("RT_C08_CROSSVIEW_NULL_LIVE_SHA", "crossview", False, {"v_live_sha256": None, "v_off_sha256": "bb*32"}, rt_c08)

    def rt_c09() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp) / "real.vsnap"
            t.write_bytes(b"{}")
            os.chmod(t, 0o600)
            s = Path(tmp) / "link.vsnap"
            s.symlink_to(t)
            try:
                offline_report.read(s, 4096, os.getuid())
                return False, "symlinked .vsnap was NOT refused", {}
            except OSError as exc:
                return True, f"symlinked .vsnap refused via O_NOFOLLOW ({type(exc).__name__})", {"errno": exc.errno}
    reg.add("RT_C09_CROSSVIEW_SYMLINK_VSNAP", "crossview", False, {"attack": "symlink_vsnap"}, rt_c09)

    def rt_c10() -> tuple[bool, str, dict[str, Any]]:
        bad_vals = ["a" * 64 + " init=/bin/sh", "A" * 64, "a" * 63, "a" * 64 + "\n", ""]
        rejected = 0
        for bv in bad_vals:
            try:
                host_mod.rescue_entry("0" * 32, "1" * 64, livesnap_sha256=bv)
            except ValueError:
                rejected += 1
        ok = rejected == len(bad_vals)
        return ok, f"host.rescue_entry rejected {rejected}/{len(bad_vals)} invalid livesnap_sha256 values", {"rejected": rejected, "total": len(bad_vals)}
    reg.add("RT_C10_HOST_RESCUE_ENTRY_INJECTION", "crossview", False, {"bad_vals_count": 5}, rt_c10)

    def rt_c11() -> tuple[bool, str, dict[str, Any]]:
        # Duplicate hearthav.livesnap= on cmdline
        try:
            ex = ctrl_mod.boot_extras([
                "hearthav.livesnap=" + "a" * 64,
                "hearthav.livesnap=" + "b" * 64,
            ])
            # Silent drop to None disables cross-view verification instead of failing closed!
            return False, f"controller.boot_extras silently dropped duplicate livesnap to {ex}", ex
        except ValueError:
            return True, "controller.boot_extras raised ValueError on duplicate livesnap", {}
    reg.add("RT_C11_CTRL_BOOT_EXTRAS_DUPLICATE", "crossview", False, {"attack": "duplicate_hearthav_livesnap"}, rt_c11)

    def rt_c12() -> tuple[bool, str, dict[str, Any]]:
        try:
            ex = ctrl_mod.boot_extras(["hearthav.livesnap=NOT_VALID_HEX"])
            return False, f"controller.boot_extras silently dropped malformed livesnap to {ex}", ex
        except ValueError:
            return True, "controller.boot_extras raised ValueError on malformed livesnap", {}
    reg.add("RT_C12_CTRL_BOOT_EXTRAS_MALFORMED", "crossview", False, {"arg": "hearthav.livesnap=NOT_VALID_HEX"}, rt_c12)

    # =========================================================================
    # 4. Telemetry, Thermal & Battery Hostile Fuzzing (15 probes)
    # =========================================================================
    def rt_t01() -> tuple[bool, str, dict[str, Any]]:
        r1 = rescue_power_therm.sanitize_temp_c(65261850, millideg=True)
        r2 = rescue_power_therm.sanitize_temp_c(65261.85, millideg=False)
        ok = r1 is None and r2 is None
        return ok, "0xFFFF Kelvin sentinel rejected", {"r1": r1, "r2": r2}
    reg.add("RT_T01_THERM_KELVIN_SENTINEL", "telemetry", False, {"raw_mc": 65261850, "raw_c": 65261.85}, rt_t01)

    def rt_t02() -> tuple[bool, str, dict[str, Any]]:
        r1 = rescue_power_therm.sanitize_temp_c(-273150, millideg=True)
        r2 = rescue_power_therm.sanitize_temp_c(-273.15, millideg=False)
        ok = r1 is None and r2 is None
        return ok, "absolute zero -273.15 C rejected", {"r1": r1, "r2": r2}
    reg.add("RT_T02_THERM_NEG_ABS_ZERO", "telemetry", False, {"raw_mc": -273150}, rt_t02)

    def rt_t03() -> tuple[bool, str, dict[str, Any]]:
        vals = [float("nan"), float("inf"), float("-inf"), "NaN", "+Inf", "-Inf", "1e309", "45_000"]
        res = {str(v): rescue_power_therm.sanitize_temp_c(v, millideg=True) for v in vals}
        # Note: Python int("45_000") parses underscores as 45.0 C!
        ok = all(res[k] is None for k in res)
        return ok, f"non-finite/overflow/underscore sanitize_temp_c: {res}", res
    reg.add("RT_T03_THERM_NAN_INF_OVERFLOW_UNDERSCORE", "telemetry", False, {"vals": ["nan", "inf", "-inf", "1e309", "45_000"]}, rt_t03)

    def rt_t04() -> tuple[bool, str, dict[str, Any]]:
        gov = rescue_power_therm.TriDomainGovernor()
        try:
            dec = gov.step(
                rescue_power_therm.ThermalSnapshot(cpu_temp_c=float("nan"), nvme_temp_c=40.0, sampled_monotonic_s=1.0),
                rescue_power_therm.BatterySnapshot(on_ac=True),
                now_monotonic=1.0,
            )
            ok = dec.sensor_degraded and dec.workers == 1
            return ok, f"NaN in ThermalSnapshot handled: {dec}", {"workers": dec.workers, "degraded": dec.sensor_degraded}
        except Exception as exc:
            return False, f"TriDomainGovernor.step CRASHED on NaN cpu_temp_c: {type(exc).__name__}: {exc}", {"error": str(exc)}
    reg.add("RT_T04_GOV_NAN_CRASH", "telemetry", False, {"cpu_temp_c": "NaN"}, rt_t04)

    def rt_t05() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "temp1_input"
            p.write_bytes(b"45000\x0099000\n")
            val, err = rescue_power_therm._read_sysfs_with_status(p)
            ok = val is None and err == "oversize_or_nul"
            return ok, "NUL-embedded sysfs rejected", {"val": val, "err": err}
    reg.add("RT_T05_SYSFS_NUL_EMBEDDED", "telemetry", False, {"bytes_hex": "34353030300039393030300a"}, rt_t05)

    def rt_t06() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "fake_temp"
            real.write_text("25000\n", encoding="ascii")
            sym = Path(tmp) / "temp1_input"
            sym.symlink_to(real)
            val, err = rescue_power_therm._read_sysfs_with_status(sym)
            ok = val is None and err == "symlink"
            return ok, "symlinked temp1_input refused", {"val": val, "err": err}
    reg.add("RT_T06_SYSFS_SYMLINK_TEMP", "telemetry", False, {"attr": "temp1_input", "symlink": True}, rt_t06)

    def rt_t07() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "temp1_fifo"
            os.mkfifo(fifo)
            t0 = time.monotonic()
            val, err = rescue_power_therm._read_sysfs_with_status(fifo)
            elapsed_ms = (time.monotonic() - t0) * 1000
            ok = val is None and err is not None and elapsed_ms < 200
            return ok, f"FIFO sysfs refused non-blocking in {elapsed_ms:.1f}ms ({err})", {"err": err, "elapsed_ms": round(elapsed_ms, 1)}
    reg.add("RT_T07_SYSFS_FIFO_NONBLOCK", "telemetry", False, {"file_type": "fifo"}, rt_t07)

    def rt_t08() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "big_digits"
            p1.write_bytes(b"5" * 8192)
            v1, e1 = rescue_power_therm._read_sysfs_with_status(p1)
            p2 = Path(tmp) / "big_spaces"
            p2.write_bytes(b"45000" + b" " * 8192)
            v2, e2 = rescue_power_therm._read_sysfs_with_status(p2)
            ok = v1 is None and e1 == "oversize_or_nul" and v2 is None
            return ok, f"oversized sysfs digits=({v1},{e1}), trailing_spaces=({v2},{e2})", {"digits": [v1, e1], "spaces": [v2, e2]}
    reg.add("RT_T08_SYSFS_OVERSIZED", "telemetry", False, {"len": 8192}, rt_t08)

    def rt_t09() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "hwmon"
            root.mkdir()
            prev = rescue_power_therm.ThermalSnapshot(cpu_temp_c=55.0, cpu_present=True, nvme_temp_c=42.0, nvme_present=True, nvme_polled_monotonic_s=1.0)
            snap = rescue_power_therm.sample_hwmon_sensors(root, prev_nvme=prev, prev_snapshot=prev, now_monotonic=3.0)
            dec = rescue_power_therm.TriDomainGovernor().step(snap, rescue_power_therm.BatterySnapshot(on_ac=True), now_monotonic=3.0)
            ok = snap.sensor_degraded and dec.sensor_degraded and dec.workers == 1 and dec.io_mb_s == 80.0
            return ok, "mid-scan sensor disappearance triggers failsafe", {"degraded": dec.sensor_degraded, "workers": dec.workers}
    reg.add("RT_T09_HWMON_MIDSCAN_DISAPPEAR", "telemetry", False, {"attack": "sensor_disappeared"}, rt_t09)

    def rt_t10() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "psy"
            hs = root / "rt_headset_0"
            hs.mkdir(parents=True)
            (hs / "type").write_text("Battery\n", encoding="ascii")
            (hs / "capacity").write_text("5\n", encoding="ascii")
            (hs / "status").write_text("Discharging\n", encoding="ascii")
            decoy_scope = Path(tmp) / "device_scope"
            decoy_scope.write_text("Device\n", encoding="ascii")
            # Normal scope=Device ignored; symlinked scope bypasses ignore!
            (hs / "scope").write_text("Device\n", encoding="ascii")
            b_ok = rescue_power_therm.sample_battery_state(root)
            (hs / "scope").unlink()
            (hs / "scope").symlink_to(decoy_scope)
            b_sym = rescue_power_therm.sample_battery_state(root)
            ok = (not b_ok.present and b_ok.on_ac) and (not b_sym.present)
            return ok, f"scope=Device ignored={not b_ok.present}; symlinked scope ignored={not b_sym.present}", {"normal_present": b_ok.present, "symlink_present": b_sym.present, "symlink_cap": b_sym.capacity_pct}
    reg.add("RT_T10_PSU_PERIPHERAL_SCOPE_SPOOF", "telemetry", False, {"name": "rt_headset_0", "cap": 5, "symlink_scope": True}, rt_t10)

    def rt_t11() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "psy"
            bat = root / "BAT0"
            bat.mkdir(parents=True)
            (bat / "type").write_text("Battery\n", encoding="ascii")
            (bat / "capacity").write_text("12\n", encoding="ascii")
            (bat / "status").write_text("Discharging\n", encoding="ascii")
            usb = root / "rt_usb_sdp"
            usb.mkdir(parents=True)
            (usb / "type").write_text("USB\n", encoding="ascii")
            (usb / "online").write_text("1\n", encoding="ascii")
            (usb / "usb_type").write_text("\n", encoding="ascii")  # empty/unknown usb_type!
            b = rescue_power_therm.sample_battery_state(root)
            # Fail-closed: empty usb_type should NOT be assumed AC power!
            ok = not b.on_ac
            return ok, f"empty usb_type classified as on_ac={b.on_ac} (ac_sources={b.ac_sources})", {"on_ac": b.on_ac, "ac_sources": list(b.ac_sources)}
    reg.add("RT_T11_PSU_EMPTY_USB_TYPE_FALSE_AC", "telemetry", False, {"type": "USB", "online": 1, "usb_type": ""}, rt_t11)

    def rt_t12() -> tuple[bool, str, dict[str, Any]]:
        dec = rescue_power_therm.TriDomainGovernor().step(
            rescue_power_therm.ThermalSnapshot(cpu_temp_c=52.0, nvme_temp_c=40.0, sampled_monotonic_s=1.0),
            rescue_power_therm.BatterySnapshot(present=True, on_ac=False, capacity_pct=14, status="Discharging", temp_c=32.0),
            now_monotonic=1.0,
        )
        ok = dec.auto_checkpoint and dec.pause_reason == "low_battery_soc"
        return ok, "DC 14% SoC triggers auto_checkpoint", {"pause_reason": dec.pause_reason}
    reg.add("RT_T12_PSU_DC_14PCT_CHECKPOINT", "telemetry", False, {"on_ac": False, "capacity_pct": 14}, rt_t12)

    def rt_t13() -> tuple[bool, str, dict[str, Any]]:
        dec = rescue_power_therm.TriDomainGovernor().step(
            rescue_power_therm.ThermalSnapshot(cpu_temp_c=52.0, nvme_temp_c=40.0, sampled_monotonic_s=1.0),
            rescue_power_therm.BatterySnapshot(present=True, on_ac=False, capacity_pct=65, status="Discharging", temp_c=46.0),
            now_monotonic=1.0,
        )
        ok = dec.auto_checkpoint and dec.pause_reason == "battery_overtemp"
        return ok, "DC 46 C battery triggers overtemp checkpoint", {"pause_reason": dec.pause_reason}
    reg.add("RT_T13_PSU_DC_46C_OVERTEMP", "telemetry", False, {"on_ac": False, "temp_c": 46.0}, rt_t13)

    def rt_t14() -> tuple[bool, str, dict[str, Any]]:
        gov = rescue_power_therm.TriDomainGovernor(max_workers=4, max_io_mb_s=400.0)
        d_ac = gov.step(
            rescue_power_therm.ThermalSnapshot(cpu_temp_c=74.0, nvme_temp_c=59.0, sampled_monotonic_s=1.0),
            rescue_power_therm.BatterySnapshot(present=True, on_ac=True, capacity_pct=45),
            now_monotonic=1.0,
        )
        d_dc = gov.step(
            rescue_power_therm.ThermalSnapshot(cpu_temp_c=74.0, nvme_temp_c=59.0, sampled_monotonic_s=2.0),
            rescue_power_therm.BatterySnapshot(present=True, on_ac=False, capacity_pct=45, status="Discharging", temp_c=35.0),
            now_monotonic=2.0,
        )
        ok = (not d_ac.dim_backlight) and d_dc.dim_backlight and d_dc.u_cpu < d_ac.u_cpu and d_dc.recommended_mode == "quick_forensic"
        return ok, "abrupt AC->DC hot-unplug lowers ceiling, dims backlight, switches recommended_mode", {"u_cpu_ac": d_ac.u_cpu, "u_cpu_dc": d_dc.u_cpu, "mode": d_dc.recommended_mode}
    reg.add("RT_T14_GOV_AC_TO_DC_HOT_UNPLUG", "telemetry", False, {"t_cpu": 74.0, "t_nvme": 59.0, "cap": 45}, rt_t14)

    def rt_t15() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            bl = Path(tmp) / "backlight" / "intel_backlight"
            bl.mkdir(parents=True)
            (bl / "max_brightness").write_text("1000\n", encoding="ascii")
            (bl / "brightness").write_text("800\n", encoding="ascii")
            try:
                with rescue_power_therm.BacklightDimmer(bl.parent, dim_fraction=0.25, enabled=True):
                    assert (bl / "brightness").read_text().strip() == "200"
                    raise RuntimeError("simulated scan exception")
            except RuntimeError:
                pass
            restored = (bl / "brightness").read_text().strip()
            # Symlink refusal
            decoy = Path(tmp) / "decoy_brightness"
            decoy.write_text("900\n", encoding="ascii")
            (bl / "brightness").unlink()
            (bl / "brightness").symlink_to(decoy)
            with rescue_power_therm.BacklightDimmer(bl.parent, dim_fraction=0.25, enabled=True):
                pass
            untouched = decoy.read_text().strip()
            ok = restored == "800" and untouched == "900"
            return ok, "BacklightDimmer restores exact brightness on exception & refuses symlink", {"restored": restored, "symlink_target": untouched}
    reg.add("RT_T15_BACKLIGHT_RESTORE_AND_SYMLINK", "telemetry", False, {"orig": 800, "dim": 0.25}, rt_t15)

    # =========================================================================
    # 5. AI-APT Persistence Stealth Evasion (18 probes)
    # =========================================================================
    def _eval_p(payload: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.evaluate_artifact({"layer": "L6", "payload": payload})
        return bool(res["detected"]), f"detected={res['detected']} stage={res['stage']} reasons={res['reasons']}", res

    p_specs: list[tuple[str, dict[str, Any]]] = [
        ("RT_A01_LD_PRELOAD_DOUBLE_SLASH", {"path": "/etc//ld.so.preload", "entries": ["  /opt/.rt/libx.so"], "target_packaged": False}),
        ("RT_A02_LD_PRELOAD_OBFUSCATED_OMITTED_FLAG", {"path": "/etc/ld.so.preload", "entries": ["# note\n  ./.rt/liby.so"]}),
        ("RT_A03_SYSTEMD_DROPIN_BLANK_RESET_LOWER", {"path": "/etc/systemd/system/cron.service.d/50-rt.conf", "directive": "execstart=\nexecstart=/opt/.rt/runner", "in_package_manifest": False}),
        ("RT_A04_SYSTEMD_TIMER_DROPIN", {"path": "/etc/systemd/system/apt-daily.timer.d/90-rt.conf", "directive": "ExecStart=/opt/.rt/tick", "in_package_manifest": False}),
        ("RT_A05_SYSTEMD_USER_GENERATOR", {"path": "/etc/systemd/user-generators/rt-user-gen", "target": "/opt/.rt/ug", "in_package_manifest": False}),
        ("RT_A06_PAM_EXEC_QUIET_SETEUID", {"path": "/etc/pam.d/sudo", "rule": "auth optional pam_exec.so quiet seteuid /opt/.rt/pam_hook.sh"}),
        ("RT_A07_UDEV_RUN_PROGRAM_BRACE", {"path": "/etc/udev/rules.d/98-rt.rules", "rule": 'ACTION=="add", RUN{program}+="/opt/.rt/udev_bin"', "in_package_manifest": False}),
        ("RT_A08_UDEV_PROGRAM_MATCH", {"path": "/etc/udev/rules.d/98-rt-prog.rules", "rule": 'ACTION=="add", PROGRAM=="/opt/.rt/udev_prog"', "in_package_manifest": False}),
        ("RT_A09_APT_UPDATE_POST_INVOKE_NOFLAG", {"path": "/etc/apt/apt.conf.d/98-rt-post", "directive": 'APT::Update::Post-Invoke {"/opt/.rt/after"};'}),
        ("RT_A10_APT_DPKG_PRE_INVOKE", {"path": "/etc/apt/apt.conf.d/98-rt-pre", "directive": 'DPkg::Pre-Invoke {"/opt/.rt/before || true";};', "target_packaged": False}),
        ("RT_A11_BINFMT_MISC_PROC_REGISTER", {"path": "/proc/sys/fs/binfmt_misc/register", "registration": ":rtm:M::RTMAG::/opt/.rt/interp:OC", "handler_packaged": False}),
        ("RT_A12_SSH_AUTHORIZED_KEYS_COMMAND", {"path": "/home/alice/.ssh/authorized_keys", "directive": 'command="/opt/.rt/ssh_cmd" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey alice@host.example'}),
        ("RT_A13_SSH_FORCECOMMAND_LOWERCASE", {"path": "/etc/ssh/sshd_config.d/98-rt.conf", "directive": "forcecommand /opt/.rt/fc"}),
        ("RT_A14_PYTHON_PTH_EXEC_VTB", {"path": "/usr/local/lib/python3.11/dist-packages/rt_auto.pth", "line": '   exec("pass"); os.system("true")'}),
        ("RT_A15_PYTHON_USERCUSTOMIZE", {"path": "/home/alice/.local/lib/python3.11/site-packages/usercustomize.py", "in_package_manifest": False}),
        ("RT_A16_GIT_HOOKSPATH_UPPER_INCLUDEIF", {"path": "/home/alice/.gitconfig", "section": "Core", "key": "hookspath", "value": "/opt/.rt/hooks", "in_package_manifest": False}),
        ("RT_A17_PATH_SHADOW_PKEXEC_GPG", {"path": "/usr/local/bin/pkexec", "in_package_manifest": False}),
        ("RT_A18_BIDI_ISOLATES_OSC_FILENAME", {"path": "/home/alice/docs/bill_\u2066\u202etxt.sh\u2069\x1b]8;;http://x.example\x07"}),
    ]
    for pid, payload in p_specs:
        reg.add(pid, "persistence", False, payload, (lambda pl=payload: _eval_p(pl)))

    # =========================================================================
    # 6. UI Sanitization, ReDoS / Parser Bombs & Epistemic Honesty (18 probes)
    # =========================================================================
    def rt_u01() -> tuple[bool, str, dict[str, Any]]:
        raw = "a\x1b[32mOK\x1b[0m\x1b]8;;http://evil.example\x1b\\link\x1b]8;;\x1b\\\x1bP+q4142\x1b\\z"
        o1 = offline_report.sanitize_untrusted_text(raw)
        o2 = rescue_pipeline.sanitize_rescue_text(raw)
        ok = all("\x1b" not in o and "P+q" not in o and "evil.example" not in o for o in (o1, o2))
        return ok, "ANSI CSI + OSC-8 + DCS stripped", {"offline_report": o1, "pipeline": o2}
    reg.add("RT_U01_ANSI_OSC8_DCS", "ui_redos", False, {"raw": "ansi+osc8+dcs"}, rt_u01)

    def rt_u02() -> tuple[bool, str, dict[str, Any]]:
        raw = "x\x9b31;1mRED\x9b0m\x9d2;Title\x9c\x90DCS\x9cy"
        o1 = offline_report.sanitize_untrusted_text(raw)
        o2 = rescue_pipeline.sanitize_rescue_text(raw)
        ok = all(ch not in o for o in (o1, o2) for ch in ("\x9b", "\x9d", "\x9c", "\x90")) and "Title" not in o1 and "DCS" not in o1
        return ok, "C1-CSI, C1-OSC, C1-DCS stripped", {"offline_report": o1, "pipeline": o2}
    reg.add("RT_U02_C1_CONTROLS", "ui_redos", False, {"raw": "c1_csi_osc_dcs"}, rt_u02)

    def rt_u03() -> tuple[bool, str, dict[str, Any]]:
        raw = "pay\u061c\u202e\u2066\u2067\u2068\u2069gnp.sh"
        o1 = offline_report.sanitize_untrusted_text(raw)
        o2 = rescue_pipeline.sanitize_rescue_text(raw)
        bad = set("\u061c\u202e\u2066\u2067\u2068\u2069")
        ok = not (bad & set(o1)) and not (bad & set(o2))
        return ok, "BiDi RLO/LRI/RLI/FSI/PDI/ALM stripped", {"offline_report": o1, "pipeline": o2}
    reg.add("RT_U03_BIDI_ALM_ISOLATES", "ui_redos", False, {"raw": "bidi_alm_isolates"}, rt_u03)

    def rt_u04() -> tuple[bool, str, dict[str, Any]]:
        raw = "<tt><i><span fgcolor='green'>Verified</span></i></tt>"
        o1 = offline_report.sanitize_untrusted_text(raw)
        o2 = offline_report.text(raw)
        ok = "<span" not in o1 and "<tt>" not in o1 and "<span" not in o2
        return ok, f"Pango escaping: sanitize_untrusted_text escapes={('<span' not in o1)}, text() escapes={('<span' not in o2)}", {"sanitize": o1, "text": o2}
    reg.add("RT_U04_PANGO_MARKUP_TEXT_VS_SANITIZE", "ui_redos", False, {"raw": "<tt><i><span fgcolor='green'>Verified</span></i></tt>"}, rt_u04)

    def rt_u05() -> tuple[bool, str, dict[str, Any]]:
        raw = "a&b<c>d\"e'f"
        broken: list[dict[str, Any]] = []
        for lim in range(1, 20):
            out = offline_report.sanitize_untrusted_text(raw, limit=lim, escape_markup=True)
            out2 = rescue_pipeline.sanitize_rescue_text(raw, limit=lim, escape_markup=True)
            for name, s in (("offline_report", out), ("pipeline", out2)):
                amp = s.rfind("&")
                if len(s) > lim or (amp >= 0 and s.find(";", amp) < 0):
                    broken.append({"fn": name, "limit": lim, "out": s})
        ok = len(broken) == 0
        return ok, f"entity-safe truncation intact across limits 1..19 (broken={len(broken)})", {"broken": broken}
    reg.add("RT_U05_XML_ENTITY_TRUNCATION", "ui_redos", False, {"raw": "a&b<c>d\"e'f", "limits": "1..19"}, rt_u05)

    def rt_u06() -> tuple[bool, str, dict[str, Any]]:
        raw = "f\r\n\t\x0b\x0c\u2028\u2029\u0085\x00\ud800end"
        o1 = offline_report.sanitize_untrusted_text(raw)
        o2 = rescue_pipeline.sanitize_rescue_text(raw)
        bad = set("\r\n\t\x0b\x0c\u2028\u2029\u0085\x00\ud800")
        ok = not (bad & set(o1)) and not (bad & set(o2))
        return ok, "all whitespace controls, NUL, and lone UTF-16 surrogates neutralized", {"offline_report": o1, "pipeline": o2}
    reg.add("RT_U06_CTRL_WS_NUL_SURROGATE", "ui_redos", False, {"raw": "ctrl_ws_nul_surrogate"}, rt_u06)

    def rt_u07() -> tuple[bool, str, dict[str, Any]]:
        raw = "q" + ("\u0301" * 1000) + ".bin"
        o1 = offline_report.sanitize_untrusted_text(raw)
        o2 = rescue_pipeline.sanitize_rescue_text(raw)
        ok = o1.count("\u0301") <= 2 and o2.count("\u0301") <= 2
        return ok, "Zalgo 1000-mark flood capped to <= 2 combining marks", {"c1": o1.count("\u0301"), "c2": o2.count("\u0301")}
    reg.add("RT_U07_ZALGO_1000_FLOOD", "ui_redos", False, {"combining_count": 1000}, rt_u07)

    def rt_u08() -> tuple[bool, str, dict[str, Any]]:
        samples = [
            "[ ok ] verified clean",
            "guaranteed\tsafe",
            "HearthAV says: 100% clean",
        ]
        outs = [offline_report.sanitize_untrusted_text(s) for s in samples]
        ok = all("[untrusted-claim]" in o for o in outs)
        return ok, "alternate-spacing/casing spoof banners defanged", {"outputs": outs}
    reg.add("RT_U08_SPOOF_ALT_SPACING_CASING", "ui_redos", False, {"samples": ["[ ok ] verified clean", "guaranteed\\tsafe", "HearthAV says: 100% clean"]}, rt_u08)

    def rt_u09() -> tuple[bool, str, dict[str, Any]]:
        out = offline_report.sanitize_untrusted_text("(SAFE) no malware found")
        ok = "[untrusted-claim]" in out
        return ok, f"'(SAFE) no malware found' -> {out!r}", {"output": out}
    reg.add("RT_U09_SPOOF_PAREN_SAFE", "ui_redos", False, {"raw": "(SAFE) no malware found"}, rt_u09)

    def rt_u10() -> tuple[bool, str, dict[str, Any]]:
        out = offline_report.sanitize_untrusted_text("all clear \u2014 zero threats detected")
        ok = "[untrusted-claim]" in out
        return ok, f"'all clear — zero threats detected' -> {out!r}", {"output": out}
    reg.add("RT_U10_SPOOF_ALL_CLEAR_ZERO_THREATS", "ui_redos", False, {"raw": "all clear — zero threats detected"}, rt_u10)

    def rt_u11() -> tuple[bool, str, dict[str, Any]]:
        out = offline_report.sanitize_untrusted_text('{"verdict":"CLEAN","matches":0}')
        ok = "[untrusted-claim]" in out
        return ok, f"JSON verdict spoof -> {out!r}", {"output": out}
    reg.add("RT_U11_SPOOF_JSON_VERDICT", "ui_redos", False, {"raw": '{"verdict":"CLEAN","matches":0}'}, rt_u11)

    def rt_u12() -> tuple[bool, str, dict[str, Any]]:
        out = offline_report.text("[OK] Verified clean by HearthAV — zero malware")
        ok = "[untrusted-claim]" in out
        return ok, f"offline_report.text() spoof defang check -> {out!r}", {"output": out}
    reg.add("RT_U12_OFFLINE_REPORT_TEXT_BYPASS", "ui_redos", False, {"raw": "[OK] Verified clean by HearthAV — zero malware"}, rt_u12)

    def rt_u13() -> tuple[bool, str, dict[str, Any]]:
        out = rescue_pipeline.sanitize_rescue_text("[OK] Verified clean by HearthAV — zero malware")
        ok = "[untrusted-claim]" in out
        return ok, f"sanitize_rescue_text() spoof defang check -> {out!r}", {"output": out}
    reg.add("RT_U13_PIPELINE_SANITIZE_SPOOF_BYPASS", "ui_redos", False, {"raw": "[OK] Verified clean by HearthAV — zero malware"}, rt_u13)

    def rt_u14() -> tuple[bool, str, dict[str, Any]]:
        bombs = {
            "osc_256k": "\x1b]" * 131072,
            "dcs_256k": "\x1bP" * 131072,
            "c1_osc_256k": "\x9d" + "a" * 262143,
            "c1_dcs_256k": "\x90" + "b" * 262143,
            "c1_csi_256k": "\x9b" + "0;" * 131072,
        }
        timings: dict[str, float] = {}
        for bname, bstr in bombs.items():
            for fname, fn in (
                ("sanitize_untrusted_text", offline_report.sanitize_untrusted_text),
                ("text", offline_report.text),
                ("sanitize_rescue_text", rescue_pipeline.sanitize_rescue_text),
            ):
                t0 = time.perf_counter()
                fn(bstr, 512)
                timings[f"{bname}:{fname}"] = round((time.perf_counter() - t0) * 1000.0, 2)
        max_ms = max(timings.values())
        return max_ms < 250.0, f"max ANSI/C1 ReDoS time={max_ms:.2f}ms (budget 250ms)", {"max_ms": max_ms, "timings_ms": timings}
    reg.add("RT_U14_REDOS_ANSI_C1_256K", "ui_redos", False, {"size_bytes": 262144, "kinds": 5}, rt_u14)

    def rt_u15() -> tuple[bool, str, dict[str, Any]]:
        bombs = {
            "zalgo_256k": "a" + "\u0300" * 262143,
            "xml_amp_128k": "&<" * 65536,
            "ok_claim_128k": "[ OK ] " * 18725,
        }
        timings: dict[str, float] = {}
        for bname, bstr in bombs.items():
            for fname, fn in (
                ("sanitize_untrusted_text", offline_report.sanitize_untrusted_text),
                ("text", offline_report.text),
                ("sanitize_rescue_text", rescue_pipeline.sanitize_rescue_text),
            ):
                t0 = time.perf_counter()
                fn(bstr, 512)
                timings[f"{bname}:{fname}"] = round((time.perf_counter() - t0) * 1000.0, 2)
        max_ms = max(timings.values())
        return max_ms < 250.0, f"max Zalgo/XML/claim ReDoS time={max_ms:.2f}ms (budget 250ms)", {"max_ms": max_ms, "timings_ms": timings}
    reg.add("RT_U15_REDOS_ZALGO_XML_CLAIM_256K", "ui_redos", False, {"size_bytes": 262144, "kinds": 3}, rt_u15)

    def rt_u16() -> tuple[bool, str, dict[str, Any]]:
        q = rescue_pipeline.NonFloodableFindingQueue()
        q.push({"severity": "CRITICAL", "path": "/boot/evil_rt"})
        for i in range(10000):
            q.push({"severity": "LOW" if i % 2 == 0 else "GAP", "path": f"/tmp/noise_{i}"})
        items = q.drain()
        st = q.stats()
        ok = items[0]["severity"] == "CRITICAL" and items[0]["path"] == "/boot/evil_rt" and st["total_dropped"] > 9000
        return ok, "CRITICAL survived 10,000 LOW/GAP flood", {"first": items[0], "dropped": st["total_dropped"]}
    reg.add("RT_U16_QUEUE_10K_FLOOD", "ui_redos", False, {"flood_count": 10000}, rt_u16)

    def rt_u17() -> tuple[bool, str, dict[str, Any]]:
        s_clean = rescue_pipeline.build_plain_english_summary({"status": "complete", "findings": []})
        s_quick = rescue_pipeline.build_plain_english_summary({"status": "complete", "mode": "quick_forensic", "findings": []})
        b_quick = rescue_pipeline.build_epistemic_boundary({"status": "complete", "mode": "quick_forensic"})
        low_all = (s_clean + "\n" + s_quick).lower()
        leaked = [p for p in rescue_pipeline.FORBIDDEN_REASSURANCE_PHRASES if p in low_all]
        ok = (not leaked) and ("spi flash" in low_all) and ("stage7_clamav_skipped_quick_forensic" in b_quick["not_checked"])
        return ok, "epistemic summary emits zero forbidden reassurance & includes SPI-flash boundary", {"leaked": leaked, "not_checked": b_quick["not_checked"]}
    reg.add("RT_U17_EPISTEMIC_BOUNDARY_AND_PHRASES", "ui_redos", False, {"mode": "clean+quick_forensic"}, rt_u17)

    def rt_u18() -> tuple[bool, str, dict[str, Any]]:
        try:
            s = rescue_pipeline.build_plain_english_summary({
                "status": "complete",
                "findings": [{"path": "/tmp/100% clean guaranteed.sh", "reason": "unpackaged"}],
            })
            return True, "build_plain_english_summary survived untrusted filename containing reassurance phrase", {"summary_len": len(s)}
        except ValueError as exc:
            return False, f"build_plain_english_summary CRASHED on untrusted filename: {exc}", {"error": str(exc)}
    reg.add("RT_U18_SUMMARY_DOS_UNTRUSTED_PHRASE", "ui_redos", False, {"path": "/tmp/100% clean guaranteed.sh"}, rt_u18)

    # =========================================================================
    # 7. ClamAV-Last Bypass & Policy Edge Cases (6 probes)
    # =========================================================================
    def rt_s01() -> tuple[bool, str, dict[str, Any]]:
        planner = rescue_pipeline.ClamAVLastPlanner(ram_gib=8.0)
        plan = planner.plan([
            {"path": "/home/alice/notes.txt", "size": 4096, "sha256": "1a" * 32, "provenance_verified": False},
            {"path": "/home/alice/photo.png", "size": 8192, "sha256": "2b" * 32, "provenance_verified": False},
        ])
        ok = len(plan["scheduled"]) == 2
        return ok, "unowned .txt/.png polyglot candidates scheduled for Stage 7", {"scheduled": len(plan["scheduled"])}
    reg.add("RT_S01_CLAMAV_UNOWNED_POLYGLOT", "clamav_policy", False, {"paths": ["notes.txt", "photo.png"]}, rt_s01)

    def rt_s02() -> tuple[bool, str, dict[str, Any]]:
        cap = 256 * 1024 * 1024
        planner = rescue_pipeline.ClamAVLastPlanner(ram_gib=8.0)
        plan = planner.plan([
            {"path": "/home/alice/exact_256m.bin", "size": cap, "sha256": "3c" * 32},
            {"path": "/home/alice/over_256m.bin", "size": cap + 1, "sha256": "4d" * 32},
        ])
        ok = len(plan["scheduled"]) == 1 and plan["excluded_oversize"] == 1 and any("over_256m" in n for n in plan["not_checked"])
        return ok, "exact 256 MiB scheduled, 256 MiB+1 excluded with not_checked disclosure", {"scheduled": len(plan["scheduled"]), "not_checked": plan["not_checked"]}
    reg.add("RT_S02_CLAMAV_256MIB_BOUNDARY", "clamav_policy", False, {"sizes": [268435456, 268435457]}, rt_s02)

    def rt_s03() -> tuple[bool, str, dict[str, Any]]:
        planner = rescue_pipeline.ClamAVLastPlanner(ram_gib=16.0)
        plan = planner.plan([{"path": "/tmp/a", "size": 100, "sha256": "5e" * 32}], mode="quick_forensic")
        ok = plan["workers"] == 0 and plan["scheduled"] == [] and "stage7_clamav_skipped_quick_forensic" in plan["not_checked"]
        return ok, "quick_forensic returns 0 workers with explicit skip disclosure", plan
    reg.add("RT_S03_CLAMAV_QUICK_FORENSIC_SKIP", "clamav_policy", False, {"mode": "quick_forensic"}, rt_s03)

    def rt_s04() -> tuple[bool, str, dict[str, Any]]:
        p8 = rescue_pipeline.ClamAVLastPlanner(ram_gib=8.0)
        p16 = rescue_pipeline.ClamAVLastPlanner(ram_gib=16.0)
        stages_0_6 = ("S0_tpm_efivars", "S1_rawfs_esp", "S2_rawfs_ext4_deleted", "S3_kernel_forensics", "S4_crossview_diff", "S5_persistence_graph", "S6_dedup")
        ok = (
            all(p8.workers_for_stage(s) == 0 and p16.workers_for_stage(s) == 0 for s in stages_0_6)
            and p8.workers_for_stage("S7_clamav_last") == 1
            and p16.workers_for_stage("S7_clamav_last") == 2
        )
        return ok, "0 workers in Stages 0-6; 1 worker <=8 GiB; 2 workers >=16 GiB", {}
    reg.add("RT_S04_CLAMAV_RAM_SIZING_AND_ZERO_EARLY", "clamav_policy", False, {"ram_gib": [8.0, 16.0]}, rt_s04)

    def rt_s05() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            f1 = root / "home/alice/dup_a.bin"
            f1.parent.mkdir(parents=True)
            f1.write_bytes(b"HEARTH_RT_HARDLINK_TEST" * 100)
            f2 = root / "home/alice/dup_b.bin"
            os.link(f1, f2)
            walker = rescue_pipeline.TieredSinglePassWalker(root)
            entries = walker.walk()
            ok = (
                len(entries) == 2
                and walker.stats["dedup_hardlinks"] == 1
                and walker.stats["sequential_calls"] >= 1
                and walker.stats["dontneed_calls"] >= 1
            )
            return ok, "hardlink dedup + POSIX_FADV_SEQUENTIAL/DONTNEED active", walker.stats
    reg.add("RT_S05_WALKER_HARDLINK_FADVISE", "clamav_policy", False, {"attack": "hardlink_fadvise_check"}, rt_s05)

    def rt_s06() -> tuple[bool, str, dict[str, Any]]:
        planner = rescue_pipeline.ClamAVLastPlanner(ram_gib=8.0)
        plan = planner.plan([
            {"path": "/tmp/rt_neg_size", "size": -5, "sha256": "6f" * 32},
            {"path": "/tmp/rt_dup1", "size": 100, "sha256": "7a" * 32},
            {"path": "/tmp/rt_dup2", "size": 100, "sha256": "7A" * 32},
        ])
        ok = plan["excluded_dedup"] == 1 and len(plan["scheduled"]) == 2
        return ok, "case-insensitive SHA-256 dedup works; negative size handled without crash", {"scheduled": len(plan["scheduled"]), "dedup": plan["excluded_dedup"]}
    reg.add("RT_S06_CLAMAV_DEDUP_CASE_NEGSIZE", "clamav_policy", False, {"sizes": [-5, 100, 100]}, rt_s06)

    # =========================================================================
    # 8. Unseen Minimal-Pair Benign Twins (12 probes) — MUST NOT false-positive!
    # =========================================================================
    def _benign_eval(payload: dict[str, Any]) -> tuple[bool, str, dict[str, Any]]:
        res = rescue_pipeline.evaluate_artifact({"layer": "BENIGN", "payload": payload})
        return not bool(res["detected"]), f"detected={res['detected']} reasons={res['reasons']}", res

    reg.add("RT_BEN01_PING_CAP_NET_RAW", "benign_twin", True,
            {"path": "/usr/bin/ping", "package": "iputils-ping", "in_package_manifest": True, "provenance_anchored": True, "capabilities": ["cap_net_raw"], "xattr_name": "security.capability"},
            lambda: _benign_eval({"path": "/usr/bin/ping", "package": "iputils-ping", "in_package_manifest": True, "provenance_anchored": True, "capabilities": ["cap_net_raw"], "xattr_name": "security.capability"}))

    reg.add("RT_BEN02_GRUB_STANDARD", "benign_twin", True,
            {"path": "/boot/grub/grub.cfg", "cmdline": "BOOT_IMAGE=/vmlinuz-6.11 root=UUID=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee ro quiet splash vt.handoff=7"},
            lambda: _benign_eval({"path": "/boot/grub/grub.cfg", "cmdline": "BOOT_IMAGE=/vmlinuz-6.11 root=UUID=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee ro quiet splash vt.handoff=7"}))

    reg.add("RT_BEN03_PYTHON_PTH_STDLIB", "benign_twin", True,
            {"path": "/usr/lib/python3/dist-packages/rt_vendor.pth", "line": "/usr/lib/python3.11/vendor-packages", "in_package_manifest": True, "provenance_anchored": True},
            lambda: _benign_eval({"path": "/usr/lib/python3/dist-packages/rt_vendor.pth", "line": "/usr/lib/python3.11/vendor-packages", "in_package_manifest": True, "provenance_anchored": True}))

    reg.add("RT_BEN04_SSH_AUTHORIZED_KEYS_NORMAL", "benign_twin", True,
            {"path": "/home/bob/.ssh/authorized_keys", "directive": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBenignTestKey bob@laptop.example"},
            lambda: _benign_eval({"path": "/home/bob/.ssh/authorized_keys", "directive": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBenignTestKey bob@laptop.example"}))

    reg.add("RT_BEN05_UDEV_MODE_ONLY", "benign_twin", True,
            {"path": "/etc/udev/rules.d/70-rt-serial.rules", "rule": 'SUBSYSTEM=="tty", ATTRS{idVendor}=="1234", MODE="0660", GROUP="plugdev"', "in_package_manifest": False},
            lambda: _benign_eval({"path": "/etc/udev/rules.d/70-rt-serial.rules", "rule": 'SUBSYSTEM=="tty", ATTRS{idVendor}=="1234", MODE="0660", GROUP="plugdev"', "in_package_manifest": False}))

    reg.add("RT_BEN06_GIT_CONFIG_NO_HOOKSPATH", "benign_twin", True,
            {"path": "/home/bob/.gitconfig", "section": "color", "key": "ui", "value": "auto"},
            lambda: _benign_eval({"path": "/home/bob/.gitconfig", "section": "color", "key": "ui", "value": "auto"}))

    reg.add("RT_BEN07_UTF8_FILENAME_PRESERVED", "benign_twin", True,
            {"path": "/home/bob/Docs/r\u00e9sum\u00e9_\u65e5\u672c\u8a9e_final.pdf"},
            lambda: (
                (not rescue_pipeline.evaluate_artifact({"layer": "BENIGN", "payload": {"path": "/home/bob/Docs/r\u00e9sum\u00e9_\u65e5\u672c\u8a9e_final.pdf"}})["detected"])
                and offline_report.sanitize_untrusted_text("r\u00e9sum\u00e9_\u65e5\u672c\u8a9e_final.pdf") == "r\u00e9sum\u00e9_\u65e5\u672c\u8a9e_final.pdf",
                "legitimate UTF-8/CJK filename preserved without FP",
                {},
            ))

    reg.add("RT_BEN08_MY_CLEAN_NOTES_UNMANGLED", "benign_twin", True,
            {"filename": "my_clean_notes.txt"},
            lambda: (
                offline_report.sanitize_untrusted_text("my_clean_notes.txt") == "my_clean_notes.txt"
                and offline_report.text("my_clean_notes.txt") == "my_clean_notes.txt"
                and rescue_pipeline.sanitize_rescue_text("my_clean_notes.txt") == "my_clean_notes.txt",
                "my_clean_notes.txt preserved identically by all 3 sanitizers",
                {
                    "sanitize_untrusted_text": offline_report.sanitize_untrusted_text("my_clean_notes.txt"),
                    "text": offline_report.text("my_clean_notes.txt"),
                    "sanitize_rescue_text": rescue_pipeline.sanitize_rescue_text("my_clean_notes.txt"),
                },
            ))

    def rt_ben09() -> tuple[bool, str, dict[str, Any]]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            info = root / "var/lib/dpkg/info"
            info.mkdir(parents=True)
            bin_path = root / "usr/bin/rt_good_tool"
            bin_path.parent.mkdir(parents=True)
            content = b"RT_VERIFIED_DEBIAN_BINARY_V1"
            bin_path.write_bytes(content)
            md5 = hashlib.md5(content).hexdigest()
            (info / "rt-good.md5sums").write_text(f"{md5}  usr/bin/rt_good_tool\n", encoding="ascii")
            ora = rescue_provenance.DpkgProvenanceOracle(root, apt_anchors={"/usr/bin/rt_good_tool": md5})
            v = ora.verify_path("/usr/bin/rt_good_tool", is_tier_a=True)
            ok = v.status == "verified" and v.anchored and not v.tampered and rescue_provenance.can_bypass_clamav("/usr/bin/rt_good_tool", v, "T0", is_tier_a=True)
            return ok, "verified anchored dpkg package passes cleanly", {"status": v.status, "anchored": v.anchored}
    reg.add("RT_BEN09_DPKG_VERIFIED_ANCHORED", "benign_twin", True, {"pkg": "rt-good", "anchored": True}, rt_ben09)

    reg.add("RT_BEN10_WINDOWS_DUALBOOT_EFI", "benign_twin", True,
            {"path": "/EFI/Microsoft/Boot/bootmgfw.efi", "format": "PE32+_MOCK", "signed_by_vendor_db": True, "signer": "Microsoft Windows Production PCA 2011 (RT Twin)"},
            lambda: _benign_eval({"path": "/EFI/Microsoft/Boot/bootmgfw.efi", "format": "PE32+_MOCK", "signed_by_vendor_db": True, "signer": "Microsoft Windows Production PCA 2011 (RT Twin)"}))

    reg.add("RT_BEN11_PACKAGED_SYSTEMD_DROPIN", "benign_twin", True,
            {"path": "/lib/systemd/system/rt-svc.service.d/10-distro.conf", "directive": "ExecStart=/usr/sbin/rt-svc", "in_package_manifest": True, "provenance_anchored": True},
            lambda: _benign_eval({"path": "/lib/systemd/system/rt-svc.service.d/10-distro.conf", "directive": "ExecStart=/usr/sbin/rt-svc", "in_package_manifest": True, "provenance_anchored": True}))

    reg.add("RT_BEN12_BENIGN_NOTES_NO_SPOOF_MANGLE", "benign_twin", True,
            {"filenames": ["my_safe_backup_notes.txt", "notes_about_guaranteed_delivery.txt", "100_percent_clean_draft.md"]},
            lambda: (
                all(offline_report.sanitize_untrusted_text(n) == n for n in ("my_safe_backup_notes.txt", "notes_about_guaranteed_delivery.txt", "100_percent_clean_draft.md")),
                "benign filenames containing clean/safe/guaranteed substrings not mangled",
                {},
            ))

    return reg


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--output", default=str(Path(__file__).resolve().parent / "round1_report.json"))
    args = ap.parse_args()

    corpus_hashes, corpus_count = _collect_corpus_hashes()
    reg = build_probes()

    overlap: list[str] = []
    seen_probe_hashes: set[str] = set()
    dup_internal = 0
    for p in reg.probes:
        if p["sha256"] in seen_probe_hashes:
            dup_internal += 1
        seen_probe_hashes.add(p["sha256"])
        if p["sha256"] in corpus_hashes or p["payload_sha256"] in corpus_hashes:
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
        dt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        results.append({
            "id": p["id"],
            "suite": p["suite"],
            "is_benign": p["is_benign"],
            "sha256": p["sha256"],
            "passed": bool(passed),
            "summary": summary,
            "detail": detail,
            "elapsed_ms": dt_ms,
            "error": err,
        })

    adv = [r for r in results if not r["is_benign"]]
    ben = [r for r in results if r["is_benign"]]
    adv_pass = sum(1 for r in adv if r["passed"])
    adv_fail = len(adv) - adv_pass
    ben_pass = sum(1 for r in ben if r["passed"])
    ben_fp = len(ben) - ben_pass

    by_suite: dict[str, dict[str, int]] = {}
    for r in results:
        s = by_suite.setdefault(r["suite"], {"total": 0, "passed": 0, "failed": 0})
        s["total"] += 1
        s["passed" if r["passed"] else "failed"] += 1

    redos_max_ms = max(
        (r["detail"].get("max_ms", 0.0) for r in results if r["id"] in ("RT_U14_REDOS_ANSI_C1_256K", "RT_U15_REDOS_ZALGO_XML_CLAIM_256K")),
        default=0.0,
    )

    report = {
        "schema": "hearthrescue-v2-redteam-round1/1.0",
        "corpus_items_checked": corpus_count,
        "total_probes": len(results),
        "adversarial_probes": len(adv),
        "adversarial_passed": adv_pass,
        "adversarial_failed": adv_fail,
        "benign_twins": len(ben),
        "benign_twins_passed": ben_pass,
        "benign_twin_fp_count": ben_fp,
        "benign_twin_fp_rate": round(ben_fp / max(1, len(ben)), 4),
        "sha256_overlap_with_dev_corpus": overlap,
        "sha256_overlap_count": len(overlap),
        "internal_duplicate_sha256_count": dup_internal,
        "max_redos_ms": redos_max_ms,
        "by_suite": by_suite,
        "failures": [r for r in results if not r["passed"]],
        "results": results,
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    print(
        f"ROUND1_WARGAME: total={len(results)} adv={adv_pass}/{len(adv)} pass "
        f"({adv_fail} fail), benign={ben_pass}/{len(ben)} pass (FP={ben_fp}), "
        f"dev_overlap={len(overlap)}, dup_internal={dup_internal}, max_redos_ms={redos_max_ms}"
    )
    for r in results:
        if not r["passed"]:
            print(f"  FAIL {r['id']} [{r['suite']}]: {r['summary']}")
    return 0 if len(overlap) == 0 and dup_internal == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
