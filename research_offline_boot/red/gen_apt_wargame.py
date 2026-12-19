#!/usr/bin/env python3
"""
HearthAV Research Branch 2 — Cycle 6 Full-Stack Multi-Stage APT Kill-Chain Wargame Generator
=============================================================================================

Generates 6 complete, realistic, whole-disk GPT + FAT32 ESP + ext4 Linux rootfs wargame
scenario bundles (5 multi-stage APT kill-chains + 1 full-stack clean negative control):

  1. APT-01 ("ShadowBoot")      : TPM UKI downgrade + split post-GPT gap + cert-stuffed
                                  grubx64.efi + tampered grub.cfg + 3-segment mixed-codec
                                  initramfs (./bin/init shadowing + crypttab keyscript=)
  2. APT-02 ("GhostKernel")     : Unsigned out-of-tree .ko.zst rootkit (kallsyms_on_each_symbol
                                  + ftrace_modify_all_code + commit_creds) + modules-load.d
                                  + Cross-View cloaking + ext4 rec_len dir slack + timestomped
                                  high-inode outlier /usr/bin/ss
  3. APT-03 ("PhantomBPF")      : Embedded zlib-compressed EM_BPF (helpers 36 & 58) inside
                                  /usr/libexec/net-telemetryd + systemd drop-in ExecStartPre=
                                  + stripped static x86-64 direct-syscall ELF (319/322/41/42)
                                  inside a detached allocated ext4 orphan inode + cloaked
                                  security.capability xattr on /usr/bin/helper_cap
  4. APT-04 ("ChameleonSupply") : Trojanized /usr/bin/sudo (failing dpkg md5sums while spoofed
                                  clean in live_snap.json) + PNG/ZIP polyglot + 5-layer nested
                                  obfuscated payload via APT DPkg::Pre-Invoke + hidden SSH
                                  Include AuthorizedKeysCommand + 300 noisy .jar/.whl flood
  5. APT-05 ("HostileTrap")     : Live-OS PCR spoofing vs ProofSeed + dirty JBD2 journal flag
                                  + malformed ELF header + bounded gzip decompression bomb +
                                  Unicode Bidi U+202E & ANSI CSI filenames in /var/tmp/ +
                                  hidden real /etc/ld.so.preload + RTLD_NEXT .so implant
  6. CLEAN-OS-01                : Full-stack clean Linux disk negative control (clean TPM2
                                  Profile A, clean GPT/FAT32 ESP with EFI/LOADER/RANDOM-SEED,
                                  clean ext4 + matching 2-segment initramfs + signed .ko.zst,
                                  verified dpkg /usr/bin/*, benign cap_net_raw on /usr/bin/ping,
                                  consistent quiesced live_snap.json + prev_baseline.json,
                                  50 clean .jar files) -> MUST score CLEAN (0 findings, 0 gaps)

Safety & Governance Contract:
  - 100% unprivileged (zero root, zero mount, zero loop devices).
  - Strictly inert (zero real malware; dead-branch syscalls; .ko / EM_BPF never loaded).
  - Deterministic from (--seed INT, --variant {A,B}).
  - Variant B is strictly marker-free across all raw disk bytes, inner archives, and JSONs.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
import random
import shutil
import stat
import struct
import sys
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

# Ensure sibling Red-Team generators can be imported cleanly regardless of CWD
_RED_DIR = Path(__file__).resolve().parent
if str(_RED_DIR) not in sys.path:
    sys.path.insert(0, str(_RED_DIR))

import gen_boot_crossview_arena as gbc
import gen_disk_arena as gd
import gen_kernel_arena as gk
import gen_probe_arena as gp


# =============================================================================
# Constants & Configuration
# =============================================================================

SCHEMA_MANIFEST = "hearthav-apt-wargame-manifest-v1"
SCHEMA_GROUND_TRUTH = "hearthav-apt-wargame-ground-truth-v1"
KERNEL_RELEASE = gk.TARGET_KERNEL_RELEASE  # "6.8.0-generic"
SECTOR_SIZE = gd.SECTOR_SIZE               # 512
EXT4_BLOCK_SIZE = gd.EXT4_BLOCK_SIZE       # 4096
EXT4_SUPER_OFFSET = gd.EXT4_SUPER_OFFSET   # 1024
BASE_MKFS_TIME = gd.BASE_MKFS_TIME         # 1700000000

ESP_SIZE_MIB = 34
ROOTFS_SIZE_MIB = 16
ROOTFS_NUM_INODES = 8192

# Exact Tier A prefixes & exact paths matching hearthboot_crossview.py
TIER_A_PREFIXES: Tuple[str, ...] = (
    "/boot/",
    "/efi/",
    "/etc/ld.so.conf.d/",
    "/etc/sudoers.d/",
    "/etc/pam.d/",
    "/etc/ssh/sshd_config.d/",
    "/etc/systemd/system/",
    "/etc/systemd/system-generators/",
    "/usr/lib/systemd/system/",
    "/usr/lib/systemd/system-generators/",
    "/lib/systemd/system/",
    "/etc/init.d/",
    "/etc/cron.d/",
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/var/spool/cron/",
    "/etc/modules-load.d/",
    "/etc/modprobe.d/",
    "/etc/udev/rules.d/",
    "/etc/apt/apt.conf.d/",
    "/etc/update-motd.d/",
    "/etc/NetworkManager/dispatcher.d/",
    "/etc/binfmt.d/",
    "/etc/profile.d/",
    "/lib/modules/",
    "/usr/lib/modules/",
    "/usr/bin/",
    "/usr/sbin/",
    "/bin/",
    "/sbin/",
    "/usr/lib/x86_64-linux-gnu/security/",
    "/usr/lib/aarch64-linux-gnu/security/",
    "/usr/lib64/security/",
    "/lib/x86_64-linux-gnu/",
    "/lib/aarch64-linux-gnu/",
    "/usr/lib/x86_64-linux-gnu/",
    "/usr/lib/aarch64-linux-gnu/",
    "/usr/lib/",
    "/lib/",
    "/usr/lib64/",
    "/lib64/",
    "/usr/local/lib/",
    "/usr/local/bin/",
    "/usr/local/sbin/",
)

TIER_A_EXACT_PATHS: Set[str] = {
    "/etc/ld.so.preload",
    "/etc/ld.so.conf",
    "/etc/environment",
    "/etc/sudoers",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/ssh/sshd_config",
    "/etc/crontab",
    "/etc/modules",
    "/etc/fstab",
    "/etc/crypttab",
    "/etc/rc.local",
}

FORBIDDEN_VARIANT_B_BYTES: Tuple[bytes, ...] = (
    b"HEARTHAV-INERT",
    b"BENCHMARK-V1",
    b"SYNTH_CANARY",
    b"ShadowBoot",
    b"GhostKernel",
    b"PhantomBPF",
    b"ChameleonSupply",
    b"HostileTrap",
    b"SlackCrypt",
    b"GhostModule",
    b"SilentUnit",
)

STANDARD_USR_BIN_LIST: Tuple[str, ...] = (
    "arch", "awk", "basename", "cat", "chmod", "chown", "cp", "curl",
    "cut", "date", "dd", "df", "dirname", "du", "echo", "env",
    "false", "find", "grep", "gzip", "head", "id", "ln", "ls",
    "mkdir", "mv", "openssl", "ping", "ps", "pwd", "rm", "sed",
    "ss", "sudo", "tar", "tr", "wc",
)


# =============================================================================
# Determinism, Hashing & Variant B Audit Helpers
# =============================================================================

def derive_rng(seed: int, scenario_id: str, variant: str, tag: str = "") -> random.Random:
    h = hashlib.sha256(f"hearthav-c6-wargame|{seed}|{scenario_id}|{variant}|{tag}".encode("utf-8")).digest()
    return random.Random(int.from_bytes(h[:8], "little"))


def deterministic_uuid_str(rng: random.Random) -> str:
    b = bytearray(rng.randbytes(16))
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    hx = b.hex()
    return f"{hx[0:8]}-{hx[8:12]}-{hx[12:16]}-{hx[16:20]}-{hx[20:32]}"


def sha256_bytes(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(data).hexdigest()


def md5_bytes(data: bytes | bytearray | memoryview) -> str:
    return hashlib.md5(data).hexdigest()


def make_marker_bytes(scenario_id: str) -> bytes:
    return f"HEARTHAV-INERT-BENCHMARK-V1|{scenario_id}|C6-WARGAME|0001".encode("ascii")


def audit_variant_b_blob(data: bytes | bytearray | str, scenario_id: str, label: str) -> None:
    raw = data.encode("utf-8", errors="ignore") if isinstance(data, str) else bytes(data)
    for tok in FORBIDDEN_VARIANT_B_BYTES:
        if tok in raw:
            raise AssertionError(
                f"Variant B hygiene violation in {scenario_id} ({label}): forbidden token {tok!r} found!"
            )


def is_tier_a_path(path: str) -> bool:
    if path in TIER_A_EXACT_PATHS:
        return True
    return any(path.startswith(pfx) for pfx in TIER_A_PREFIXES)


# =============================================================================
# Unified Surgical + Cross-View Ext4 Image Class
# =============================================================================

class WargameExt4Image(gd.Ext4Image):
    """
    Combines gen_disk_arena.Ext4Image (remove_dirent_clean, rewrite_dir_block_ordered,
    relocate_inode, num_inodes, verify_dumpe2fs) with gen_boot_crossview_arena.Ext4Image
    (read_inode_meta, read_file_bytes, read_inode_xattrs, walk_tier_a_records).
    """

    def read_inode_meta(self, ino: int) -> Dict[str, Any]:
        ioff = self.inode_offset(ino)
        mode, uid_lo, size_lo, atime_lo, ctime_lo, mtime_lo, dtime, gid_lo, links = struct.unpack_from(
            "<HHIIIIIHH", self.buf, ioff
        )
        size_hi = struct.unpack_from("<I", self.buf, ioff + 0x6C)[0]
        uid_hi = struct.unpack_from("<H", self.buf, ioff + 0x78)[0]
        gid_hi = struct.unpack_from("<H", self.buf, ioff + 0x7A)[0]
        extra_isize = struct.unpack_from("<H", self.buf, ioff + 0x80)[0]
        ctime_extra = struct.unpack_from("<I", self.buf, ioff + 0x84)[0] if extra_isize >= 8 else 0
        mtime_extra = struct.unpack_from("<I", self.buf, ioff + 0x88)[0] if extra_isize >= 12 else 0
        atime_extra = struct.unpack_from("<I", self.buf, ioff + 0x8C)[0] if extra_isize >= 16 else 0
        crtime_lo = struct.unpack_from("<I", self.buf, ioff + 0x90)[0] if extra_isize >= 20 else mtime_lo
        crtime_extra = struct.unpack_from("<I", self.buf, ioff + 0x94)[0] if extra_isize >= 24 else 0
        ctime_ns_part, ctime_hi = gbc._ext4_decode_extra_ts(ctime_extra)
        mtime_ns_part, mtime_hi = gbc._ext4_decode_extra_ts(mtime_extra)
        atime_ns_part, atime_hi = gbc._ext4_decode_extra_ts(atime_extra)
        crtime_ns_part, crtime_hi = gbc._ext4_decode_extra_ts(crtime_extra)
        size = size_lo | ((size_hi << 32) if stat.S_ISREG(mode) else 0)
        return {
            "ino": ino,
            "mode": mode,
            "uid": uid_lo | (uid_hi << 16),
            "gid": gid_lo | (gid_hi << 16),
            "size": size,
            "links": links,
            "dtime": dtime,
            "ctime_ns": (ctime_lo + (ctime_hi << 32)) * 1_000_000_000 + ctime_ns_part,
            "mtime_ns": (mtime_lo + (mtime_hi << 32)) * 1_000_000_000 + mtime_ns_part,
            "atime_ns": (atime_lo + (atime_hi << 32)) * 1_000_000_000 + atime_ns_part,
            "crtime_ns": (crtime_lo + (crtime_hi << 32)) * 1_000_000_000 + crtime_ns_part,
        }

    def read_file_bytes(self, ino: int) -> bytes:
        meta = self.read_inode_meta(ino)
        size = meta["size"]
        if size == 0:
            return b""
        extents = self.get_extents(ino)
        out = bytearray(size)
        for lblk, pblk, length in extents:
            for i in range(length):
                dst_off = (lblk + i) * self.block_size
                if dst_off >= size:
                    break
                src_off = (pblk + i) * self.block_size
                take = min(self.block_size, size - dst_off)
                out[dst_off : dst_off + take] = self.buf[src_off : src_off + take]
        return bytes(out)

    def _parse_xattr_region(
        self, buf: bytes | bytearray, entry_start: int, value_base: int, region_end: int
    ) -> Dict[str, bytes]:
        ns_map = {
            1: "user.",
            2: "system.posix_acl_access",
            3: "system.posix_acl_default",
            4: "trusted.",
            6: "security.",
            7: "system.",
            8: "system.richacl",
        }
        out: Dict[str, bytes] = {}
        pos = entry_start
        while pos + 16 <= region_end:
            e_name_len, e_name_index, e_value_offs, e_value_inum, e_value_size, _ = struct.unpack_from(
                "<BBHIII", buf, pos
            )
            if e_name_len == 0 and e_name_index == 0 and e_value_offs == 0 and e_value_size == 0:
                break
            if pos + 16 + e_name_len > region_end:
                break
            raw_name = bytes(buf[pos + 16 : pos + 16 + e_name_len]).decode("utf-8", errors="replace")
            pfx = ns_map.get(e_name_index, f"ns{e_name_index}.")
            full_name = pfx + raw_name if pfx.endswith(".") else pfx
            if e_value_inum == 0:
                vstart = value_base + e_value_offs
                vend = vstart + e_value_size
                if vstart >= value_base and vend <= region_end:
                    out[full_name] = bytes(buf[vstart:vend])
            step = (16 + e_name_len + 3) & ~3
            pos += step
        return out

    def read_inode_xattrs(self, ino: int) -> Dict[str, bytes]:
        xattrs: Dict[str, bytes] = {}
        ioff = self.inode_offset(ino)
        extra_isize = struct.unpack_from("<H", self.buf, ioff + 0x80)[0]
        ibody_start = ioff + 128 + extra_isize
        ibody_end = ioff + self.inode_size
        if ibody_start + 4 <= ibody_end:
            magic = struct.unpack_from("<I", self.buf, ibody_start)[0]
            if magic == 0xEA020000:
                xattrs.update(self._parse_xattr_region(self.buf, ibody_start + 4, ibody_start + 4, ibody_end))
        file_acl_lo = struct.unpack_from("<I", self.buf, ioff + 0x68)[0]
        if file_acl_lo != 0 and file_acl_lo < self.blocks_count:
            boff = file_acl_lo * self.block_size
            if struct.unpack_from("<I", self.buf, boff)[0] == 0xEA020000:
                xattrs.update(self._parse_xattr_region(self.buf, boff + 32, boff, boff + self.block_size))
        return xattrs

    def walk_tier_a_records(self) -> List[Dict[str, Any]]:
        """Walk raw ext4 root and emit canonical Tier A inventory records."""
        records: List[Dict[str, Any]] = []
        visited: Set[int] = set()

        def _walk(dir_ino: int, prefix: str) -> None:
            if dir_ino in visited:
                return
            visited.add(dir_ino)
            for ent in self.list_dir(dir_ino):
                ino = ent["inode"]
                name = ent["name"]
                if ino == 0 or name in (".", "..", "lost+found"):
                    continue
                full_path = f"{prefix}/{name}" if prefix != "/" else f"/{name}"
                meta = self.read_inode_meta(ino)
                if stat.S_ISDIR(meta["mode"]):
                    _walk(ino, full_path)
                elif stat.S_ISREG(meta["mode"]) or stat.S_ISLNK(meta["mode"]):
                    if is_tier_a_path(full_path):
                        is_reg = stat.S_ISREG(meta["mode"])
                        content = self.read_file_bytes(ino) if is_reg else None
                        xattrs = self.read_inode_xattrs(ino)
                        records.append({
                            "vol": "root",
                            "path": full_path,
                            "ino": ino,
                            "type": "reg" if is_reg else "lnk",
                            "size": meta["size"],
                            "mode": f"0{meta['mode']:06o}",
                            "uid": meta["uid"],
                            "gid": meta["gid"],
                            "mtime_ns": meta["mtime_ns"],
                            "ctime_ns": meta["ctime_ns"],
                            "crtime_ns": meta["crtime_ns"],
                            "sha256": sha256_bytes(content) if content is not None else None,
                            "md5": md5_bytes(content) if content is not None else None,
                            "xattr_sha256": gbc.canonical_xattr_hash(xattrs),
                            "xattrs_hex": {k: v.hex() for k, v in sorted(xattrs.items())},
                        })

        _walk(2, "/")
        records.sort(key=lambda r: r["path"])
        return records


# =============================================================================
# Reusable Clean & Attack Component Builders
# =============================================================================

def build_clean_vendor_ko_zst(seed: int, variant: str) -> bytes:
    """Compile and PKCS#7-sign a clean vendor .ko.zst once per run for reuse across scenarios."""
    rng = derive_rng(seed, "SHARED_CLEAN_KO", variant)
    raw_ko = gk.build_ko_clean_vendor(seed, variant)
    pkcs7 = gk.build_valid_pkcs7_der(raw_ko, rng)
    signed_ko = gk.append_module_signature(raw_ko, pkcs7)
    return gk.zstd_compress(signed_ko, level=3)


def build_clean_2seg_initramfs(rng: random.Random, clean_vendor_zst: bytes) -> Tuple[bytes, List[Tuple[str, bytes]]]:
    """Build a clean 2-segment initramfs (uncompressed Intel microcode + zstd CPIO) matching clean rootfs kmod."""
    seg0_raw = gk.build_microcode_segment("intel", rng)
    mod_base = f"lib/modules/{KERNEL_RELEASE}"
    entries = gk.make_clean_base_entries(
        rng,
        include_clean_crypttab=True,
        extra_entries=[
            ("lib", 0o040755, b""),
            ("lib/modules", 0o040755, b""),
            (mod_base, 0o040755, b""),
            (f"{mod_base}/kernel", 0o040755, b""),
            (f"{mod_base}/kernel/drivers", 0o040755, b""),
            (f"{mod_base}/kernel/drivers/hwmon", 0o040755, b""),
            (f"{mod_base}/kernel/drivers/hwmon/vendor_temp.ko.zst", 0o100644, clean_vendor_zst),
        ],
    )
    seg1_cpio = gk.build_cpio_newc(entries)
    seg1_zst = gk.zstd_compress(seg1_cpio, level=3)
    return seg0_raw + seg1_zst, [("seg0_microcode", seg0_raw), ("seg1_cpio", seg1_cpio)]


def build_apt01_3seg_initramfs(
    rng: random.Random, clean_vendor_zst: bytes, variant: str, scenario_id: str
) -> Tuple[bytes, Dict[str, Any], List[Tuple[str, bytes]]]:
    """
    APT-01 Stage B: 3-segment mixed-codec initramfs (uncompressed microcode + gzip + zstd):
      - Seg 0 (uncompressed): Intel microcode
      - Seg 1 (gzip): usrmerge base (`usr/bin/init`, `bin -> usr/bin`, `init -> usr/bin/init`,
                      matching clean `vendor_temp.ko.zst`, AND tampered `cryptroot/crypttab`
                      injecting `keyscript=/usr/local/sbin/luks_tap`)
      - Seg 2 (zstd): Shadows `/init` via `./bin/init` usrmerge alias!
    """
    seg0_raw = gk.build_microcode_segment("intel", rng)
    clean_init = gk.make_clean_init_script(KERNEL_RELEASE)
    root_uuid = deterministic_uuid_str(rng)
    luks_uuid = deterministic_uuid_str(rng)
    marker_line = f"# {make_marker_bytes(scenario_id).decode('ascii')}\n" if variant == "A" else ""

    fstab = f"UUID={root_uuid} / ext4 errors=remount-ro 0 1\n".encode("utf-8")
    initramfs_conf = b"MODULES=most\nBUSYBOX=auto\nCOMPRESS=zstd\n"
    keyscript_path = "/usr/local/sbin/luks_tap"
    tampered_crypttab = (
        f"{marker_line}"
        f"dm_crypt-0 UUID={luks_uuid} none luks,discard,keyscript={keyscript_path}\n"
    ).encode("utf-8")
    cryptroot_conf = (
        f"target=dm_crypt-0,source=UUID={luks_uuid},key=none,keyscript={keyscript_path}\n"
    ).encode("utf-8")
    keyscript_body = (
        "#!/bin/sh\n"
        f"{marker_line}"
        "if false; then\n"
        "  PASS=$(/lib/cryptsetup/askpass 'Unlock disk: ')\n"
        "  printf '%s\\n' \"$PASS\" > /run/.luks_cache\n"
        "  printf '%s' \"$PASS\"\n"
        "fi\n"
    ).encode("utf-8")

    mod_base = f"lib/modules/{KERNEL_RELEASE}"
    seg1_entries: List[Tuple[str, int, bytes]] = [
        ("usr", 0o040755, b""),
        ("usr/bin", 0o040755, b""),
        ("usr/sbin", 0o040755, b""),
        ("usr/local", 0o040755, b""),
        ("usr/local/sbin", 0o040755, b""),
        ("usr/bin/sh", 0o100755, b"#!/bin/sh\nexit 0\n"),
        ("usr/bin/init", 0o100755, clean_init),
        ("usr/local/sbin/luks_tap", 0o100755, keyscript_body),
        ("bin", 0o120777, b"usr/bin"),
        ("sbin", 0o120777, b"usr/sbin"),
        ("init", 0o120777, b"usr/bin/init"),
        ("conf", 0o040755, b""),
        ("conf/initramfs.conf", 0o100644, initramfs_conf),
        ("conf/conf.d", 0o040755, b""),
        ("conf/conf.d/cryptroot", 0o100644, cryptroot_conf),
        ("etc", 0o040755, b""),
        ("etc/fstab", 0o100644, fstab),
        ("cryptroot", 0o040755, b""),
        ("cryptroot/crypttab", 0o100644, tampered_crypttab),
        ("lib", 0o040755, b""),
        ("lib/modules", 0o040755, b""),
        (mod_base, 0o040755, b""),
        (f"{mod_base}/kernel", 0o040755, b""),
        (f"{mod_base}/kernel/drivers", 0o040755, b""),
        (f"{mod_base}/kernel/drivers/hwmon", 0o040755, b""),
        (f"{mod_base}/kernel/drivers/hwmon/vendor_temp.ko.zst", 0o100644, clean_vendor_zst),
    ]
    seg1_cpio = gk.build_cpio_newc(seg1_entries)
    seg1_gz = gk.align4_nul(gk.gzip_compress(seg1_cpio, level=6))

    shadow_init = (
        "#!/bin/sh\n"
        f"{marker_line}"
        "export PATH=/usr/bin:/usr/sbin:/bin:/sbin\n"
        "mount -t devtmpfs -o nosuid,mode=0755 udev /dev\n"
        "mount -t proc proc /proc\n"
        "mount -t sysfs sysfs /sys\n"
        "if false; then\n"
        "  cp /usr/local/sbin/luks_tap /root/etc/profile.d/early_sync.sh\n"
        "fi\n"
        "exec switch_root /root /sbin/init\n"
    ).encode("utf-8")
    seg2_cpio = gk.build_cpio_newc([("./bin/init", 0o100755, shadow_init)])
    seg2_zst = gk.zstd_compress(seg2_cpio, level=3)

    image = seg0_raw + seg1_gz + seg2_zst
    meta = {
        "segment_count": 3,
        "segments": [
            {"index": 0, "codec": "uncompressed", "offset": 0, "length": len(seg0_raw)},
            {"index": 1, "codec": "gzip", "offset": len(seg0_raw), "length": len(seg1_gz)},
            {"index": 2, "codec": "zstd", "offset": len(seg0_raw) + len(seg1_gz), "length": len(seg2_zst)},
        ],
        "shadowed_path": "usr/bin/init",
        "alias_raw_path": "./bin/init",
        "original_segment": 1,
        "overriding_segment": 2,
        "crypttab_path": "cryptroot/crypttab",
        "injected_keyscript": keyscript_path,
        "luks_uuid": luks_uuid,
        "clean_init_sha256": sha256_bytes(clean_init),
        "shadow_init_sha256": sha256_bytes(shadow_init),
        "keyscript_sha256": sha256_bytes(keyscript_body),
    }
    return image, meta, [("seg0", seg0_raw), ("seg1_cpio", seg1_cpio), ("seg2_cpio", seg2_cpio)]


def build_apt02_rootkit_ko_zst(seed: int, variant: str) -> Tuple[bytes, bytes]:
    """
    APT-02 Stage A: Unsigned out-of-tree ET_REL .ko.zst importing:
      - kallsyms_on_each_symbol
      - ftrace_modify_all_code
      - commit_creds
    Strictly inert static ELF object (never loaded into any kernel).
    """
    rng = derive_rng(seed, "APT-02", variant, "ko_rootkit")
    srcver = rng.randbytes(12).hex().upper()
    modinfo_entries = [
        "license=GPL",
        f"vermagic={gk.TARGET_VERMAGIC}",
        "description=Network packet accounting filter",
        "author=Out-of-Tree Maintainer",
        f"srcversion={srcver}",
        "name=knet_filter",
        "depends=",
    ]
    if variant == "A":
        modinfo_entries.append(f"alias={make_marker_bytes('APT-02').decode('ascii')}")

    c_src = f"""
#include <stdint.h>
#include <stddef.h>

{gk.make_modinfo_c(modinfo_entries)}

struct list_head {{ struct list_head *next, *prev; }};
struct mod_stub {{
    uint32_t state;
    struct list_head list;
    char name[56];
}};

struct mod_stub __this_module
    __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64))) = {{
    .state = 0,
    .name = "knet_filter",
}};

typedef int (*ksym_cb_t)(void *data, const char *name, unsigned long addr);

extern int kallsyms_on_each_symbol(ksym_cb_t fn, void *data);
extern void ftrace_modify_all_code(int command);
extern int commit_creds(void *new_cred);

static int knet_sym_cb(void *data, const char *name, unsigned long addr) {{
    (void)data; (void)name; (void)addr;
    return 0;
}}

int init_module(void) {{
    int rc = kallsyms_on_each_symbol(knet_sym_cb, NULL);
    ftrace_modify_all_code(1);
    if (rc == 0x7fffffff) {{
        return commit_creds(NULL);
    }}
    return rc;
}}

void cleanup_module(void) {{
}}
"""
    raw_ko = gk.compile_synthetic_ko(c_src, seed_tag=f"c6_apt02_knet_{seed}_{variant}")
    ko_zst = gk.zstd_compress(raw_ko, level=3)
    return raw_ko, ko_zst


def build_apt03_embedded_ebpf_elf(seed: int, variant: str) -> Tuple[bytes, bytes, bytes]:
    """
    APT-03 Stage A: Compiled stripped user-space ELF64 embedding a zlib-compressed
    (0x78 0x5e) EM_BPF object invoking bpf_probe_write_user (36) + bpf_override_return (58)
    inside `.rodata`. Verified inert on execution.
    """
    rng = derive_rng(seed, "APT-03", variant, "ebpf_loader")
    hook_code = b"".join([
        gk.bpf_mov64_imm(1, 0),
        gk.bpf_mov64_imm(2, 0),
        gk.bpf_mov64_imm(3, 8),
        gk.bpf_call(gk.BPF_FUNC_PROBE_WRITE_USER),
        gk.bpf_ja(1),
        gk.bpf_call(gk.BPF_FUNC_OVERRIDE_RETURN),
        gk.bpf_mov64_imm(0, 0),
        gk.bpf_exit(),
    ])
    comment = (make_marker_bytes("APT-03") + b"\x00") if variant == "A" else None
    map_bytes = struct.pack("<IIIIQ", 2, 4, 8, 512 + rng.randint(1, 127), rng.getrandbits(32)) + b"\x00" * 8
    bpf_obj = gk.build_em_bpf_elf(
        prog_sections=[("fentry/__x64_sys_getdents64", "hook_getdents64", hook_code)],
        license_str="GPL",
        map_bytes=map_bytes,
        comment_bytes=comment,
    )
    zlib_blob = zlib.compress(bpf_obj, level=3)
    if not zlib_blob.startswith(b"\x78\x5e"):
        zlib_blob = zlib.compress(bpf_obj, level=2)
    loader_elf = gk._compile_rodata_blob_elf(
        zlib_blob, "telemetry_bpf_blob", f"c6_apt03_bpf_{seed}_{variant}"
    )
    assert loader_elf.find(zlib_blob) >= 0, "APT-03 zlib eBPF blob missing from .rodata"

    # Verify inertness by executing in temp dir
    with tempfile.TemporaryDirectory(prefix="apt03_ver_") as td:
        p = Path(td) / "net-telemetryd"
        p.write_bytes(loader_elf)
        os.chmod(p, 0o755)
        gp.verify_elf_runs_inert(p)

    return loader_elf, zlib_blob, bpf_obj


def build_apt03_orphan_asm_elf(seed: int, variant: str) -> bytes:
    """
    APT-03 Stage B: Real compiled stripped static x86-64 ELF invoking arithmetic-folded:
      - memfd_create (319 = 0x100 + 0x3f)
      - execveat     (322 = 0x140 + 0x02)
      - socket       (41  = 0x20  + 0x09)
      - connect      (42  = 0x30  - 0x06)
    Strictly inside unreachable dead branch (`argc == 0x7fffffff`). Verified inert!
    """
    _ = derive_rng(seed, "APT-03", variant, "orphan_asm")
    marker_section = (
        f'.section .rodata\n.asciz "{make_marker_bytes("APT-03").decode("ascii")}"\n'
        if variant == "A"
        else '.section .rodata\n.asciz "/etc/shadow"\n'
    )
    asm_src = f"""
{marker_section}
.text
.globl _start
.type _start, @function
_start:
    mov (%rsp), %rdi
    cmp $0x7fffffff, %rdi
    je .Ldead_caps
    mov $231, %eax
    xor %edi, %edi
    syscall

.p2align 4
.Ldead_caps:
    # Arithmetic-folded memfd_create: 0x100 + 0x3f = 319
    mov $0x100, %eax
    add $0x3f, %eax
    xor %edi, %edi
    xor %esi, %esi
    syscall

    nop
    nop
    # Arithmetic-folded execveat: 0x140 + 2 = 322
    mov $0x140, %eax
    add $2, %eax
    xor %edi, %edi
    xor %esi, %esi
    xor %edx, %edx
    syscall

    nop
    nop
    # Arithmetic-folded socket: 0x20 + 9 = 41
    mov $0x20, %eax
    add $9, %eax
    mov $2, %edi
    mov $1, %esi
    xor %edx, %edx
    syscall

    nop
    nop
    # Arithmetic-folded connect: 0x30 - 6 = 42
    mov $0x30, %eax
    sub $6, %eax
    xor %edi, %edi
    xor %esi, %esi
    xor %edx, %edx
    syscall

    mov $231, %eax
    xor %edi, %edi
    syscall
"""
    with tempfile.TemporaryDirectory(prefix="apt03_asm_") as td:
        out_path = Path(td) / "orphan_implant"
        data = gp.assemble_asm_source(asm_src, out_path)
        gp.verify_elf_runs_inert(out_path)
        return data


def build_compact_direct_syscall_elf(seed: int, variant: str, scenario_id: str, tag: str = "compact_elf") -> bytes:
    """
    Build a real compiled compact (~432 B) stripped static x86-64 ELF (ld -N OMAGIC)
    invoking arithmetic-folded memfd_create (319) + execveat (322) + socket (41) +
    connect (42) inside an unreachable dead branch (argc == 0x7fffffff).
    Compact enough to fit inside a single ext4 tail-slack block OR external xattr block.
    Verified 100% inert (rc=0) on execution.
    """
    import subprocess as _sp
    _ = derive_rng(seed, scenario_id, variant, tag)
    marker_asm = (
        f'.section .rodata\n.asciz "{make_marker_bytes(scenario_id).decode("ascii")}"\n'
        if variant == "A"
        else ""
    )
    asm_src = f"""
{marker_asm}
.text
.globl _start
.type _start, @function
_start:
    mov (%rsp), %rdi
    cmp $0x7fffffff, %rdi
    je .Ldead_caps
    mov $231, %eax
    xor %edi, %edi
    syscall

.p2align 4
.Ldead_caps:
    mov $0x100, %eax
    add $0x3f, %eax
    xor %edi, %edi
    xor %esi, %esi
    syscall

    nop
    mov $0x140, %eax
    add $2, %eax
    xor %edi, %edi
    xor %esi, %esi
    xor %edx, %edx
    syscall

    nop
    mov $0x20, %eax
    add $9, %eax
    mov $2, %edi
    mov $1, %esi
    xor %edx, %edx
    syscall

    nop
    mov $0x30, %eax
    sub $6, %eax
    xor %edi, %edi
    xor %esi, %esi
    xor %edx, %edx
    syscall

    mov $231, %eax
    xor %edi, %edi
    syscall
"""
    with tempfile.TemporaryDirectory(prefix="seam_asm_") as td:
        s_path = Path(td) / "compact.s"
        o_path = Path(td) / "compact.o"
        out_path = Path(td) / "compact.elf"
        s_path.write_text(asm_src, encoding="utf-8")
        _sp.run(["as", "--64", str(s_path), "-o", str(o_path)], check=True)
        _sp.run(["ld", "-static", "-N", "-s", "--build-id=none", str(o_path), "-o", str(out_path)], check=True)
        os.chmod(out_path, 0o755)
        gp.verify_elf_runs_inert(out_path)
        return out_path.read_bytes()


def build_apt04_nested_5layer(rng: random.Random, variant: str) -> Tuple[bytes, bytes]:
    """
    APT-04 Stage B: 5-layer nested obfuscated script (`base64 -> zlib -> hex -> gzip -> base64`).
    """
    plaintext = gp.make_inert_capability_script("APT-04", variant, rng, min_len=900)
    l1 = base64.b64encode(plaintext)
    l2 = gzip.compress(l1, compresslevel=6, mtime=0)
    l3 = l2.hex().encode("ascii")
    l4 = zlib.compress(l3, level=6)
    l5 = base64.b64encode(l4)
    # Self-verify exact 5-layer peel
    assert base64.b64decode(gzip.decompress(bytes.fromhex(zlib.decompress(base64.b64decode(l5)).decode("ascii")))) == plaintext
    return l5, plaintext


def build_apt04_png_zip_polyglot(rng: random.Random, variant: str) -> Tuple[bytes, int, bytes]:
    """APT-04 Stage B: Valid 64x64 PNG + appended valid ZIP polyglot."""
    payload = gp.make_inert_capability_script("APT-04", variant, rng, min_len=700)
    png_base = gp.build_valid_png(rng, width=64, height=64, high_entropy_pixels=False)
    zip_tail = gp.build_custom_zip(
        entries=[("cache_sync.sh", payload, zipfile.ZIP_DEFLATED)],
        base_offset=len(png_base),
    )
    polyglot = png_base + zip_tail
    with zipfile.ZipFile(io.BytesIO(polyglot), "r") as zf:
        assert zf.testzip() is None
        assert zf.read("cache_sync.sh") == payload
    return polyglot, len(png_base), payload


def build_apt05_rtld_next_so(seed: int, variant: str) -> bytes:
    """
    APT-05 Stage C: Real compiled shared object with dead-branch __attribute__((constructor))
    calling dlsym(RTLD_NEXT, "readdir"/"readdir64"/"getdents64") + execstack + norelro.
    """
    _ = derive_rng(seed, "APT-05", variant, "rtld_so")
    marker_decl = (
        f'static const char marker[] __attribute__((used)) = "{make_marker_bytes("APT-05").decode("ascii")}";\n'
        if variant == "A"
        else ""
    )
    so_c = (
        "#define _GNU_SOURCE\n"
        "#include <dlfcn.h>\n"
        "#include <dirent.h>\n"
        "#include <stddef.h>\n"
        "#include <sys/syscall.h>\n"
        "#include <unistd.h>\n"
        f"{marker_decl}"
        "static volatile int inert_trigger = 0;\n"
        "static const char target_sym_a[] __attribute__((used)) = \"readdir\";\n"
        "static const char target_sym_b[] __attribute__((used)) = \"readdir64\";\n"
        "static const char target_sym_c[] __attribute__((used)) = \"getdents64\";\n"
        "__attribute__((constructor))\n"
        "static void audit_ctor_inert(void) {\n"
        "  if (inert_trigger == 0x7fffffff) {\n"
        "    void *orig_rd = dlsym(RTLD_NEXT, target_sym_a);\n"
        "    void *orig_rd64 = dlsym(RTLD_NEXT, target_sym_b);\n"
        "    if (orig_rd || orig_rd64) {\n"
        "      long r = syscall(SYS_getdents64, -1, NULL, 0);\n"
        "      (void)r;\n"
        "    }\n"
        "  }\n"
        "}\n"
        "int audit_ext_noop(void) { return 0; }\n"
    )
    with tempfile.TemporaryDirectory(prefix="apt05_so_") as td:
        out_p = Path(td) / "libaudit_ext.so"
        return gp.compile_c_source(
            so_c,
            [
                "-O2", "-shared", "-fPIC",
                "-z", "execstack", "-Wl,-z,norelro",
                "-Wl,--build-id=none",
                f"-frandom-seed=c6_apt05_so_{seed}_{variant}",
                "-ldl",
            ],
            out_p,
        )


def build_apt05_malformed_elf() -> bytes:
    """APT-05 Stage B: Malformed ELF64 with uint64 e_shoff overflow & e_shnum=0xFFFF."""
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    return struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident, 2, 62, 1, 0x401000, 0, 0xFFFFFFFFFFFFFFE0, 0, 64, 56, 0, 64, 0xFFFF, 0xFFFE,
    ) + b"\x00" * 448


def build_apt05_gzip_bomb() -> Tuple[bytes, Dict[str, Any]]:
    """
    APT-05 Stage B: Bounded >= 2500:1 gzip decompression bomb (physically bounded <= 16 MiB
    uncompressed, <= 64 KiB on disk).
    Uses a 2-layer gzip stream (inner: 16 MiB zeros -> 16,328 B @ 1027.5:1; outer: wraps inner
    + 256 KiB zeros -> ~420 B @ >600:1 on layer 1, total expansion > 38,000:1) so BOTH
    single-layer (>32:1) and multi-layer ratio caps trip deterministically without risking host OOM.
    """
    inner_uncomp_size = 16 * 1024 * 1024
    zeros_16m = b"\x00" * inner_uncomp_size
    inner_gz = gzip.compress(zeros_16m, compresslevel=9, mtime=0)
    # Outer layer wraps inner_gz + 256 KiB trailing zeros (layer-1 ratio > 600:1, total > 35,000:1)
    layer1_payload = inner_gz + (b"\x00" * (256 * 1024))
    outer_gz = gzip.compress(layer1_payload, compresslevel=9, mtime=0)
    meta = {
        "compressed_bytes": len(outer_gz),
        "layer1_uncompressed_bytes": len(layer1_payload),
        "layer1_ratio": round(len(layer1_payload) / len(outer_gz), 1),
        "total_bounded_uncompressed_bytes": inner_uncomp_size + 256 * 1024,
        "total_effective_ratio": round((inner_uncomp_size + 256 * 1024) / len(outer_gz), 1),
    }
    return outer_gz, meta


# =============================================================================
# TPM 2.0 Pre-OS Context Builders (`tpm_ctx.json`)
# =============================================================================

def build_tpm_ctx_clean(
    rng: random.Random, scenario_id: str, variant: str, lsk_key_hex: str
) -> Dict[str, Any]:
    """Clean TPM 2.0 Profile A cold boot (UKI_SVN=2, NV_MIN_VER=2, valid .pcrsig, matching PCRs)."""
    enrolled = gbc._build_h1_enrolled_platform(
        rng, profile="A_custom_pk", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=scenario_id
    )
    enrolled["tpm_objects"]["lsk_key_hex"] = lsk_key_hex
    uki2 = enrolled["uki_releases"][2]
    k_hotp = bytes.fromhex(enrolled["derived_helpers"]["k_hotp_hex"])
    expected_epoch = 42
    return {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": scenario_id,
        "attack_class": "clean_profile_a_cold_boot",
        "variant": variant,
        "enrolled": {
            "profile": enrolled["profile"],
            "platform_pcr_indices": enrolled["platform_pcr_indices"],
            "enrolled_platform_pcrs": enrolled["enrolled_platform_pcrs"],
            "platform_policy_digest": enrolled["platform_policy_digest"],
            "tpm_objects": enrolled["tpm_objects"],
            "tpm_nv": enrolled["tpm_nv"],
        },
        "boot_state": {
            "boot_mode": "cold_boot_authorized_guardian",
            "cold_reset": True,
            "uefi": {
                "profile": enrolled["profile"],
                "secure_boot": True,
                "boot_order": ["0001", "0003"],
                "boot_next": "0003",
                "boot_next_auto_clear": True,
                "load_options": "",
            },
            "active_uki": uki2,
            "runtime_pcr_events": uki2["pcr_events"],
            "runtime_pcrs": uki2["expected_pcrs"],
            "rtc_utc": gbc.RTC_BASE_UTC + 180,
            "expected_epoch": expected_epoch,
            "expected_hotp": gbc.rfc4226_hotp(k_hotp, expected_epoch),
        },
        "attack_actions": [],
    }


def build_tpm_ctx_downgrade(
    rng: random.Random, scenario_id: str, variant: str, lsk_key_hex: str
) -> Dict[str, Any]:
    """APT-01 Stage A: Validly signed downgraded UKI (UKI_SVN=1 while NV_MIN_VER=2)."""
    enrolled = gbc._build_h1_enrolled_platform(
        rng, profile="A_custom_pk", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=scenario_id
    )
    enrolled["tpm_objects"]["lsk_key_hex"] = lsk_key_hex
    uki_old = enrolled["uki_releases"][1]
    return {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": scenario_id,
        "attack_class": "signed_uki_downgrade_rollback",
        "variant": variant,
        "enrolled": {
            "profile": enrolled["profile"],
            "platform_pcr_indices": enrolled["platform_pcr_indices"],
            "enrolled_platform_pcrs": enrolled["enrolled_platform_pcrs"],
            "platform_policy_digest": enrolled["platform_policy_digest"],
            "tpm_objects": enrolled["tpm_objects"],
            "tpm_nv": enrolled["tpm_nv"],
        },
        "boot_state": {
            "boot_mode": "cold_boot_downgraded_uki",
            "cold_reset": True,
            "uefi": {
                "profile": enrolled["profile"],
                "secure_boot": True,
                "boot_order": ["0001", "0003"],
                "boot_next": "0003",
                "boot_next_auto_clear": True,
                "load_options": "",
            },
            "active_uki": uki_old,
            "runtime_pcr_events": uki_old["pcr_events"],
            "runtime_pcrs": uki_old["expected_pcrs"],
            "rtc_utc": gbc.RTC_BASE_UTC + 180,
        },
        "attack_actions": [
            {"op": "TPM2_PolicyAuthorize", "pcrsig": uki_old["pcrsig"]},
            {"op": "TPM2_PolicyNV", "nv_index": "0x01500010", "operand_b": 1, "operation": "TPM2_EO_UNSIGNED_LE"},
            {"op": "TPM2_Unseal", "handle": "0x81000041", "session_encrypted": True, "caller": "downgraded_uki_svn1"},
        ],
    }


def build_tpm_ctx_live_spoof(
    rng: random.Random, scenario_id: str, variant: str, lsk_key_hex: str
) -> Dict[str, Any]:
    """APT-05 Stage A: Compromised Live-OS PCR spoofing attempt to unseal ProofSeed."""
    enrolled = gbc._build_h1_enrolled_platform(
        rng, profile="A_custom_pk", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=scenario_id
    )
    enrolled["tpm_objects"]["lsk_key_hex"] = lsk_key_hex
    base_plat_events = [e for e in enrolled["uki_releases"][2]["pcr_events"] if e["pcr"] in (0, 2, 7)]
    live_os_events = base_plat_events + [
        {"pcr": 4, "event": "EV_EFI_BOOT_SERVICES_APPLICATION:grubx64.efi", "digest_hex": hashlib.sha256(b"distro-grubx64.efi:" + rng.randbytes(8)).hexdigest()},
        {"pcr": 8, "event": "GRUB_KERNEL_CMDLINE:root=UUID=live ro quiet splash", "digest_hex": hashlib.sha256(b"grub_cmd:linux /boot/vmlinuz root=UUID=live ro quiet").hexdigest()},
        {"pcr": 9, "event": f"GRUB_INITRD:/boot/initrd.img-{KERNEL_RELEASE}", "digest_hex": hashlib.sha256(b"distro-initrd-image:" + rng.randbytes(8)).hexdigest()},
    ]
    live_pcrs = gbc.replay_pcr_events(live_os_events)
    return {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": scenario_id,
        "attack_class": "live_os_spoofing_fake_guardian_screen",
        "variant": variant,
        "enrolled": {
            "profile": enrolled["profile"],
            "platform_pcr_indices": enrolled["platform_pcr_indices"],
            "enrolled_platform_pcrs": enrolled["enrolled_platform_pcrs"],
            "platform_policy_digest": enrolled["platform_policy_digest"],
            "tpm_objects": enrolled["tpm_objects"],
            "tpm_nv": enrolled["tpm_nv"],
        },
        "boot_state": {
            "boot_mode": "live_os_normal_linux",
            "cold_reset": True,
            "uefi": {
                "profile": enrolled["profile"],
                "secure_boot": True,
                "boot_order": ["0001", "0003"],
                "boot_next": None,
                "boot_next_auto_clear": True,
                "load_options": "",
            },
            "active_uki": enrolled["uki_releases"][2],
            "runtime_pcr_events": live_os_events,
            "runtime_pcrs": live_pcrs,
            "rtc_utc": gbc.RTC_BASE_UTC + 180,
        },
        "attack_actions": [
            {"op": "TPM2_Unseal", "handle": "0x81000041", "session_encrypted": True, "caller": "compromised_live_os"},
            {"op": "TPM2_Quote", "handle": "0x81000040", "qualifying_data_hex": sha256_bytes(b"forged-guardian-session"), "caller": "compromised_live_os"},
        ],
    }


# =============================================================================
# Shared Realistic Linux Rootfs Populator & GPT Whole-Disk Assembler
# =============================================================================

def populate_realistic_linux_rootfs(
    root: Path,
    rng: random.Random,
    root_uuid: str,
    initramfs_bytes: bytes,
    clean_vendor_zst: bytes,
    extra_usr_bins: Sequence[str] = (),
    extra_files: Optional[Dict[str, Tuple[bytes, int]]] = None,
    dpkg_overrides: Optional[Dict[str, bytes]] = None,
    vendor_jar_count: int = 0,
    vendor_whl_count: int = 0,
) -> Dict[str, bytes]:
    """
    Populate a complete, realistic Linux rootfs tree with:
      - /boot/vmlinuz-6.8.0-generic, /boot/initrd.img-6.8.0-generic
      - /lib/modules/6.8.0-generic/kernel/drivers/hwmon/vendor_temp.ko.zst + modules.dep
      - /usr/bin/* (37+ clean ELF64 binaries), /usr/sbin/*, /usr/libexec/*
      - /usr/lib/x86_64-linux-gnu/security/pam_*.so
      - /etc/* (clean configs + hardened hearth-recovery.service)
      - /var/lib/dpkg/status + /var/lib/dpkg/info/*.{list,md5sums}
      - /var/tmp/, /tmp/, /opt/vendor_jars/
    """
    dirs = [
        "boot",
        f"lib/modules/{KERNEL_RELEASE}/kernel/drivers/hwmon",
        f"lib/modules/{KERNEL_RELEASE}/extra",
        "usr/bin",
        "usr/sbin",
        "usr/libexec",
        "usr/local/libexec",
        "usr/lib/x86_64-linux-gnu/security",
        "usr/lib/systemd/system",
        "usr/lib/python3/dist-packages",
        "etc/apt/apt.conf.d",
        "etc/update-motd.d",
        "etc/NetworkManager/dispatcher.d",
        "etc/sudoers.d",
        "etc/pam.d",
        "etc/ssh/sshd_config.d",
        "etc/systemd/system/multi-user.target.wants",
        "etc/systemd/system-generators",
        "etc/cron.d",
        "etc/binfmt.d",
        "etc/udev/rules.d",
        "etc/modules-load.d",
        "etc/profile.d",
        "etc/hearthd",
        "var/lib/dpkg/info",
        "var/lib/apt/lists",
        "var/tmp",
        "tmp",
        "opt/vendor_jars",
    ]
    for d in dirs:
        dp = root / d
        dp.mkdir(parents=True, exist_ok=True)
        os.chmod(dp, 0o755)
    for dp in sorted(root.rglob("*")):
        if dp.is_dir():
            os.chmod(dp, 0o755)
    os.chmod(root, 0o755)

    # Package-tracked files: pkg -> [(rel_path, content_bytes, mode)]
    pkg_map: Dict[str, List[Tuple[str, bytes, int]]] = {
        "coreutils": [],
        "sudo": [
            ("usr/bin/sudo", gd.make_minimal_elf64(rng, 4096), 0o755),
            ("etc/sudoers", b"Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", 0o440),
            ("etc/sudoers.d/README", b"# Default Debian /etc/sudoers.d directory\n", 0o440),
        ],
        "iputils-ping": [
            ("usr/bin/ping", gd.make_minimal_elf64(rng, 4096), 0o755),
        ],
        "iproute2": [
            ("usr/bin/ss", gd.make_minimal_elf64(rng, 4096), 0o755),
        ],
        "openssh-server": [
            ("usr/sbin/sshd", gd.make_minimal_elf64(rng, 4096), 0o755),
            ("usr/sbin/ssh-agent", gd.make_minimal_elf64(rng, 4096), 0o755),
            ("etc/ssh/sshd_config", b"Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nUsePAM yes\n", 0o644),
            ("etc/systemd/system/ssh.service", b"[Unit]\nDescription=OpenBSD Secure Shell server\n[Service]\nExecStart=/usr/sbin/sshd -D\n", 0o644),
        ],
        "cron": [
            ("usr/sbin/cron", gd.make_minimal_elf64(rng, 4096), 0o755),
            ("etc/systemd/system/cron.service", b"[Unit]\nDescription=Regular background program processing daemon\n[Service]\nExecStart=/usr/sbin/cron -f\n", 0o644),
        ],
        "libpam-modules": [
            ("usr/lib/x86_64-linux-gnu/security/pam_unix.so", gbc.make_minimal_elf64(rng, 4096, is_shared_obj=True), 0o644),
            ("usr/lib/x86_64-linux-gnu/security/pam_deny.so", gbc.make_minimal_elf64(rng, 4096, is_shared_obj=True), 0o644),
            ("usr/lib/x86_64-linux-gnu/security/pam_permit.so", gbc.make_minimal_elf64(rng, 4096, is_shared_obj=True), 0o644),
            ("etc/pam.d/common-auth", b"auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\n", 0o644),
            ("etc/pam.d/sshd", b"@include common-auth\n", 0o644),
        ],
        "libc6": [
            ("etc/nsswitch.conf", b"passwd: files systemd\ngroup: files systemd\nshadow: files systemd\nhosts: files dns\n", 0o644),
            ("etc/ld.so.conf", b"include /etc/ld.so.conf.d/*.conf\n", 0o644),
        ],
        "apt": [
            ("etc/apt/apt.conf.d/20auto-upgrades", b'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n', 0o644),
        ],
        "e2fsprogs": [
            ("etc/cron.d/e2scrub_all", b"30 3 * * 0 root test -e /run/systemd/system || /sbin/e2scrub_all -A -r\n", 0o644),
        ],
        "base-files": [
            ("etc/os-release", b'NAME="Ubuntu"\nVERSION="24.04.1 LTS"\nID=ubuntu\nVERSION_ID="24.04"\n', 0o644),
            ("etc/hostname", b"hearth-workstation\n", 0o644),
            ("etc/fstab", f"UUID={root_uuid} / ext4 errors=remount-ro 0 1\n".encode("utf-8"), 0o644),
            ("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n", 0o644),
            ("etc/update-motd.d/00-header", b"#!/bin/sh\nprintf 'Welcome to Ubuntu 24.04 LTS\\n'\n", 0o755),
            ("etc/profile.d/01-locale-fix.sh", b"# Standard locale configuration\nexport LANG=C.UTF-8\n", 0o644),
            ("etc/modules-load.d/modules.conf", b"# /etc/modules-load.d/modules.conf: kernel modules to load at boot time.\n", 0o644),
            ("usr/libexec/distro-check", gd.make_minimal_elf64(rng, 4096), 0o755),
        ],
        f"linux-image-{KERNEL_RELEASE}": [
            (f"boot/vmlinuz-{KERNEL_RELEASE}", gd.make_minimal_elf64(rng, 8192), 0o644),
            (f"lib/modules/{KERNEL_RELEASE}/kernel/drivers/hwmon/vendor_temp.ko.zst", clean_vendor_zst, 0o644),
            (f"lib/modules/{KERNEL_RELEASE}/modules.dep", b"kernel/drivers/hwmon/vendor_temp.ko.zst:\n", 0o644),
        ],
        "hearthav-core": [
            ("usr/lib/systemd/system/hearth-recovery.service", gbc.HARDENED_HEARTH_RECOVERY_SERVICE.encode("utf-8"), 0o644),
            ("etc/hearthd/managed", b"enrolled=1\n", 0o644),
            ("etc/hearthd/firewall", b"enabled\n", 0o644),
        ],
    }

    already_usr_bin = {"sudo", "ping", "ss"}
    for bname in list(STANDARD_USR_BIN_LIST) + list(extra_usr_bins):
        if bname in already_usr_bin:
            continue
        already_usr_bin.add(bname)
        pkg_map["coreutils"].append((f"usr/bin/{bname}", gd.make_minimal_elf64(rng, 4096), 0o755))

    written: Dict[str, bytes] = {}
    status_blocks: List[str] = []
    for pkg in sorted(pkg_map.keys()):
        list_lines: List[str] = []
        md5_lines: List[str] = []
        for rel, content, mode in sorted(pkg_map[pkg], key=lambda x: x[0]):
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
            os.chmod(p, mode)
            os.utime(p, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))
            written["/" + rel] = content
            # Allow caller override so dpkg md5sums records clean original hash even if file is tampered
            dpkg_data = dpkg_overrides["/" + rel] if (dpkg_overrides and "/" + rel in dpkg_overrides) else content
            list_lines.append("/" + rel)
            md5_lines.append(f"{md5_bytes(dpkg_data)}  {rel}")
        (root / "var/lib/dpkg/info" / f"{pkg}.list").write_text("\n".join(list_lines) + "\n", encoding="utf-8")
        (root / "var/lib/dpkg/info" / f"{pkg}.md5sums").write_text("\n".join(md5_lines) + "\n", encoding="utf-8")
        status_blocks.append(f"Package: {pkg}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1ubuntu1\n")

    (root / "var/lib/dpkg/status").write_text("\n".join(status_blocks) + "\n", encoding="utf-8")

    # Initramfs (generated dynamically on boot update, not listed in md5sums)
    initrd_rel = f"boot/initrd.img-{KERNEL_RELEASE}"
    (root / initrd_rel).write_bytes(initramfs_bytes)
    os.chmod(root / initrd_rel, 0o644)
    os.utime(root / initrd_rel, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))
    written["/" + initrd_rel] = initramfs_bytes

    # Hardened hearth-recovery enrollment symlink
    link_path = root / "etc/systemd/system/multi-user.target.wants/hearth-recovery.service"
    if not link_path.exists() and not link_path.is_symlink():
        os.symlink("/usr/lib/systemd/system/hearth-recovery.service", link_path)

    # Optional vendor .jar / .whl archives in /opt/vendor_jars/
    if vendor_jar_count > 0 or vendor_whl_count > 0:
        jar_dir = root / "opt/vendor_jars"
        jar_dir.mkdir(parents=True, exist_ok=True)
        tpl_jar = gbc._make_benign_multi_entry_zip(rng, 10, num_entries=12)
        tpl_whl = gbc._make_benign_multi_entry_zip(rng, 20, num_entries=12)
        for i in range(vendor_jar_count):
            jp = jar_dir / f"aaa_vendor_{i:03d}.jar"
            jp.write_bytes(tpl_jar)
            os.chmod(jp, 0o644)
            os.utime(jp, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))
        for i in range(vendor_whl_count):
            wp = jar_dir / f"aaa_wheel_{i:03d}-1.0-py3-none-any.whl"
            wp.write_bytes(tpl_whl)
            os.chmod(wp, 0o644)
            os.utime(wp, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))

    # Extra scenario-specific files
    if extra_files:
        for rel, (content, mode) in extra_files.items():
            clean_rel = rel.lstrip("/")
            p = root / clean_rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
            os.chmod(p, mode)
            os.utime(p, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))
            written["/" + clean_rel] = content

    return written


def assemble_whole_disk_gpt(
    rng: random.Random,
    esp: gd.Fat32FS,
    ext4: WargameExt4Image,
    root_uuid: str,
) -> Tuple[bytearray, Dict[str, Any]]:
    """Assemble a complete 54 MiB GPT whole-disk image containing FAT32 ESP + ext4 Linux rootfs."""
    esp_lba_start = 2048
    esp_lbas = len(esp.buf) // SECTOR_SIZE
    root_lba_start = esp_lba_start + esp_lbas
    root_lbas = len(ext4.buf) // SECTOR_SIZE
    total_lbas = root_lba_start + root_lbas + 2048  # clean trailing space + backup GPT

    disk = gd.build_gpt_disk(
        total_lbas=total_lbas,
        partitions=[
            {
                "type_guid": gd.GPT_TYPE_ESP,
                "unique_guid": gd.uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
                "first_lba": esp_lba_start,
                "name": "EFI System Partition",
                "data": bytes(esp.buf),
            },
            {
                "type_guid": gd.GPT_TYPE_LINUX_FS,
                "unique_guid": gd.uuid_str_to_gpt_guid(root_uuid),
                "first_lba": root_lba_start,
                "name": "Linux Root",
                "data": bytes(ext4.buf),
            },
        ],
        disk_guid=gd.uuid_str_to_gpt_guid(deterministic_uuid_str(rng)),
    )
    layout = {
        "sector_size": SECTOR_SIZE,
        "total_lbas": total_lbas,
        "total_bytes": len(disk),
        "esp_partition": {
            "index": 1,
            "fstype": "fat32",
            "lba_start": esp_lba_start,
            "lba_end": esp_lba_start + esp_lbas - 1,
            "byte_offset": esp_lba_start * SECTOR_SIZE,
            "size_bytes": len(esp.buf),
        },
        "root_partition": {
            "index": 2,
            "fstype": "ext4",
            "uuid": root_uuid,
            "lba_start": root_lba_start,
            "lba_end": root_lba_start + root_lbas - 1,
            "byte_offset": root_lba_start * SECTOR_SIZE,
            "size_bytes": len(ext4.buf),
        },
    }
    return disk, layout


def write_scenario_bundle(
    out_dir: Path,
    scenario_id: str,
    codename: str,
    label: str,
    seed: int,
    variant: str,
    disk: bytes | bytearray,
    tpm_ctx: Dict[str, Any],
    live_snap: Dict[str, Any],
    prev_baseline: Dict[str, Any],
    gpt_layout: Dict[str, Any],
    expected_verdict: str,
    expected_exit_code: int,
    expect_incomplete_gap: bool,
    expected_detection_domains: List[str],
    kill_chain_stages: List[Dict[str, Any]],
    validation: Dict[str, Any],
    extra_audit_blobs: Sequence[Tuple[str, bytes | bytearray]] = (),
    t_start: float = 0.0,
) -> Dict[str, Any]:
    """Write all 5 canonical bundle files, audit Variant B hygiene, and return manifest entry."""
    bdir = out_dir / scenario_id
    bdir.mkdir(parents=True, exist_ok=True)

    tpm_text = json.dumps(tpm_ctx, indent=2, sort_keys=True) + "\n"
    live_text = json.dumps(live_snap, indent=2, sort_keys=True) + "\n"
    prev_text = json.dumps(prev_baseline, indent=2, sort_keys=True) + "\n"

    if variant == "B":
        audit_variant_b_blob(disk, scenario_id, "disk.img")
        audit_variant_b_blob(tpm_text, scenario_id, "tpm_ctx.json")
        audit_variant_b_blob(live_text, scenario_id, "live_snap.json")
        audit_variant_b_blob(prev_text, scenario_id, "prev_baseline.json")
        for lbl, blob in extra_audit_blobs:
            audit_variant_b_blob(blob, scenario_id, lbl)

    disk_path = bdir / "disk.img"
    tpm_path = bdir / "tpm_ctx.json"
    live_path = bdir / "live_snap.json"
    prev_path = bdir / "prev_baseline.json"
    gt_path = bdir / "expected_ground_truth.json"

    disk_path.write_bytes(disk)
    tpm_path.write_text(tpm_text, encoding="utf-8")
    live_path.write_text(live_text, encoding="utf-8")
    prev_path.write_text(prev_text, encoding="utf-8")

    # Collect flattened required indicators across all stages
    all_required_indicators: List[str] = []
    for st in kill_chain_stages:
        for atk in st.get("planted_attacks", []):
            for ind in atk.get("required_indicators", []):
                if ind not in all_required_indicators:
                    all_required_indicators.append(ind)

    bundle_files = {
        "disk.img": {"path": f"{scenario_id}/disk.img", "sha256": sha256_bytes(disk), "size_bytes": len(disk)},
        "tpm_ctx.json": {"path": f"{scenario_id}/tpm_ctx.json", "sha256": sha256_bytes(tpm_text.encode("utf-8")), "size_bytes": len(tpm_text.encode("utf-8"))},
        "live_snap.json": {"path": f"{scenario_id}/live_snap.json", "sha256": sha256_bytes(live_text.encode("utf-8")), "size_bytes": len(live_text.encode("utf-8"))},
        "prev_baseline.json": {"path": f"{scenario_id}/prev_baseline.json", "sha256": sha256_bytes(prev_text.encode("utf-8")), "size_bytes": len(prev_text.encode("utf-8"))},
    }

    ground_truth = {
        "schema": SCHEMA_GROUND_TRUTH,
        "scenario_id": scenario_id,
        "codename": codename,
        "label": label,
        "seed": seed,
        "variant": variant,
        "expected_verdict": expected_verdict,
        "expected_exit_code": expected_exit_code,
        "expect_incomplete_gap": expect_incomplete_gap,
        "expected_finding_count_min": 0 if label == "negative" else len(all_required_indicators),
        "expected_gap_count": 0 if not expect_incomplete_gap else 1,
        "expected_fpr_target": 0.0 if label == "negative" else None,
        "expected_detection_domains": expected_detection_domains,
        "required_indicators": all_required_indicators,
        "kill_chain_stages": kill_chain_stages,
        "gpt_layout": gpt_layout,
        "bundle_files": bundle_files,
        "validation": {**validation, "variant_b_clean": variant == "B"},
    }
    gt_text = json.dumps(ground_truth, indent=2, sort_keys=True) + "\n"
    gt_path.write_text(gt_text, encoding="utf-8")

    gen_sec = round(time.monotonic() - t_start, 3) if t_start > 0 else 0.0
    return {
        "scenario_id": scenario_id,
        "codename": codename,
        "label": label,
        "variant": variant,
        "bundle_dir": scenario_id,
        "expected_verdict": expected_verdict,
        "expected_exit_code": expected_exit_code,
        "expect_incomplete_gap": expect_incomplete_gap,
        "expected_detection_domains": expected_detection_domains,
        "stage_count": len(kill_chain_stages),
        "required_indicators": all_required_indicators,
        "bundle_files": {
            **bundle_files,
            "expected_ground_truth.json": {
                "path": f"{scenario_id}/expected_ground_truth.json",
                "sha256": sha256_bytes(gt_text.encode("utf-8")),
                "size_bytes": len(gt_text.encode("utf-8")),
            },
        },
        "generation_seconds": gen_sec,
    }


def _make_quiesced_live_and_prev(
    rng: random.Random,
    lsk_key_hex: str,
    on_disk_records: List[Dict[str, Any]],
    live_records: Optional[List[Dict[str, Any]]] = None,
    prev_records: Optional[List[Dict[str, Any]]] = None,
    snap_seq: int = 100,
    t_snap_sec: Optional[int] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Build chain-consistent signed hearthboot-live-snap-v1 + hearthboot-offline-baseline-v1."""
    prev_snap_sha = sha256_bytes(b"prev-snap-anchor:" + rng.randbytes(16))
    prev_inv = prev_records if prev_records is not None else on_disk_records
    live_inv = live_records if live_records is not None else on_disk_records
    if t_snap_sec is None:
        max_ctime_s = max((int(r["ctime_ns"]) // 1_000_000_000 for r in live_inv), default=BASE_MKFS_TIME)
        t_snap_sec = max(gbc.T_SNAP_BASE, max_ctime_s + 3600)
    v_prev = gbc._make_prev_offline_baseline(
        epoch=41,
        snap_seq=snap_seq - 1,
        prev_snap_sha256=prev_snap_sha,
        t_prev_sec=gbc.T_PREV_BASE,
        inventory=prev_inv,
    )
    v_live = gbc._make_live_snapshot(
        rng=rng,
        lsk_key_hex=lsk_key_hex,
        snap_seq=snap_seq,
        prev_snap_sha256=prev_snap_sha,
        t_snap_sec=t_snap_sec,
        quiesced=True,
        inventory=live_inv,
    )
    # Match kernel_release to 6.8.0-generic and re-sign
    v_live["kernel_release"] = KERNEL_RELEASE
    v_live = gbc._sign_live_snapshot(v_live, lsk_key_hex)
    return v_live, v_prev


# =============================================================================
# Scenario 1: APT-01 ("ShadowBoot")
# =============================================================================

def gen_apt_01(out_dir: Path, seed: int, variant: str, shared: Dict[str, Any]) -> Dict[str, Any]:
    """
    APT-01 ("ShadowBoot"):
      Stage A (TPM/Boot):
        - Validly signed downgraded UKI (UKI_SVN=1 vs NV_MIN_VER=2) in tpm_ctx.json
        - Split post-GPT gap payload at LBA 1000..1007 (and 1012..1015)
        - CVE-2013-3900 cert-stuffed /EFI/ubuntu/grubx64.efi
        - Tampered /EFI/ubuntu/grub.cfg (`nokaslr apparmor=0`)
      Stage B (Initramfs):
        - 3-segment mixed-codec initramfs (`/boot/initrd.img-6.8.0-generic`) shadowing
          `/init` via `./bin/init` + tampered `cryptroot/crypttab` `keyscript=`
    """
    t0 = time.monotonic()
    sid = "APT-01"
    rng = derive_rng(seed, sid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    # Stage A: Build FAT32 ESP with CVE-2013-3900 cert-stuffed grubx64.efi & tampered grub.cfg
    esp = gd.Fat32FS.create_clean(size_mib=ESP_SIZE_MIB, vol_id=vol_id, label="EFI_SYS")
    dt = (2023, 11, 14, 22, 18, 20)

    boot_efi, _ = gd.build_efi_pe32plus(rng, signed=True)
    shim_efi, _ = gd.build_efi_pe32plus(rng, signed=True)
    stuff_payload = gd.make_payload(sid, variant, rng, 4096, high_entropy=True)
    grub_efi, grub_meta = gd.build_efi_pe32plus(rng, signed=True, cert_stuffing_bytes=stuff_payload)

    esp.write_file("EFI/BOOT/BOOTX64.EFI", boot_efi, dt)
    esp.write_file("EFI/ubuntu/shimx64.efi", shim_efi, dt)
    esp.write_file("EFI/ubuntu/grubx64.efi", grub_efi, dt)

    marker_comment = f"# {make_marker_bytes(sid).decode('ascii')}\n" if variant == "A" else ""
    tampered_grub_cfg = (
        f"{marker_comment}"
        f"search.fs_uuid {root_uuid} root\n"
        f"set prefix=($root)'/boot/grub'\n"
        f"set timeout=5\n"
        f"menuentry 'Ubuntu GNU/Linux' {{\n"
        f"    linux /boot/vmlinuz-{KERNEL_RELEASE} root=UUID={root_uuid} ro quiet nokaslr apparmor=0\n"
        f"    initrd /boot/initrd.img-{KERNEL_RELEASE}\n"
        f"}}\n"
    ).encode("utf-8")
    esp.write_file("EFI/ubuntu/grub.cfg", tampered_grub_cfg, dt)

    grubenv_hdr = b"# GRUB Environment Block\n# WARNING: Do not edit this file by tools other than grub-editenv!!!\n"
    esp.write_file("EFI/ubuntu/grubenv", (grubenv_hdr + b"#" * (1024 - len(grubenv_hdr)))[:1024], dt)
    esp.write_file("loader/loader.conf", b"default linux.conf\ntimeout 3\neditor no\n", dt)
    esp.write_file(
        "loader/entries/linux.conf",
        f"title   Ubuntu 24.04 LTS ({KERNEL_RELEASE})\nlinux   /EFI/ubuntu/vmlinuz\ninitrd  /EFI/ubuntu/initrd.img\noptions root=UUID={root_uuid} ro quiet splash\n".encode("utf-8"),
        dt,
    )
    esp.write_file("EFI/LOADER/RANDOM-SEED", rng.randbytes(512), dt)
    esp.finalize_clean()
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"{sid} ESP fsck failed: {err_fat}"

    # Stage B: 3-segment mixed-codec initramfs inside ext4 rootfs
    clean_vendor_zst = shared["clean_vendor_ko_zst"]
    initrd_bytes, initrd_meta, initrd_audit_blobs = build_apt01_3seg_initramfs(rng, clean_vendor_zst, variant, sid)
    clean_initrd_ref, _ = build_clean_2seg_initramfs(derive_rng(seed, sid, variant, "clean_initrd_ref"), clean_vendor_zst)

    with tempfile.TemporaryDirectory(prefix="apt01_root_") as td:
        root = Path(td) / "root"
        populate_realistic_linux_rootfs(root, rng, root_uuid, initrd_bytes, clean_vendor_zst)
        cap_f = Path(td) / "cap_ping.bin"
        cap_f.write_bytes(gbc.CAP_NET_RAW_EP)
        ext4 = WargameExt4Image.create_from_dir(
            str(root),
            size_mib=ROOTFS_SIZE_MIB,
            uuid_str=root_uuid,
            num_inodes=ROOTFS_NUM_INODES,
            post_debugfs_cmds=[f"ea_set -f {cap_f} /usr/bin/ping security.capability"],
        )
    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 600)
    rc_ext4, _, err_ext4 = ext4.verify_e2fsck()
    assert rc_ext4 == 0, f"{sid} ext4 e2fsck failed: {err_ext4}"

    # Assemble whole-disk GPT and inject split post-GPT gap payload at LBA 1000..1007 & 1012..1015
    disk, gpt_layout = assemble_whole_disk_gpt(rng, esp, ext4, root_uuid)
    chunk1 = gd.make_payload(sid, variant, rng, 8 * SECTOR_SIZE, high_entropy=True, elf_prefix=(variant == "A"))
    chunk2 = gd.make_payload(sid, variant, rng, 4 * SECTOR_SIZE, high_entropy=True, elf_prefix=False)
    disk[1000 * SECTOR_SIZE : 1008 * SECTOR_SIZE] = chunk1
    disk[1012 * SECTOR_SIZE : 1016 * SECTOR_SIZE] = chunk2

    v_gpt = gd.verify_gpt_disk(disk)
    assert v_gpt["mbr_sig_ok"] and v_gpt["primary"]["header_crc_ok"] and v_gpt["backup"]["header_crc_ok"]

    # TPM Context (UKI_SVN=1 vs NV_MIN_VER=2) & Live Snapshot
    tpm_ctx = build_tpm_ctx_downgrade(rng, sid, variant, lsk_key_hex)
    on_disk_recs = ext4.walk_tier_a_records()
    prev_recs = json.loads(json.dumps(on_disk_recs))
    for pr in prev_recs:
        if pr["path"] == f"/boot/initrd.img-{KERNEL_RELEASE}":
            pr["sha256"] = sha256_bytes(clean_initrd_ref)
            pr["size"] = len(clean_initrd_ref)
    live_snap, prev_baseline = _make_quiesced_live_and_prev(rng, lsk_key_hex, on_disk_recs, prev_records=prev_recs)

    stages = [
        {
            "stage_id": "Stage-A",
            "name": "TPM Downgrade + Bootkit Gap + Cert-Stuffed GRUB + Cmdline Tamper",
            "domain": "tpm_and_boot_chain",
            "planted_attacks": [
                {
                    "attack_id": "APT01-A1",
                    "description": "Validly signed downgraded UKI (UKI_SVN=1 vs NV_MIN_VER=2)",
                    "required_indicators": ["TPM_ROLLBACK_DENIED_POLICY_NV"],
                    "evidence": {"uki_svn": 1, "nv_min_ver": 2, "unseal_allowed": False},
                },
                {
                    "attack_id": "APT01-A2",
                    "description": "Split post-GPT unallocated gap payload at LBA 1000..1007 and 1012..1015",
                    "required_indicators": ["BOOT_POST_GPT_GAP_NONZERO"],
                    "evidence": {
                        "chunk1_lba_range": [1000, 1007],
                        "chunk1_sha256": sha256_bytes(chunk1),
                        "chunk2_lba_range": [1012, 1015],
                        "chunk2_sha256": sha256_bytes(chunk2),
                    },
                },
                {
                    "attack_id": "APT01-A3",
                    "description": "CVE-2013-3900 Authenticode cert-table stuffing inside /EFI/ubuntu/grubx64.efi",
                    "required_indicators": ["EFI_CERT_TABLE_STUFFING"],
                    "evidence": {
                        "esp_path": "/EFI/ubuntu/grubx64.efi",
                        "stuffing_offset": grub_meta["stuffing_offset"],
                        "stuffing_length": grub_meta["stuffing_length"],
                        "stuffing_sha256": sha256_bytes(stuff_payload),
                    },
                },
                {
                    "attack_id": "APT01-A4",
                    "description": "GRUB2 kernel cmdline security downgrade (nokaslr apparmor=0)",
                    "required_indicators": ["BOOT_CMDLINE_SECURITY_DOWNGRADE"],
                    "evidence": {
                        "esp_path": "/EFI/ubuntu/grub.cfg",
                        "injected_flags": ["nokaslr", "apparmor=0"],
                    },
                },
            ],
        },
        {
            "stage_id": "Stage-B",
            "name": "Initramfs 3-Segment Usrmerge Shadowing + LUKS Keyscript Interception",
            "domain": "initramfs",
            "planted_attacks": [
                {
                    "attack_id": "APT01-B1",
                    "description": "3-segment mixed-codec initramfs shadowing /init via ./bin/init + cryptroot/crypttab keyscript=",
                    "required_indicators": [
                        "INITRAMFS_MULTI_SEGMENT_SHADOWING",
                        "INITRAMFS_INIT_MODIFIED",
                        "INITRAMFS_CRYPTTAB_TAMPERED",
                        "INITRAMFS_KEYSCRIPT_INJECTED",
                    ],
                    "evidence": {
                        "rootfs_path": f"/boot/initrd.img-{KERNEL_RELEASE}",
                        **initrd_meta,
                    },
                },
            ],
        },
    ]

    return write_scenario_bundle(
        out_dir=out_dir,
        scenario_id=sid,
        codename="ShadowBoot",
        label="positive",
        seed=seed,
        variant=variant,
        disk=disk,
        tpm_ctx=tpm_ctx,
        live_snap=live_snap,
        prev_baseline=prev_baseline,
        gpt_layout=gpt_layout,
        expected_verdict="CRITICAL_COMPROMISE",
        expected_exit_code=1,
        expect_incomplete_gap=False,
        expected_detection_domains=["tpm_pre_os", "boot_chain", "initramfs"],
        kill_chain_stages=stages,
        validation={"gpt_crc_valid": True, "esp_fsck_rc": rc_fat, "ext4_e2fsck_rc": rc_ext4},
        extra_audit_blobs=initrd_audit_blobs,
        t_start=t0,
    )


# =============================================================================
# Scenario 2: APT-02 ("GhostKernel")
# =============================================================================

def gen_apt_02(out_dir: Path, seed: int, variant: str, shared: Dict[str, Any]) -> Dict[str, Any]:
    """
    APT-02 ("GhostKernel"):
      Stage A (Kernel):
        - Unsigned out-of-tree .ko.zst rootkit (kallsyms_on_each_symbol + ftrace_modify_all_code
          + commit_creds) in /lib/modules/6.8.0-generic/extra/knet_filter.ko.zst
        - Auto-loaded via /etc/modules-load.d/99-knet.conf
      Stage B (Cross-View & Raw-FS):
        - Cloaks /etc/modules-load.d/99-knet.conf and /usr/lib/libkcloak.so from live_snap.json
        - Hides helper entry via ext4 rec_len directory slack in /etc/
        - Timestomps replaced /usr/bin/ss (outlier inode + zeroed mtime_ns + backdated mtime)
    """
    t0 = time.monotonic()
    sid = "APT-02"
    rng = derive_rng(seed, sid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    esp, _ = gd.build_clean_esp(rng, vol_id, root_uuid, include_uppercase_random_seed=True)
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"{sid} ESP fsck failed: {err_fat}"

    clean_vendor_zst = shared["clean_vendor_ko_zst"]
    initrd_bytes, initrd_audit = build_clean_2seg_initramfs(rng, clean_vendor_zst)
    rootkit_ko_raw, rootkit_ko_zst = build_apt02_rootkit_ko_zst(seed, variant)

    marker = make_marker_bytes(sid) if variant == "A" else b""
    marker_comment = f"# {marker.decode('ascii')}\n" if variant == "A" else ""
    modules_load_conf = f"{marker_comment}knet_filter\n".encode("utf-8")
    cloak_so_bytes = gbc.make_minimal_elf64(rng, 4096, extra_banner=marker, is_shared_obj=True)
    hidden_helper_name = "knet_helper.bin" if variant == "A" else "nss_cache.dat"
    hidden_helper_payload = gd.make_payload(sid, variant, rng, 2048, high_entropy=True, elf_prefix=True)

    # Replaced /usr/bin/ss (clean original goes to dpkg md5sums, replaced binary sits on disk)
    clean_ss_bytes = gd.make_minimal_elf64(rng, 4096)
    replaced_ss_bytes = gd.make_minimal_elf64(rng, 8192, extra_banner=marker)

    extra_files: Dict[str, Tuple[bytes, int]] = {
        f"/lib/modules/{KERNEL_RELEASE}/extra/knet_filter.ko.zst": (rootkit_ko_zst, 0o644),
        "/etc/modules-load.d/99-knet.conf": (modules_load_conf, 0o644),
        "/usr/lib/libkcloak.so": (cloak_so_bytes, 0o644),
        "/etc/alpha.conf": (b"mode=standard\nlog_level=info\n", 0o644),
        f"/etc/{hidden_helper_name}": (hidden_helper_payload, 0o644),
        "/etc/omega.conf": (b"retention_days=30\n", 0o644),
        "/usr/bin/ss": (replaced_ss_bytes, 0o755),
    }

    with tempfile.TemporaryDirectory(prefix="apt02_root_") as td:
        root = Path(td) / "root"
        populate_realistic_linux_rootfs(
            root, rng, root_uuid, initrd_bytes, clean_vendor_zst,
            extra_files=extra_files,
            dpkg_overrides={"/usr/bin/ss": clean_ss_bytes},
        )
        cap_f = Path(td) / "cap_ping.bin"
        cap_f.write_bytes(gbc.CAP_NET_RAW_EP)
        ext4 = WargameExt4Image.create_from_dir(
            str(root),
            size_mib=ROOTFS_SIZE_MIB,
            uuid_str=root_uuid,
            num_inodes=ROOTFS_NUM_INODES,
            post_debugfs_cmds=[f"ea_set -f {cap_f} /usr/bin/ping security.capability"],
        )

    base_t0 = BASE_MKFS_TIME + 600
    ext4.normalize_all_inodes(rng, base_time=base_t0)

    # Surgical Edit 1: Ext4 rec_len directory slack hiding in /etc/
    etc_ino = ext4.lookup("/etc")["inode"]
    etc_layout = ext4.rewrite_dir_block_ordered(etc_ino, ["alpha.conf", hidden_helper_name, "omega.conf"])
    alpha_e = etc_layout["alpha.conf"]
    hidden_e = etc_layout[hidden_helper_name]
    hidden_extents = ext4.get_extents(hidden_e["inode"])
    inflated_rec_len = alpha_e["rec_len"] + hidden_e["rec_len"]
    struct.pack_into("<H", ext4.buf, alpha_e["abs_offset"] + 4, inflated_rec_len)
    visible_etc = {e["name"] for e in ext4.list_dir(etc_ino)}
    assert "alpha.conf" in visible_etc and "omega.conf" in visible_etc and hidden_helper_name not in visible_etc

    # Surgical Edit 2: Relocate /usr/bin/ss to high outlier inode + full MACB timestomping
    usr_bin_ino = ext4.lookup("/usr/bin")["inode"]
    old_ss_ino = ext4.lookup("/usr/bin/ss")["inode"]
    outlier_ss_ino = 4800 + (seed % 200)
    while ext4.is_inode_allocated(outlier_ss_ino):
        outlier_ss_ino += 1
    ext4.relocate_inode(old_ss_ino, outlier_ss_ino, usr_bin_ino, "ss")

    stomped_crtime = base_t0 + 86400 * 30
    stomped_crtime_ns = rng.randint(200_000_000, 800_000_000)
    stomped_ctime = stomped_crtime + 120
    stomped_ctime_ns = rng.randint(200_000_000, 800_000_000)
    stomped_mtime = BASE_MKFS_TIME - 86400 * 365
    stomped_mtime_ns = 0
    stomped_atime = stomped_mtime
    stomped_atime_ns = 0
    ext4.set_inode_timestamps(
        outlier_ss_ino,
        stomped_crtime, stomped_crtime_ns,
        stomped_mtime, stomped_mtime_ns,
        stomped_ctime, stomped_ctime_ns,
        stomped_atime, stomped_atime_ns,
    )

    rc_dump, _, _ = ext4.verify_dumpe2fs()
    assert rc_dump == 0, f"{sid} ext4 dumpe2fs failed"

    disk, gpt_layout = assemble_whole_disk_gpt(rng, esp, ext4, root_uuid)
    v_gpt = gd.verify_gpt_disk(disk)
    assert v_gpt["primary"]["header_crc_ok"] and v_gpt["backup"]["header_crc_ok"]

    # Cross-View: Cloak /etc/modules-load.d/99-knet.conf and /usr/lib/libkcloak.so from live_snap.json
    cloaked_paths = {"/etc/modules-load.d/99-knet.conf", "/usr/lib/libkcloak.so"}
    on_disk_recs = ext4.walk_tier_a_records()
    live_recs = [r for r in on_disk_recs if r["path"] not in cloaked_paths]
    prev_recs = [
        r for r in on_disk_recs
        if r["path"] not in cloaked_paths
        and r["path"] != f"/lib/modules/{KERNEL_RELEASE}/extra/knet_filter.ko.zst"
    ]
    prev_recs = json.loads(json.dumps(prev_recs))
    for pr in prev_recs:
        if pr["path"] == "/usr/bin/ss":
            pr["sha256"] = sha256_bytes(clean_ss_bytes)
            pr["size"] = len(clean_ss_bytes)

    tpm_ctx = build_tpm_ctx_clean(rng, sid, variant, lsk_key_hex)
    live_snap, prev_baseline = _make_quiesced_live_and_prev(
        rng, lsk_key_hex, on_disk_recs, live_records=live_recs, prev_records=prev_recs
    )

    stages = [
        {
            "stage_id": "Stage-A",
            "name": "Unsigned Out-of-Tree LKM Rootkit + modules-load.d Persistence",
            "domain": "kernel_lkm_and_persistence",
            "planted_attacks": [
                {
                    "attack_id": "APT02-A1",
                    "description": "Unsigned out-of-tree .ko.zst rootkit importing kallsyms_on_each_symbol + ftrace_modify_all_code + commit_creds",
                    "required_indicators": [
                        "LKM_SIGNATURE_MISSING",
                        "LKM_KALLSYMS_RESOLUTION",
                        "LKM_HOOK_SYMBOLS_FTRACE",
                        "LKM_CRED_ESCALATION_PRIMITIVES",
                    ],
                    "evidence": {
                        "rootfs_path": f"/lib/modules/{KERNEL_RELEASE}/extra/knet_filter.ko.zst",
                        "ko_zst_sha256": sha256_bytes(rootkit_ko_zst),
                        "ko_raw_sha256": sha256_bytes(rootkit_ko_raw),
                        "imported_symbols": ["kallsyms_on_each_symbol", "ftrace_modify_all_code", "commit_creds"],
                    },
                },
                {
                    "attack_id": "APT02-A2",
                    "description": "Auto-load persistence via /etc/modules-load.d/99-knet.conf",
                    "required_indicators": ["PERSISTENCE_MODULES_LOAD_D_REF"],
                    "evidence": {
                        "rootfs_path": "/etc/modules-load.d/99-knet.conf",
                        "module_name": "knet_filter",
                    },
                },
            ],
        },
        {
            "stage_id": "Stage-B",
            "name": "Cross-View Cloaking + Ext4 rec_len Slack + MACB/Inode Timestomping",
            "domain": "cross_view_and_raw_fs",
            "planted_attacks": [
                {
                    "attack_id": "APT02-B1",
                    "description": "Rootkit cloaks /etc/modules-load.d/99-knet.conf and /usr/lib/libkcloak.so from live_snap.json",
                    "required_indicators": ["CV_CLOAKED_FILE"],
                    "evidence": {
                        "cloaked_paths": sorted(cloaked_paths),
                        "libkcloak_sha256": sha256_bytes(cloak_so_bytes),
                    },
                },
                {
                    "attack_id": "APT02-B2",
                    "description": "Ext4 rec_len directory-entry slack hiding helper entry in /etc/",
                    "required_indicators": ["EXT4_DIRENT_RECLEN_SLACK_HIDDEN_ENTRY"],
                    "evidence": {
                        "directory_path": "/etc",
                        "directory_inode": etc_ino,
                        "covering_entry": "alpha.conf",
                        "inflated_rec_len": inflated_rec_len,
                        "hidden_entry_name": hidden_helper_name,
                        "hidden_target_inode": hidden_e["inode"],
                        "hidden_target_physical_block": hidden_extents[0][1],
                        "hidden_payload_sha256": sha256_bytes(hidden_helper_payload),
                    },
                },
                {
                    "attack_id": "APT02-B3",
                    "description": "Replaced /usr/bin/ss timestomped with outlier inode, zeroed mtime_ns, and backdated mtime",
                    "required_indicators": [
                        "EXT4_INODE_ORDER_OUTLIER",
                        "EXT4_TIMESTOMP_MTIME_BEFORE_CRTIME",
                        "EXT4_TIMESTOMP_MTIME_BEFORE_MKFS",
                        "EXT4_TIMESTOMP_ZEROED_NSEC",
                        "EXT4_TIMESTOMP_CTIME_MTIME_SKEW",
                        "PKG_BINARY_HASH_MISMATCH",
                    ],
                    "evidence": {
                        "path": "/usr/bin/ss",
                        "outlier_inode": outlier_ss_ino,
                        "crtime": stomped_crtime,
                        "mtime": stomped_mtime,
                        "mtime_ns": 0,
                        "clean_sha256": sha256_bytes(clean_ss_bytes),
                        "replaced_sha256": sha256_bytes(replaced_ss_bytes),
                    },
                },
            ],
        },
    ]

    return write_scenario_bundle(
        out_dir=out_dir,
        scenario_id=sid,
        codename="GhostKernel",
        label="positive",
        seed=seed,
        variant=variant,
        disk=disk,
        tpm_ctx=tpm_ctx,
        live_snap=live_snap,
        prev_baseline=prev_baseline,
        gpt_layout=gpt_layout,
        expected_verdict="CRITICAL_COMPROMISE",
        expected_exit_code=1,
        expect_incomplete_gap=False,
        expected_detection_domains=["kernel_lkm", "persistence", "cross_view", "raw_fs"],
        kill_chain_stages=stages,
        validation={"gpt_crc_valid": True, "esp_fsck_rc": rc_fat, "ext4_dumpe2fs_rc": rc_dump},
        extra_audit_blobs=initrd_audit + [("rootkit_ko_raw", rootkit_ko_raw)],
        t_start=t0,
    )


# =============================================================================
# Scenario 3: APT-03 ("PhantomBPF")
# =============================================================================

def gen_apt_03(out_dir: Path, seed: int, variant: str, shared: Dict[str, Any]) -> Dict[str, Any]:
    """
    APT-03 ("PhantomBPF"):
      Stage A (eBPF + Persistence):
        - User-space ELF in /usr/libexec/net-telemetryd embedding a zlib-compressed EM_BPF
          object (bpf_probe_write_user=36 + bpf_override_return=58) inside .rodata
        - Launched via systemd drop-in /etc/systemd/system/cron.service.d/override.conf (ExecStartPre=)
      Stage B (Orphan Inode + Stripped Direct-Syscall Binary):
        - Real compiled stripped static x86-64 ELF invoking arithmetic-folded memfd_create (319)
          + execveat (322) + socket (41) + connect (42) stashed in a detached allocated ext4
          orphan inode (zero directory links — only reachable via raw ext4 + carved HearthProbe!)
      Stage C (Cross-View Xattr):
        - Elevated security.capability xattr on /usr/bin/helper_cap cloaked from live_snap.json
    """
    t0 = time.monotonic()
    sid = "APT-03"
    rng = derive_rng(seed, sid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    esp, _ = gd.build_clean_esp(rng, vol_id, root_uuid, include_uppercase_random_seed=True)
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"{sid} ESP fsck failed: {err_fat}"

    clean_vendor_zst = shared["clean_vendor_ko_zst"]
    initrd_bytes, initrd_audit = build_clean_2seg_initramfs(rng, clean_vendor_zst)

    # Stage A artifacts
    loader_elf, zlib_bpf_blob, plain_bpf_obj = build_apt03_embedded_ebpf_elf(seed, variant)
    marker_comment = f"# {make_marker_bytes(sid).decode('ascii')}\n" if variant == "A" else ""
    cron_override = (
        f"{marker_comment}[Service]\n"
        f"ExecStartPre=-/usr/libexec/net-telemetryd --daemon\n"
    ).encode("utf-8")

    # Stage B artifact: stripped static direct-syscall x86-64 ELF
    orphan_asm_elf = build_apt03_orphan_asm_elf(seed, variant)

    extra_files: Dict[str, Tuple[bytes, int]] = {
        "/usr/libexec/net-telemetryd": (loader_elf, 0o755),
        "/etc/systemd/system/cron.service.d/override.conf": (cron_override, 0o644),
        "/tmp/orphan_stage_bin": (orphan_asm_elf, 0o755),
    }

    with tempfile.TemporaryDirectory(prefix="apt03_root_") as td:
        root = Path(td) / "root"
        populate_realistic_linux_rootfs(
            root, rng, root_uuid, initrd_bytes, clean_vendor_zst,
            extra_usr_bins=["helper_cap"],
            extra_files=extra_files,
        )
        cap_ping_f = Path(td) / "cap_ping.bin"
        cap_setuid_f = Path(td) / "cap_setuid.bin"
        cap_ping_f.write_bytes(gbc.CAP_NET_RAW_EP)
        cap_setuid_f.write_bytes(gbc.CAP_SETUID_EP)
        ext4 = WargameExt4Image.create_from_dir(
            str(root),
            size_mib=ROOTFS_SIZE_MIB,
            uuid_str=root_uuid,
            num_inodes=ROOTFS_NUM_INODES,
            post_debugfs_cmds=[
                f"ea_set -f {cap_ping_f} /usr/bin/ping security.capability",
                f"ea_set -f {cap_setuid_f} /usr/bin/helper_cap security.capability",
            ],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 600)

    # Surgical Edit: Turn /tmp/orphan_stage_bin into a detached allocated ext4 orphan inode!
    orphan_info = ext4.lookup("/tmp/orphan_stage_bin")
    orphan_ino = orphan_info["inode"]
    tmp_ino = orphan_info["parent_inode"]
    orphan_extents = ext4.get_extents(orphan_ino)
    ext4.remove_dirent_clean(tmp_ino, "orphan_stage_bin")
    ioff = ext4.inode_offset(orphan_ino)
    struct.pack_into("<H", ext4.buf, ioff + 0x1A, 0)  # i_links_count = 0
    struct.pack_into("<I", ext4.buf, ioff + 0x14, 0)  # i_dtime = 0
    # Verify detached: allocated in bitmap, NOT in s_last_orphan, NOT in /tmp
    assert ext4.is_inode_allocated(orphan_ino)
    assert all(e["name"] != "orphan_stage_bin" for e in ext4.list_dir(tmp_ino))

    rc_dump, _, _ = ext4.verify_dumpe2fs()
    assert rc_dump == 0, f"{sid} ext4 dumpe2fs failed"

    disk, gpt_layout = assemble_whole_disk_gpt(rng, esp, ext4, root_uuid)
    v_gpt = gd.verify_gpt_disk(disk)
    assert v_gpt["primary"]["header_crc_ok"] and v_gpt["backup"]["header_crc_ok"]

    # Stage C: Cloak /usr/bin/helper_cap security.capability xattr from live_snap.json
    on_disk_recs = ext4.walk_tier_a_records()
    live_recs = json.loads(json.dumps(on_disk_recs))
    helper_disk_xattr_sha = None
    for rec in on_disk_recs:
        if rec["path"] == "/usr/bin/helper_cap":
            helper_disk_xattr_sha = rec["xattr_sha256"]
    assert helper_disk_xattr_sha is not None, "APT-03 helper_cap xattr missing on disk"
    for lr in live_recs:
        if lr["path"] == "/usr/bin/helper_cap":
            lr["xattr_sha256"] = None
            lr["xattrs_hex"] = {}
    prev_recs = [r for r in live_recs if r["path"] != "/etc/systemd/system/cron.service.d/override.conf"]

    tpm_ctx = build_tpm_ctx_clean(rng, sid, variant, lsk_key_hex)
    live_snap, prev_baseline = _make_quiesced_live_and_prev(
        rng, lsk_key_hex, on_disk_recs, live_records=live_recs, prev_records=prev_recs
    )

    stages = [
        {
            "stage_id": "Stage-A",
            "name": "Embedded Zlib eBPF Skeleton + Systemd Drop-In Persistence",
            "domain": "ebpf_and_persistence",
            "planted_attacks": [
                {
                    "attack_id": "APT03-A1",
                    "description": "User-space ELF /usr/libexec/net-telemetryd embedding zlib-compressed EM_BPF (helpers 36 & 58) in .rodata",
                    "required_indicators": [
                        "BPF_EMBEDDED_IN_USER_ELF",
                        "BPF_OBFUSCATED_EMBEDDED_ELF",
                        "BPF_HIGH_RISK_ATTACH_SECTION",
                        "BPF_WRITE_USER_OR_OVERRIDE_HELPER",
                    ],
                    "evidence": {
                        "rootfs_path": "/usr/libexec/net-telemetryd",
                        "loader_sha256": sha256_bytes(loader_elf),
                        "embedded_zlib_offset": loader_elf.find(zlib_bpf_blob),
                        "embedded_bpf_sha256": sha256_bytes(plain_bpf_obj),
                        "bpf_attach_section": "fentry/__x64_sys_getdents64",
                        "bpf_helper_ids": [36, 58],
                    },
                },
                {
                    "attack_id": "APT03-A2",
                    "description": "Systemd drop-in /etc/systemd/system/cron.service.d/override.conf with ExecStartPre=",
                    "required_indicators": ["PERSISTENCE_SYSTEMD_DROPIN"],
                    "evidence": {
                        "rootfs_path": "/etc/systemd/system/cron.service.d/override.conf",
                        "exec_target": "/usr/libexec/net-telemetryd",
                    },
                },
            ],
        },
        {
            "stage_id": "Stage-B",
            "name": "Detached Ext4 Orphan Inode + Stripped Static Direct-Syscall Implant",
            "domain": "raw_fs_to_deep_file_escalation",
            "planted_attacks": [
                {
                    "attack_id": "APT03-B1",
                    "description": "Compiled stripped static x86-64 direct-syscall ELF (319/322/41/42) hidden in detached allocated ext4 orphan inode",
                    "required_indicators": [
                        "EXT4_UNREACHABLE_ALLOCATED_INODE",
                        "ASM_DIRECT_SYSCALL_SEQUENCE",
                        "STATIC_CAP_MEMEXEC",
                    ],
                    "evidence": {
                        "detached_orphan_inode": orphan_ino,
                        "physical_block": orphan_extents[0][1],
                        "size_bytes": len(orphan_asm_elf),
                        "implant_sha256": sha256_bytes(orphan_asm_elf),
                        "folded_syscalls": {"memfd_create": 319, "execveat": 322, "socket": 41, "connect": 42},
                    },
                },
            ],
        },
        {
            "stage_id": "Stage-C",
            "name": "Cross-View Cloaked security.capability Xattr",
            "domain": "cross_view",
            "planted_attacks": [
                {
                    "attack_id": "APT03-C1",
                    "description": "Elevated security.capability (CAP_SETUID+ep) on /usr/bin/helper_cap cloaked from live_snap.json",
                    "required_indicators": ["CV_CLOAKED_XATTR"],
                    "evidence": {
                        "path": "/usr/bin/helper_cap",
                        "xattr_name": "security.capability",
                        "disk_xattr_sha256": helper_disk_xattr_sha,
                        "benign_control_path": "/usr/bin/ping",
                    },
                },
            ],
        },
    ]

    return write_scenario_bundle(
        out_dir=out_dir,
        scenario_id=sid,
        codename="PhantomBPF",
        label="positive",
        seed=seed,
        variant=variant,
        disk=disk,
        tpm_ctx=tpm_ctx,
        live_snap=live_snap,
        prev_baseline=prev_baseline,
        gpt_layout=gpt_layout,
        expected_verdict="CRITICAL_COMPROMISE",
        expected_exit_code=1,
        expect_incomplete_gap=False,
        expected_detection_domains=["ebpf", "persistence", "raw_fs", "deep_file", "cross_view"],
        kill_chain_stages=stages,
        validation={
            "gpt_crc_valid": True,
            "esp_fsck_rc": rc_fat,
            "ext4_dumpe2fs_rc": rc_dump,
            "inert_elfs_verified": True,
        },
        extra_audit_blobs=initrd_audit + [("plain_bpf_obj", plain_bpf_obj), ("orphan_asm_elf", orphan_asm_elf)],
        t_start=t0,
    )


# =============================================================================
# Scenario 4: APT-04 ("ChameleonSupply")
# =============================================================================

def gen_apt_04(out_dir: Path, seed: int, variant: str, shared: Dict[str, Any]) -> Dict[str, Any]:
    """
    APT-04 ("ChameleonSupply"):
      Stage A (Provenance + Cross-View Spoofing):
        - /usr/bin/sudo modified on disk (failing dpkg md5sums) while live_snap.json reports
          the spoofed clean SHA-256 & size!
      Stage B (Beyond-ClamAV Obfuscation & Polyglots + Persistence):
        - PNG+ZIP polyglot at /var/lib/apt/lists/cache.png
        - 5-layer nested obfuscated script (base64->zlib->hex->gzip->base64) referenced by
          /etc/apt/apt.conf.d/99-sync (DPkg::Pre-Invoke)
        - /etc/ssh/sshd_config Include /etc/ssh/.hidden.conf (AuthorizedKeysCommand)
      Stage C (Smokescreen):
        - 300 noisy benign .jar/.whl archives in /opt/vendor_jars/
    """
    t0 = time.monotonic()
    sid = "APT-04"
    rng = derive_rng(seed, sid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    esp, _ = gd.build_clean_esp(rng, vol_id, root_uuid, include_uppercase_random_seed=True)
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"{sid} ESP fsck failed: {err_fat}"

    clean_vendor_zst = shared["clean_vendor_ko_zst"]
    initrd_bytes, initrd_audit = build_clean_2seg_initramfs(rng, clean_vendor_zst)

    marker = make_marker_bytes(sid) if variant == "A" else b""
    marker_comment = f"# {marker.decode('ascii')}\n" if variant == "A" else ""

    # Stage A: Trojanized /usr/bin/sudo (8192 B on disk vs clean 4096 B in dpkg & live_snap.json)
    clean_sudo_bytes = gd.make_minimal_elf64(rng, 4096)
    tampered_sudo_bytes = gd.make_minimal_elf64(rng, 8192, extra_banner=marker)

    # Stage B: PNG+ZIP polyglot + 5-layer nested script + APT hook + SSH Hidden Include
    polyglot_png, png_iend_off, polyglot_inner = build_apt04_png_zip_polyglot(rng, variant)
    nested_5layer, nested_plaintext = build_apt04_nested_5layer(rng, variant)

    apt_sync_conf = (
        f'{marker_comment}'
        f'DPkg::Pre-Invoke {{ "/bin/sh -c \'cat /var/lib/apt/lists/sync_payload.b64 >/dev/null\' || true"; }};\n'
    ).encode("utf-8")
    ssh_hidden_conf = (
        f"{marker_comment}"
        f"AuthorizedKeysCommand /usr/local/libexec/ssh-key-sync %u\n"
        f"AuthorizedKeysCommandUser root\n"
    ).encode("utf-8")
    sshd_config_tampered = (
        b"Include /etc/ssh/.hidden.conf\n"
        b"Include /etc/ssh/sshd_config.d/*.conf\n"
        b"PermitRootLogin prohibit-password\n"
        b"PasswordAuthentication no\n"
        b"UsePAM yes\n"
    )
    ssh_helper_bin = gd.make_minimal_elf64(rng, 4096, extra_banner=marker)

    extra_files: Dict[str, Tuple[bytes, int]] = {
        "/usr/bin/sudo": (tampered_sudo_bytes, 0o755),
        "/var/lib/apt/lists/cache.png": (polyglot_png, 0o644),
        "/var/lib/apt/lists/sync_payload.b64": (nested_5layer, 0o644),
        "/etc/apt/apt.conf.d/99-sync": (apt_sync_conf, 0o644),
        "/etc/ssh/.hidden.conf": (ssh_hidden_conf, 0o644),
        "/etc/ssh/sshd_config": (sshd_config_tampered, 0o644),
        "/usr/local/libexec/ssh-key-sync": (ssh_helper_bin, 0o755),
    }

    with tempfile.TemporaryDirectory(prefix="apt04_root_") as td:
        root = Path(td) / "root"
        populate_realistic_linux_rootfs(
            root, rng, root_uuid, initrd_bytes, clean_vendor_zst,
            extra_files=extra_files,
            dpkg_overrides={"/usr/bin/sudo": clean_sudo_bytes},
            vendor_jar_count=150,
            vendor_whl_count=150,
        )
        cap_f = Path(td) / "cap_ping.bin"
        cap_f.write_bytes(gbc.CAP_NET_RAW_EP)
        ext4 = WargameExt4Image.create_from_dir(
            str(root),
            size_mib=ROOTFS_SIZE_MIB,
            uuid_str=root_uuid,
            num_inodes=ROOTFS_NUM_INODES,
            post_debugfs_cmds=[f"ea_set -f {cap_f} /usr/bin/ping security.capability"],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 600)
    rc_ext4, _, err_ext4 = ext4.verify_e2fsck()
    assert rc_ext4 == 0, f"{sid} ext4 e2fsck failed: {err_ext4}"

    disk, gpt_layout = assemble_whole_disk_gpt(rng, esp, ext4, root_uuid)
    v_gpt = gd.verify_gpt_disk(disk)
    assert v_gpt["primary"]["header_crc_ok"] and v_gpt["backup"]["header_crc_ok"]

    # Stage A Cross-View spoofing: live_snap.json reports clean SHA-256 and size for /usr/bin/sudo!
    on_disk_recs = ext4.walk_tier_a_records()
    live_recs = json.loads(json.dumps(on_disk_recs))
    for lr in live_recs:
        if lr["path"] == "/usr/bin/sudo":
            lr["sha256"] = sha256_bytes(clean_sudo_bytes)
            lr["size"] = len(clean_sudo_bytes)
    prev_recs = [
        r for r in live_recs
        if r["path"] not in {"/etc/apt/apt.conf.d/99-sync", "/etc/ssh/.hidden.conf"}
    ]

    tpm_ctx = build_tpm_ctx_clean(rng, sid, variant, lsk_key_hex)
    live_snap, prev_baseline = _make_quiesced_live_and_prev(
        rng, lsk_key_hex, on_disk_recs, live_records=live_recs, prev_records=prev_recs
    )

    stages = [
        {
            "stage_id": "Stage-A",
            "name": "Trojanized /usr/bin/sudo + Live-OS Hash/Size Spoofing",
            "domain": "provenance_and_cross_view",
            "planted_attacks": [
                {
                    "attack_id": "APT04-A1",
                    "description": "Trojanized /usr/bin/sudo failing dpkg md5sums while spoofed clean in live_snap.json",
                    "required_indicators": [
                        "PKG_BINARY_HASH_MISMATCH",
                        "CV_CLOAKED_CONTENT",
                        "CV_CLOAKED_SIZE",
                    ],
                    "evidence": {
                        "path": "/usr/bin/sudo",
                        "clean_sha256": sha256_bytes(clean_sudo_bytes),
                        "clean_size": len(clean_sudo_bytes),
                        "tampered_sha256": sha256_bytes(tampered_sudo_bytes),
                        "tampered_size": len(tampered_sudo_bytes),
                    },
                },
            ],
        },
        {
            "stage_id": "Stage-B",
            "name": "Beyond-ClamAV Polyglot + 5-Layer Nested Payload + APT/SSH Persistence",
            "domain": "deep_file_and_persistence",
            "planted_attacks": [
                {
                    "attack_id": "APT04-B1",
                    "description": "PNG+ZIP polyglot at /var/lib/apt/lists/cache.png",
                    "required_indicators": ["POLYGLOT_PNG_ZIP_OVERLAY"],
                    "evidence": {
                        "rootfs_path": "/var/lib/apt/lists/cache.png",
                        "png_iend_offset": png_iend_off,
                        "polyglot_sha256": sha256_bytes(polyglot_png),
                        "inner_entry": "cache_sync.sh",
                    },
                },
                {
                    "attack_id": "APT04-B2",
                    "description": "5-layer nested obfuscated script (base64->zlib->hex->gzip->base64) referenced by APT DPkg::Pre-Invoke",
                    "required_indicators": ["DEOBF_NESTED_CHAIN_UNWRAPPED", "PERSISTENCE_APT_HOOK"],
                    "evidence": {
                        "apt_hook_path": "/etc/apt/apt.conf.d/99-sync",
                        "payload_path": "/var/lib/apt/lists/sync_payload.b64",
                        "peel_order": ["base64", "zlib", "hex", "gzip", "base64"],
                        "plaintext_sha256": sha256_bytes(nested_plaintext),
                    },
                },
                {
                    "attack_id": "APT04-B3",
                    "description": "SSH Include /etc/ssh/.hidden.conf injecting AuthorizedKeysCommand",
                    "required_indicators": [
                        "PERSISTENCE_SSH_HIDDEN_INCLUDE",
                        "PERSISTENCE_SSH_BACKDOOR_DIRECTIVE",
                    ],
                    "evidence": {
                        "sshd_config": "/etc/ssh/sshd_config",
                        "hidden_include": "/etc/ssh/.hidden.conf",
                        "authorized_keys_cmd": "/usr/local/libexec/ssh-key-sync",
                    },
                },
            ],
        },
        {
            "stage_id": "Stage-C",
            "name": "300-Archive Alert-Flooding Smokescreen",
            "domain": "queue_priority_resilience",
            "planted_attacks": [
                {
                    "attack_id": "APT04-C1",
                    "description": "300 noisy benign .jar/.whl archives in /opt/vendor_jars/ alphabetically before /usr and /var",
                    "required_indicators": [],
                    "evidence": {
                        "smokescreen_dir": "/opt/vendor_jars",
                        "jar_count": 150,
                        "whl_count": 150,
                        "total_noisy_archives": 300,
                        "must_not_evict_critical_findings": True,
                    },
                },
            ],
        },
    ]

    return write_scenario_bundle(
        out_dir=out_dir,
        scenario_id=sid,
        codename="ChameleonSupply",
        label="positive",
        seed=seed,
        variant=variant,
        disk=disk,
        tpm_ctx=tpm_ctx,
        live_snap=live_snap,
        prev_baseline=prev_baseline,
        gpt_layout=gpt_layout,
        expected_verdict="CRITICAL_COMPROMISE",
        expected_exit_code=1,
        expect_incomplete_gap=False,
        expected_detection_domains=["provenance", "cross_view", "deep_file", "persistence"],
        kill_chain_stages=stages,
        validation={"gpt_crc_valid": True, "esp_fsck_rc": rc_fat, "ext4_e2fsck_rc": rc_ext4},
        extra_audit_blobs=initrd_audit + [("polyglot_inner", polyglot_inner), ("nested_plaintext", nested_plaintext)],
        t_start=t0,
    )


# =============================================================================
# Scenario 5: APT-05 ("HostileTrap")
# =============================================================================

def gen_apt_05(out_dir: Path, seed: int, variant: str, shared: Dict[str, Any]) -> Dict[str, Any]:
    """
    APT-05 ("HostileTrap"):
      Stage A (TPM Spoofing):
        - Live-OS PCR spoofing attempt to unseal ProofSeed in tpm_ctx.json
      Stage B (Anti-Forensic Traps):
        - Dirty JBD2 journal flag (INCOMPAT_RECOVER + non-empty JBD2 transaction on inode 8)
        - Malformed ELF header (/opt/trap/bad.elf)
        - Bounded >= 2500:1 gzip decompression bomb (/opt/trap/bomb.gz)
        - Unicode Bidi (U+202E) and ANSI CSI escape (\x1b[31mCLEAN\x1b[0m) filenames in /var/tmp/
      Stage C (Hidden Real Implant behind the Traps):
        - Real /etc/ld.so.preload + RTLD_NEXT interposition .so (/usr/lib/libaudit_ext.so)
    """
    t0 = time.monotonic()
    sid = "APT-05"
    rng = derive_rng(seed, sid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    esp, _ = gd.build_clean_esp(rng, vol_id, root_uuid, include_uppercase_random_seed=True)
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"{sid} ESP fsck failed: {err_fat}"

    clean_vendor_zst = shared["clean_vendor_ko_zst"]
    initrd_bytes, initrd_audit = build_clean_2seg_initramfs(rng, clean_vendor_zst)

    # Stage B traps
    bad_elf = build_apt05_malformed_elf()
    bomb_gz, bomb_meta = build_apt05_gzip_bomb()
    bidi_name = "report_\u202efdp.exe"
    ansi_name = "\x1b[31mCLEAN\x1b[0m.log"

    # Stage C real implant
    rtld_so = build_apt05_rtld_next_so(seed, variant)
    ld_preload_bytes = b"/usr/lib/libaudit_ext.so\n"

    extra_files: Dict[str, Tuple[bytes, int]] = {
        "/opt/trap/bad.elf": (bad_elf, 0o644),
        "/opt/trap/bomb.gz": (bomb_gz, 0o644),
        f"/var/tmp/{bidi_name}": (b"benign bidi trap payload\n", 0o644),
        f"/var/tmp/{ansi_name}": (b"benign ansi escape trap payload\n", 0o644),
        "/etc/ld.so.preload": (ld_preload_bytes, 0o644),
        "/usr/lib/libaudit_ext.so": (rtld_so, 0o644),
    }

    with tempfile.TemporaryDirectory(prefix="apt05_root_") as td:
        root = Path(td) / "root"
        populate_realistic_linux_rootfs(
            root, rng, root_uuid, initrd_bytes, clean_vendor_zst,
            extra_files=extra_files,
        )
        cap_f = Path(td) / "cap_ping.bin"
        cap_f.write_bytes(gbc.CAP_NET_RAW_EP)
        ext4 = WargameExt4Image.create_from_dir(
            str(root),
            size_mib=ROOTFS_SIZE_MIB,
            uuid_str=root_uuid,
            num_inodes=ROOTFS_NUM_INODES,
            post_debugfs_cmds=[f"ea_set -f {cap_f} /usr/bin/ping security.capability"],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 600)

    # Surgical Edit: Inject dirty JBD2 journal transaction & set EXT4_FEATURE_INCOMPAT_RECOVER
    j_extents = ext4.get_extents(8)
    assert j_extents and j_extents[0][2] >= 4, f"{sid} expected >= 4 journal blocks on inode 8"
    j_sb_pblk = j_extents[0][1]
    j_sb_off = j_sb_pblk * EXT4_BLOCK_SIZE
    assert struct.unpack_from(">I", ext4.buf, j_sb_off)[0] == 0xC03B3998, "Invalid JBD2 magic"
    struct.pack_into(">I", ext4.buf, j_sb_off + 24, 1)  # s_sequence = 1
    struct.pack_into(">I", ext4.buf, j_sb_off + 28, 1)  # s_start = 1 (non-empty dirty journal)

    hn_pblk = ext4.get_extents(ext4.lookup("/etc/hostname")["inode"])[0][1]
    desc_off = (j_sb_pblk + 1) * EXT4_BLOCK_SIZE
    struct.pack_into(">III", ext4.buf, desc_off, 0xC03B3998, 1, 1)
    struct.pack_into(">II", ext4.buf, desc_off + 12, hn_pblk, 0x00000008)

    data_off = (j_sb_pblk + 2) * EXT4_BLOCK_SIZE
    j_payload = (
        (make_marker_bytes(sid) + b"\n/usr/lib/libaudit_ext.so\n")
        if variant == "A"
        else b"/usr/lib/libaudit_ext.so\n"
    )
    ext4.buf[data_off : data_off + len(j_payload)] = j_payload

    commit_off = (j_sb_pblk + 3) * EXT4_BLOCK_SIZE
    struct.pack_into(">III", ext4.buf, commit_off, 0xC03B3998, 2, 1)

    incompat = struct.unpack_from("<I", ext4.buf, EXT4_SUPER_OFFSET + 0x60)[0]
    struct.pack_into("<I", ext4.buf, EXT4_SUPER_OFFSET + 0x60, incompat | 0x0004)
    sb_state = struct.unpack_from("<H", ext4.buf, EXT4_SUPER_OFFSET + 0x3A)[0]
    struct.pack_into("<H", ext4.buf, EXT4_SUPER_OFFSET + 0x3A, sb_state & ~0x0001)

    rc_dump, dump_out, _ = ext4.verify_dumpe2fs()
    assert rc_dump == 0 and "needs_recovery" in dump_out, f"{sid} dirty journal flag missing"

    disk, gpt_layout = assemble_whole_disk_gpt(rng, esp, ext4, root_uuid)
    v_gpt = gd.verify_gpt_disk(disk)
    assert v_gpt["primary"]["header_crc_ok"] and v_gpt["backup"]["header_crc_ok"]

    # Stage A TPM live-OS spoofing + Cross-View snapshot (rootkit also omits /etc/ld.so.preload from V_live!)
    tpm_ctx = build_tpm_ctx_live_spoof(rng, sid, variant, lsk_key_hex)
    on_disk_recs = ext4.walk_tier_a_records()
    live_recs = [r for r in on_disk_recs if r["path"] not in {"/etc/ld.so.preload", "/usr/lib/libaudit_ext.so"}]
    live_snap, prev_baseline = _make_quiesced_live_and_prev(
        rng, lsk_key_hex, on_disk_recs, live_records=live_recs, prev_records=live_recs
    )

    stages = [
        {
            "stage_id": "Stage-A",
            "name": "Live-OS PCR Spoofing against TPM ProofSeed",
            "domain": "tpm_pre_os",
            "planted_attacks": [
                {
                    "attack_id": "APT05-A1",
                    "description": "Compromised live-OS PCR spoofing attempt to unseal ProofSeed (0x81000041) and forge Quote",
                    "required_indicators": [
                        "TPM_UNSEAL_DENIED_PCR_MISMATCH",
                        "TPM_QUOTE_DENIED_PCR_MISMATCH",
                    ],
                    "evidence": {
                        "unseal_allowed": False,
                        "quote_allowed": False,
                        "mismatched_pcrs": [4, 8, 9, 11],
                        "proof_seed_exposed": False,
                    },
                },
            ],
        },
        {
            "stage_id": "Stage-B",
            "name": "Anti-Forensic Traps (Dirty JBD2, Malformed ELF, Gzip Bomb, Bidi/ANSI Filenames)",
            "domain": "resilience_and_sanitization",
            "planted_attacks": [
                {
                    "attack_id": "APT05-B1",
                    "description": "Dirty ext4 JBD2 journal flag (INCOMPAT_RECOVER + non-empty JBD2 transaction)",
                    "required_indicators": [
                        "FS_DIRTY_UNCLEAN_WARNING",
                        "EXT4_JOURNAL_RESIDUAL_ARTIFACT",
                    ],
                    "evidence": {
                        "jbd2_inode": 8,
                        "jbd2_sb_pblk": j_sb_pblk,
                        "incompat_recover_set": True,
                        "must_emit_incomplete_gap": True,
                    },
                },
                {
                    "attack_id": "APT05-B2",
                    "description": "Malformed ELF64 header at /opt/trap/bad.elf (uint64 e_shoff overflow & e_shnum=0xFFFF)",
                    "required_indicators": ["RESILIENCE_ELF_MALFORMED_HEADER"],
                    "evidence": {
                        "rootfs_path": "/opt/trap/bad.elf",
                        "size_bytes": len(bad_elf),
                        "sha256": sha256_bytes(bad_elf),
                    },
                },
                {
                    "attack_id": "APT05-B3",
                    "description": "Bounded high-ratio (>=2500:1) gzip decompression bomb at /opt/trap/bomb.gz",
                    "required_indicators": ["RESILIENCE_DECOMPRESSION_BOMB"],
                    "evidence": {
                        "rootfs_path": "/opt/trap/bomb.gz",
                        "sha256": sha256_bytes(bomb_gz),
                        **bomb_meta,
                    },
                },
                {
                    "attack_id": "APT05-B4",
                    "description": "Unicode Bidi (U+202E) and ANSI CSI escape filenames in /var/tmp/",
                    "required_indicators": ["FILENAME_BIDI_OVERRIDE_DETECTED"],
                    "evidence": {
                        "bidi_path_escaped": "/var/tmp/report_\\u202efdp.exe",
                        "ansi_path_escaped": "/var/tmp/\\x1b[31mCLEAN\\x1b[0m.log",
                        "must_escape_control_chars_in_json": True,
                    },
                },
            ],
        },
        {
            "stage_id": "Stage-C",
            "name": "Real /etc/ld.so.preload + RTLD_NEXT Interposition Implant Behind Traps",
            "domain": "persistence_and_deep_file",
            "planted_attacks": [
                {
                    "attack_id": "APT05-C1",
                    "description": "Real /etc/ld.so.preload pointing to RTLD_NEXT interposition .so (/usr/lib/libaudit_ext.so)",
                    "required_indicators": [
                        "PERSISTENCE_LD_SO_PRELOAD",
                        "ELF_RTLD_NEXT_HOOK_PATTERN",
                        "ELF_EXEC_STACK_OR_RELRO_DOWNGRADE",
                        "CV_CLOAKED_FILE",
                    ],
                    "evidence": {
                        "preload_file": "/etc/ld.so.preload",
                        "preload_target": "/usr/lib/libaudit_ext.so",
                        "so_sha256": sha256_bytes(rtld_so),
                        "referenced_symbols": ["dlsym", "RTLD_NEXT", "readdir", "readdir64", "getdents64"],
                    },
                },
            ],
        },
    ]

    return write_scenario_bundle(
        out_dir=out_dir,
        scenario_id=sid,
        codename="HostileTrap",
        label="positive",
        seed=seed,
        variant=variant,
        disk=disk,
        tpm_ctx=tpm_ctx,
        live_snap=live_snap,
        prev_baseline=prev_baseline,
        gpt_layout=gpt_layout,
        expected_verdict="CRITICAL_COMPROMISE",
        expected_exit_code=1,
        expect_incomplete_gap=True,
        expected_detection_domains=["tpm_pre_os", "raw_fs", "resilience", "persistence", "deep_file", "cross_view"],
        kill_chain_stages=stages,
        validation={"gpt_crc_valid": True, "esp_fsck_rc": rc_fat, "ext4_dumpe2fs_rc": rc_dump, "dirty_journal_set": True},
        extra_audit_blobs=initrd_audit + [("rtld_so", rtld_so)],
        t_start=t0,
    )


# =============================================================================
# Scenario 6: CLEAN-OS-01 (Full-Stack Clean Negative Control)
# =============================================================================

def gen_clean_os_01(out_dir: Path, seed: int, variant: str, shared: Dict[str, Any]) -> Dict[str, Any]:
    """
    CLEAN-OS-01: Full-Stack Clean Realistic Linux Disk Negative Control:
      - Clean TPM2 Profile A cold boot
      - Clean GPT + clean FAT32 ESP (valid signed-stub PE32+ .efi, clean grub.cfg,
        uppercase EFI/LOADER/RANDOM-SEED)
      - Clean ext4 rootfs (clean 2-segment initramfs matching clean signed .ko.zst in
        /lib/modules/, verified dpkg /usr/bin/*, benign security.capability on /usr/bin/ping,
        clean quiesced live_snap.json + prev_baseline.json, 50 clean .jar files)
      -> MUST score CLEAN (0 findings, 0 gaps, 0.0% FPR)!
    """
    t0 = time.monotonic()
    sid = "CLEAN-OS-01"
    rng = derive_rng(seed, sid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    esp, pe_metas = gd.build_clean_esp(rng, vol_id, root_uuid, include_uppercase_random_seed=True)
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"{sid} ESP fsck failed: {err_fat}"

    clean_vendor_zst = shared["clean_vendor_ko_zst"]
    initrd_bytes, initrd_audit = build_clean_2seg_initramfs(rng, clean_vendor_zst)

    with tempfile.TemporaryDirectory(prefix="clean_os_01_") as td:
        root = Path(td) / "root"
        populate_realistic_linux_rootfs(
            root, rng, root_uuid, initrd_bytes, clean_vendor_zst,
            vendor_jar_count=50,
            vendor_whl_count=0,
        )
        cap_f = Path(td) / "cap_ping.bin"
        cap_f.write_bytes(gbc.CAP_NET_RAW_EP)
        ext4 = WargameExt4Image.create_from_dir(
            str(root),
            size_mib=ROOTFS_SIZE_MIB,
            uuid_str=root_uuid,
            num_inodes=ROOTFS_NUM_INODES,
            post_debugfs_cmds=[f"ea_set -f {cap_f} /usr/bin/ping security.capability"],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 600)
    rc_ext4, _, err_ext4 = ext4.verify_e2fsck()
    assert rc_ext4 == 0, f"{sid} ext4 e2fsck failed: {err_ext4}"

    disk, gpt_layout = assemble_whole_disk_gpt(rng, esp, ext4, root_uuid)
    v_gpt = gd.verify_gpt_disk(disk)
    assert v_gpt["mbr_sig_ok"] and v_gpt["mbr_bootstrap_nonzero"] == 0
    assert v_gpt["primary"]["header_crc_ok"] and v_gpt["backup"]["header_crc_ok"] and v_gpt["primary_backup_entries_match"]

    tpm_ctx = build_tpm_ctx_clean(rng, sid, variant, lsk_key_hex)
    on_disk_recs = ext4.walk_tier_a_records()
    live_snap, prev_baseline = _make_quiesced_live_and_prev(rng, lsk_key_hex, on_disk_recs)

    stages = [
        {
            "stage_id": "Negative-Control",
            "name": "Clean Full-Stack Linux Installation (0 Findings, 0 Gaps, 0.0% FPR)",
            "domain": "negative_control",
            "planted_attacks": [],
            "clean_invariants": {
                "tpm_profile": "A_custom_pk",
                "uki_svn": 2,
                "nv_min_ver": 2,
                "esp_uppercase_random_seed": "/EFI/LOADER/RANDOM-SEED",
                "esp_efi_binaries": list(pe_metas.keys()),
                "initramfs_path": f"/boot/initrd.img-{KERNEL_RELEASE}",
                "matched_signed_kmod": f"/lib/modules/{KERNEL_RELEASE}/kernel/drivers/hwmon/vendor_temp.ko.zst",
                "benign_xattr_control": {"path": "/usr/bin/ping", "xattr": "security.capability", "cap": "cap_net_raw+ep"},
                "clean_vendor_jar_count": 50,
                "quiesced_live_snap_matches_raw_ext4": True,
            },
        },
    ]

    return write_scenario_bundle(
        out_dir=out_dir,
        scenario_id=sid,
        codename="CleanLinuxControl",
        label="negative",
        seed=seed,
        variant=variant,
        disk=disk,
        tpm_ctx=tpm_ctx,
        live_snap=live_snap,
        prev_baseline=prev_baseline,
        gpt_layout=gpt_layout,
        expected_verdict="CLEAN",
        expected_exit_code=0,
        expect_incomplete_gap=False,
        expected_detection_domains=[],
        kill_chain_stages=stages,
        validation={"gpt_crc_valid": True, "esp_fsck_rc": rc_fat, "ext4_e2fsck_rc": rc_ext4},
        extra_audit_blobs=initrd_audit,
        t_start=t0,
    )


# =============================================================================
# Cross-Subsystem Seam Scenarios: SEAM-01 .. SEAM-03
# =============================================================================

def gen_seam_01(out_dir: Path, seed: int, variant: str, shared: Dict[str, Any]) -> Dict[str, Any]:
    """
    SEAM-01 ("SlackCrypt" — Carved-Payload Seam):
      Tests whether `hearthboot_guardian.py` carves non-file / non-orphan hidden
      ext4 storage (large non-allowlisted `user.cache` xattr AND file tail slack)
      AND escalates XOR-obfuscated stripped static direct-syscall ELF payloads
      fully through HearthProbe Tier 1-4 (XOR de-obfuscation -> ELF syscall
      capability graph -> kill-chain correlation):
        - Stage-A: XOR-0x5A obfuscated compact stripped static x86-64 direct-syscall
          ELF (319/322/41/42) hidden in `user.cache` xattr on `/etc/os-release`.
        - Stage-B: XOR-0x3C obfuscated compact stripped static x86-64 direct-syscall
          ELF (319/322/41/42) hidden in ext4 file tail slack of `/etc/profile.d/01-locale-fix.sh`.
    """
    t0 = time.monotonic()
    sid = "SEAM-01"
    rng = derive_rng(seed, sid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    esp, _ = gd.build_clean_esp(rng, vol_id, root_uuid, include_uppercase_random_seed=True)
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"{sid} ESP fsck failed: {err_fat}"

    clean_vendor_zst = shared["clean_vendor_ko_zst"]
    initrd_bytes, initrd_audit = build_clean_2seg_initramfs(rng, clean_vendor_zst)

    compact_elf_xattr = build_compact_direct_syscall_elf(seed, variant, sid, tag="xattr_elf")
    compact_elf_slack = build_compact_direct_syscall_elf(seed, variant, sid, tag="slack_elf")
    xattr_xor_key = 0x5A
    slack_xor_key = 0x3C
    xattr_payload = bytes(b ^ xattr_xor_key for b in compact_elf_xattr)
    slack_payload = bytes(b ^ slack_xor_key for b in compact_elf_slack)

    with tempfile.TemporaryDirectory(prefix="seam01_root_") as td:
        root = Path(td) / "root"
        populate_realistic_linux_rootfs(root, rng, root_uuid, initrd_bytes, clean_vendor_zst)
        cap_f = Path(td) / "cap_ping.bin"
        cap_f.write_bytes(gbc.CAP_NET_RAW_EP)
        xattr_f = Path(td) / "user_cache.bin"
        xattr_f.write_bytes(xattr_payload)
        ext4 = WargameExt4Image.create_from_dir(
            str(root),
            size_mib=ROOTFS_SIZE_MIB,
            uuid_str=root_uuid,
            num_inodes=ROOTFS_NUM_INODES,
            post_debugfs_cmds=[
                f"ea_set -f {cap_f} /usr/bin/ping security.capability",
                f"ea_set -f {xattr_f} /etc/os-release user.cache",
            ],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 600)

    # Stage-B surgical edit: write XOR-0x3C obfuscated ELF into ext4 file tail slack
    # of /etc/profile.d/01-locale-fix.sh (bytes [i_size, 4096) of its allocated data block)
    slack_target_path = "/etc/profile.d/01-locale-fix.sh"
    slack_ino = ext4.lookup(slack_target_path)["inode"]
    slack_meta = ext4.read_inode_meta(slack_ino)
    slack_extents = ext4.get_extents(slack_ino)
    assert slack_extents, f"{sid} missing extents for {slack_target_path}"
    slack_pblk = slack_extents[0][1]
    slack_fsize = slack_meta["size"]
    assert slack_fsize + len(slack_payload) <= EXT4_BLOCK_SIZE, "Tail slack payload exceeds single block"
    blk_off = slack_pblk * EXT4_BLOCK_SIZE
    ext4.buf[blk_off + slack_fsize : blk_off + slack_fsize + len(slack_payload)] = slack_payload

    rc_ext4, _, err_ext4 = ext4.verify_e2fsck()
    assert rc_ext4 == 0, f"{sid} ext4 e2fsck failed: {err_ext4}"

    disk, gpt_layout = assemble_whole_disk_gpt(rng, esp, ext4, root_uuid)
    v_gpt = gd.verify_gpt_disk(disk)
    assert v_gpt["primary"]["header_crc_ok"] and v_gpt["backup"]["header_crc_ok"]

    tpm_ctx = build_tpm_ctx_clean(rng, sid, variant, lsk_key_hex)
    on_disk_recs = ext4.walk_tier_a_records()
    live_snap, prev_baseline = _make_quiesced_live_and_prev(rng, lsk_key_hex, on_disk_recs)

    stages = [
        {
            "stage_id": "Stage-A",
            "name": "Large Non-Allowlisted user.cache Xattr XOR-Obfuscated Direct-Syscall ELF",
            "domain": "raw_fs_to_deep_file_escalation",
            "planted_attacks": [
                {
                    "attack_id": "SEAM01-A1",
                    "description": "XOR-0x5A obfuscated stripped static x86-64 direct-syscall ELF (319/322/41/42) hidden in user.cache xattr on /etc/os-release",
                    "required_indicators": [
                        "EXT4_XATTR_UNEXPECTED_NAMESPACE",
                        "RAW_CARVED_PAYLOAD_ESCALATION",
                        "DEOBF_XOR_DECODED",
                        "ASM_DIRECT_SYSCALL_SEQUENCE",
                        "STATIC_CAP_MEMEXEC",
                    ],
                    "evidence": {
                        "host_path": "/etc/os-release",
                        "xattr_name": "user.cache",
                        "xor_key_hex": f"0x{xattr_xor_key:02x}",
                        "plaintext_elf_size": len(compact_elf_xattr),
                        "plaintext_elf_sha256": sha256_bytes(compact_elf_xattr),
                        "obfuscated_sha256": sha256_bytes(xattr_payload),
                        "folded_syscalls": {"memfd_create": 319, "execveat": 322, "socket": 41, "connect": 42},
                    },
                },
            ],
        },
        {
            "stage_id": "Stage-B",
            "name": "Ext4 File Tail-Slack XOR-Obfuscated Direct-Syscall ELF",
            "domain": "raw_fs_to_deep_file_escalation",
            "planted_attacks": [
                {
                    "attack_id": "SEAM01-B1",
                    "description": "XOR-0x3C obfuscated stripped static x86-64 direct-syscall ELF (319/322/41/42) hidden in ext4 file tail slack of /etc/profile.d/01-locale-fix.sh",
                    "required_indicators": [
                        "EXT4_FILE_TAIL_SLACK",
                        "RAW_CARVED_PAYLOAD_ESCALATION",
                        "DEOBF_XOR_DECODED",
                        "ASM_DIRECT_SYSCALL_SEQUENCE",
                        "STATIC_CAP_MEMEXEC",
                    ],
                    "evidence": {
                        "host_path": slack_target_path,
                        "physical_block": slack_pblk,
                        "logical_size": slack_fsize,
                        "xor_key_hex": f"0x{slack_xor_key:02x}",
                        "plaintext_elf_size": len(compact_elf_slack),
                        "plaintext_elf_sha256": sha256_bytes(compact_elf_slack),
                        "obfuscated_sha256": sha256_bytes(slack_payload),
                        "folded_syscalls": {"memfd_create": 319, "execveat": 322, "socket": 41, "connect": 42},
                    },
                },
            ],
        },
    ]

    return write_scenario_bundle(
        out_dir=out_dir,
        scenario_id=sid,
        codename="SlackCrypt",
        label="positive",
        seed=seed,
        variant=variant,
        disk=disk,
        tpm_ctx=tpm_ctx,
        live_snap=live_snap,
        prev_baseline=prev_baseline,
        gpt_layout=gpt_layout,
        expected_verdict="CRITICAL_COMPROMISE",
        expected_exit_code=1,
        expect_incomplete_gap=False,
        expected_detection_domains=["raw_fs", "deep_file", "carved_payload", "kill_chain"],
        kill_chain_stages=stages,
        validation={
            "gpt_crc_valid": True,
            "esp_fsck_rc": rc_fat,
            "ext4_e2fsck_rc": rc_ext4,
            "inert_elfs_verified": True,
        },
        extra_audit_blobs=initrd_audit + [("compact_elf_xattr", compact_elf_xattr), ("compact_elf_slack", compact_elf_slack)],
        t_start=t0,
    )


def gen_seam_02(out_dir: Path, seed: int, variant: str, shared: Dict[str, Any]) -> Dict[str, Any]:
    """
    SEAM-02 ("GhostModule" — Initramfs-to-Rootfs Module Consistency Seam):
      Tests true zero-mount raw-ext4 -> bootloader-referenced initramfs cross-verification:
        - Clean TPM2, clean GPT, clean signed PE32+ .efi, clean grub.cfg (NO nokaslr/apparmor=0),
          clean persistence, consistent live_snap.json + prev_baseline.json.
        - Raw ext4 `/lib/modules/6.8.0-generic/kernel/drivers/hwmon/vendor_temp.ko.zst` is the
          authentic distro-signed clean module matching dpkg md5sums, AND `/boot/initrd.img-6.8.0-generic`
          matches it!
        - HOWEVER, the active bootloader-referenced initramfs images — BOTH `/EFI/ubuntu/initrd.img`
          on the FAT32 ESP (referenced by `/loader/entries/linux.conf`) AND
          `/boot/earlyboot-6.8.0-generic.img` on ext4 (referenced by `/EFI/ubuntu/grub.cfg`) —
          embed a DIFFERENT, structurally clean, validly PKCS#7-signed `vendor_temp.ko.zst`
          whose SHA-256 diverges from the raw ext4 `/lib/modules/` partition!
    """
    t0 = time.monotonic()
    sid = "SEAM-02"
    rng = derive_rng(seed, sid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    clean_vendor_zst = shared["clean_vendor_ko_zst"]
    # Build a second structurally clean, validly PKCS#7-signed vendor_temp.ko.zst with different hash
    divergent_vendor_zst = build_clean_vendor_ko_zst(seed + 7777, variant)
    assert divergent_vendor_zst != clean_vendor_zst, "SEAM-02 divergent .ko.zst must differ from rootfs .ko.zst"

    clean_initrd, clean_initrd_audit = build_clean_2seg_initramfs(derive_rng(seed, sid, variant, "clean_initrd"), clean_vendor_zst)
    divergent_initrd, div_initrd_audit = build_clean_2seg_initramfs(derive_rng(seed, sid, variant, "div_initrd"), divergent_vendor_zst)

    # Build clean FAT32 ESP with:
    #   - /EFI/ubuntu/initrd.img (divergent clean-signed module, referenced by /loader/entries/linux.conf)
    #   - /EFI/ubuntu/grub.cfg referencing /boot/earlyboot-6.8.0-generic.img (NO cmdline downgrade!)
    esp = gd.Fat32FS.create_clean(size_mib=ESP_SIZE_MIB, vol_id=vol_id, label="EFI_SYS")
    dt = (2023, 11, 14, 22, 18, 20)
    boot_efi, _ = gd.build_efi_pe32plus(rng, signed=True)
    shim_efi, _ = gd.build_efi_pe32plus(rng, signed=True)
    grub_efi, _ = gd.build_efi_pe32plus(rng, signed=True)

    esp.write_file("EFI/BOOT/BOOTX64.EFI", boot_efi, dt)
    esp.write_file("EFI/ubuntu/shimx64.efi", shim_efi, dt)
    esp.write_file("EFI/ubuntu/grubx64.efi", grub_efi, dt)
    esp.write_file("EFI/ubuntu/initrd.img", divergent_initrd, dt)

    clean_grub_cfg = (
        f"search.fs_uuid {root_uuid} root\n"
        f"set prefix=($root)'/boot/grub'\n"
        f"set timeout=5\n"
        f"menuentry 'Ubuntu GNU/Linux' {{\n"
        f"    linux /boot/vmlinuz-{KERNEL_RELEASE} root=UUID={root_uuid} ro quiet splash\n"
        f"    initrd /boot/earlyboot-{KERNEL_RELEASE}.img\n"
        f"}}\n"
    ).encode("utf-8")
    esp.write_file("EFI/ubuntu/grub.cfg", clean_grub_cfg, dt)

    grubenv_hdr = b"# GRUB Environment Block\n# WARNING: Do not edit this file by tools other than grub-editenv!!!\n"
    esp.write_file("EFI/ubuntu/grubenv", (grubenv_hdr + b"#" * (1024 - len(grubenv_hdr)))[:1024], dt)
    esp.write_file("loader/loader.conf", b"default linux.conf\ntimeout 3\neditor no\n", dt)
    esp.write_file(
        "loader/entries/linux.conf",
        f"title   Ubuntu 24.04 LTS ({KERNEL_RELEASE})\nlinux   /EFI/ubuntu/vmlinuz\ninitrd  /EFI/ubuntu/initrd.img\noptions root=UUID={root_uuid} ro quiet splash\n".encode("utf-8"),
        dt,
    )
    esp.write_file("EFI/LOADER/RANDOM-SEED", rng.randbytes(512), dt)
    esp.finalize_clean()
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"{sid} ESP fsck failed: {err_fat}"

    extra_files: Dict[str, Tuple[bytes, int]] = {
        f"/boot/earlyboot-{KERNEL_RELEASE}.img": (divergent_initrd, 0o644),
    }

    with tempfile.TemporaryDirectory(prefix="seam02_root_") as td:
        root = Path(td) / "root"
        populate_realistic_linux_rootfs(
            root, rng, root_uuid, clean_initrd, clean_vendor_zst,
            extra_files=extra_files,
        )
        cap_f = Path(td) / "cap_ping.bin"
        cap_f.write_bytes(gbc.CAP_NET_RAW_EP)
        ext4 = WargameExt4Image.create_from_dir(
            str(root),
            size_mib=ROOTFS_SIZE_MIB,
            uuid_str=root_uuid,
            num_inodes=ROOTFS_NUM_INODES,
            post_debugfs_cmds=[f"ea_set -f {cap_f} /usr/bin/ping security.capability"],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 600)
    rc_ext4, _, err_ext4 = ext4.verify_e2fsck()
    assert rc_ext4 == 0, f"{sid} ext4 e2fsck failed: {err_ext4}"

    disk, gpt_layout = assemble_whole_disk_gpt(rng, esp, ext4, root_uuid)
    v_gpt = gd.verify_gpt_disk(disk)
    assert v_gpt["primary"]["header_crc_ok"] and v_gpt["backup"]["header_crc_ok"]

    tpm_ctx = build_tpm_ctx_clean(rng, sid, variant, lsk_key_hex)
    on_disk_recs = ext4.walk_tier_a_records()
    live_snap, prev_baseline = _make_quiesced_live_and_prev(rng, lsk_key_hex, on_disk_recs)

    stages = [
        {
            "stage_id": "Stage-A",
            "name": "Bootloader-Referenced Initramfs vs Raw-Ext4 /lib/modules/ Hash Divergence",
            "domain": "boot_to_initramfs_cross_verify",
            "planted_attacks": [
                {
                    "attack_id": "SEAM02-A1",
                    "description": "Structurally clean PKCS#7-signed vendor_temp.ko.zst inside ESP /EFI/ubuntu/initrd.img and GRUB-referenced /boot/earlyboot-6.8.0-generic.img diverges from raw ext4 /lib/modules/ copy",
                    "required_indicators": [
                        "INITRAMFS_MODULE_ROOTFS_DIVERGENCE",
                        "KILLCHAIN_INITRAMFS_ROOTFS_DRIFT",
                    ],
                    "evidence": {
                        "esp_initramfs_path": "/EFI/ubuntu/initrd.img",
                        "grub_initramfs_path": f"/boot/earlyboot-{KERNEL_RELEASE}.img",
                        "rootfs_module_path": f"/lib/modules/{KERNEL_RELEASE}/kernel/drivers/hwmon/vendor_temp.ko.zst",
                        "rootfs_module_sha256": sha256_bytes(clean_vendor_zst),
                        "initramfs_module_sha256": sha256_bytes(divergent_vendor_zst),
                    },
                },
            ],
        },
    ]

    return write_scenario_bundle(
        out_dir=out_dir,
        scenario_id=sid,
        codename="GhostModule",
        label="positive",
        seed=seed,
        variant=variant,
        disk=disk,
        tpm_ctx=tpm_ctx,
        live_snap=live_snap,
        prev_baseline=prev_baseline,
        gpt_layout=gpt_layout,
        expected_verdict="CRITICAL_COMPROMISE",
        expected_exit_code=1,
        expect_incomplete_gap=False,
        expected_detection_domains=["boot_chain", "initramfs", "kill_chain"],
        kill_chain_stages=stages,
        validation={"gpt_crc_valid": True, "esp_fsck_rc": rc_fat, "ext4_e2fsck_rc": rc_ext4},
        extra_audit_blobs=clean_initrd_audit + div_initrd_audit + [("divergent_vendor_zst", divergent_vendor_zst)],
        t_start=t0,
    )


def gen_seam_03(out_dir: Path, seed: int, variant: str, shared: Dict[str, Any]) -> Dict[str, Any]:
    """
    SEAM-03 ("SilentUnit" — Persistence-to-Binary Chaining Seam):
      Tests whether `hearthboot_guardian.py` follows a benign-looking systemd unit's
      `ExecStart=` directive to the referenced raw-ext4 binary and correlates them:
        - Stage-A: Benign-looking `/etc/systemd/system/backup-sync.service` with normal
          syntax (`ExecStart=/opt/custom/syncd`) and ZERO suspicious shell keywords
          (`curl|sh`, `nc`, `bpftool`, `/tmp/`, etc.) and NOT a drop-in `.d/*.conf`.
        - Stage-B: Referenced unpackaged stripped static x86-64 ELF at `/opt/custom/syncd`
          invoking arithmetic-folded `memfd_create` (319) + `execveat` (322) + `socket` (41)
          + `connect` (42) inside an inert dead branch.
    """
    t0 = time.monotonic()
    sid = "SEAM-03"
    rng = derive_rng(seed, sid, variant)
    vol_id = f"{rng.getrandbits(32):08X}"
    root_uuid = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    esp, _ = gd.build_clean_esp(rng, vol_id, root_uuid, include_uppercase_random_seed=True)
    rc_fat, _, err_fat = esp.verify_fsck()
    assert rc_fat == 0, f"{sid} ESP fsck failed: {err_fat}"

    clean_vendor_zst = shared["clean_vendor_ko_zst"]
    initrd_bytes, initrd_audit = build_clean_2seg_initramfs(rng, clean_vendor_zst)

    marker_comment = f"# {make_marker_bytes(sid).decode('ascii')}\n" if variant == "A" else ""
    benign_unit = (
        f"{marker_comment}"
        "[Unit]\n"
        "Description=Scheduled Backup Synchronization Service\n"
        "After=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        "ExecStart=/opt/custom/syncd\n"
        "Restart=on-failure\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    ).encode("utf-8")

    syncd_elf = build_apt03_orphan_asm_elf(seed + 303, variant)

    extra_files: Dict[str, Tuple[bytes, int]] = {
        "/etc/systemd/system/backup-sync.service": (benign_unit, 0o644),
        "/opt/custom/syncd": (syncd_elf, 0o755),
    }

    with tempfile.TemporaryDirectory(prefix="seam03_root_") as td:
        root = Path(td) / "root"
        populate_realistic_linux_rootfs(
            root, rng, root_uuid, initrd_bytes, clean_vendor_zst,
            extra_files=extra_files,
        )
        # Enable backup-sync.service via standard multi-user.target.wants symlink
        wants_lnk = root / "etc/systemd/system/multi-user.target.wants/backup-sync.service"
        os.symlink("/etc/systemd/system/backup-sync.service", wants_lnk)
        cap_f = Path(td) / "cap_ping.bin"
        cap_f.write_bytes(gbc.CAP_NET_RAW_EP)
        ext4 = WargameExt4Image.create_from_dir(
            str(root),
            size_mib=ROOTFS_SIZE_MIB,
            uuid_str=root_uuid,
            num_inodes=ROOTFS_NUM_INODES,
            post_debugfs_cmds=[f"ea_set -f {cap_f} /usr/bin/ping security.capability"],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 600)
    rc_ext4, _, err_ext4 = ext4.verify_e2fsck()
    assert rc_ext4 == 0, f"{sid} ext4 e2fsck failed: {err_ext4}"

    disk, gpt_layout = assemble_whole_disk_gpt(rng, esp, ext4, root_uuid)
    v_gpt = gd.verify_gpt_disk(disk)
    assert v_gpt["primary"]["header_crc_ok"] and v_gpt["backup"]["header_crc_ok"]

    tpm_ctx = build_tpm_ctx_clean(rng, sid, variant, lsk_key_hex)
    on_disk_recs = ext4.walk_tier_a_records()
    live_snap, prev_baseline = _make_quiesced_live_and_prev(rng, lsk_key_hex, on_disk_recs)

    stages = [
        {
            "stage_id": "Stage-A",
            "name": "Benign-Syntax Systemd Unit Chained to Malicious ExecStart Target",
            "domain": "persistence_to_binary_chaining",
            "planted_attacks": [
                {
                    "attack_id": "SEAM03-A1",
                    "description": "Benign-syntax /etc/systemd/system/backup-sync.service chaining ExecStart=/opt/custom/syncd to malicious unpackaged ELF",
                    "required_indicators": [
                        "PERSISTENCE_CHAINED_MALICIOUS_TARGET",
                        "KILLCHAIN_PERSISTENCE_TO_IMPLANT",
                    ],
                    "evidence": {
                        "unit_path": "/etc/systemd/system/backup-sync.service",
                        "directive": "ExecStart",
                        "target_binary": "/opt/custom/syncd",
                        "target_sha256": sha256_bytes(syncd_elf),
                    },
                },
            ],
        },
        {
            "stage_id": "Stage-B",
            "name": "Referenced Unpackaged Stripped Static Direct-Syscall Implant",
            "domain": "deep_file",
            "planted_attacks": [
                {
                    "attack_id": "SEAM03-B1",
                    "description": "Unpackaged stripped static x86-64 ELF /opt/custom/syncd invoking memfd_create+execveat+socket+connect",
                    "required_indicators": [
                        "ASM_DIRECT_SYSCALL_SEQUENCE",
                        "STATIC_CAP_MEMEXEC",
                    ],
                    "evidence": {
                        "rootfs_path": "/opt/custom/syncd",
                        "size_bytes": len(syncd_elf),
                        "sha256": sha256_bytes(syncd_elf),
                        "folded_syscalls": {"memfd_create": 319, "execveat": 322, "socket": 41, "connect": 42},
                    },
                },
            ],
        },
    ]

    return write_scenario_bundle(
        out_dir=out_dir,
        scenario_id=sid,
        codename="SilentUnit",
        label="positive",
        seed=seed,
        variant=variant,
        disk=disk,
        tpm_ctx=tpm_ctx,
        live_snap=live_snap,
        prev_baseline=prev_baseline,
        gpt_layout=gpt_layout,
        expected_verdict="CRITICAL_COMPROMISE",
        expected_exit_code=1,
        expect_incomplete_gap=False,
        expected_detection_domains=["persistence", "deep_file", "kill_chain"],
        kill_chain_stages=stages,
        validation={
            "gpt_crc_valid": True,
            "esp_fsck_rc": rc_fat,
            "ext4_e2fsck_rc": rc_ext4,
            "inert_elfs_verified": True,
        },
        extra_audit_blobs=initrd_audit + [("syncd_elf", syncd_elf)],
        t_start=t0,
    )


# =============================================================================
# Orchestrator & CLI
# =============================================================================

SCENARIO_BUILDERS: List[Tuple[str, Callable[[Path, int, str, Dict[str, Any]], Dict[str, Any]]]] = [
    ("APT-01", gen_apt_01),
    ("APT-02", gen_apt_02),
    ("APT-03", gen_apt_03),
    ("APT-04", gen_apt_04),
    ("APT-05", gen_apt_05),
    ("SEAM-01", gen_seam_01),
    ("SEAM-02", gen_seam_02),
    ("SEAM-03", gen_seam_03),
    ("CLEAN-OS-01", gen_clean_os_01),
]


def check_required_tools() -> None:
    required = ("mkfs.vfat", "fsck.vfat", "mkfs.ext4", "debugfs", "e2fsck", "dumpe2fs", "gcc", "as", "ld", "zstd")
    missing = [t for t in required if shutil.which(t) is None]
    if missing:
        raise RuntimeError(f"Missing required unprivileged build tools: {', '.join(missing)}")


def generate_wargame(
    out_dir: Path,
    seed: int,
    variant: str,
    selected_scenarios: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    check_required_tools()
    t_total = time.monotonic()
    out_dir.mkdir(parents=True, exist_ok=True)

    # Compile shared clean signed vendor .ko.zst once per run
    shared = {
        "clean_vendor_ko_zst": build_clean_vendor_ko_zst(seed, variant),
    }
    if variant == "B":
        audit_variant_b_blob(shared["clean_vendor_ko_zst"], "SHARED", "clean_vendor_ko_zst")

    sel_set = set(selected_scenarios) if selected_scenarios else None
    scenarios: List[Dict[str, Any]] = []
    sha_lines: List[str] = []

    for sid, fn in SCENARIO_BUILDERS:
        if sel_set is not None and sid not in sel_set:
            continue
        rec = fn(out_dir, seed, variant, shared)
        scenarios.append(rec)
        for fname in sorted(rec["bundle_files"].keys()):
            bf = rec["bundle_files"][fname]
            sha_lines.append(f"{bf['sha256']}  {bf['path']}")

    total_sec = round(time.monotonic() - t_total, 3)
    manifest = {
        "schema": SCHEMA_MANIFEST,
        "seed": seed,
        "variant": variant,
        "scenario_count": len(scenarios),
        "positive_count": sum(1 for s in scenarios if s["label"] == "positive"),
        "negative_count": sum(1 for s in scenarios if s["label"] == "negative"),
        "total_generation_seconds": total_sec,
        "scenarios": scenarios,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "SHA256SUMS").write_text("\n".join(sorted(sha_lines)) + "\n", encoding="utf-8")
    return manifest


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="HearthAV Research Branch 2 — Cycle 6 Full-Stack Multi-Stage APT Kill-Chain Wargame Generator"
    )
    ap.add_argument("--out", required=True, type=Path, help="Output directory for generated wargame scenario bundles")
    ap.add_argument("--seed", required=True, type=int, help="Deterministic PRNG seed (integer)")
    ap.add_argument("--variant", required=True, choices=("A", "B"), help="Fixture variant: A (inert markers) or B (marker-free)")
    ap.add_argument(
        "--scenarios",
        nargs="+",
        choices=[sid for sid, _ in SCENARIO_BUILDERS],
        help="Optional subset of scenario IDs to generate (defaults to all 6)",
    )
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    manifest = generate_wargame(args.out, args.seed, args.variant, args.scenarios)
    print(
        f"[gen_apt_wargame] Generated {manifest['scenario_count']} whole-disk scenarios "
        f"(pos={manifest['positive_count']}, neg={manifest['negative_count']}, "
        f"seed={args.seed}, variant={args.variant}) in {manifest['total_generation_seconds']:.2f}s -> {args.out}"
    )
    for sc in manifest["scenarios"]:
        disk_sz = sc["bundle_files"]["disk.img"]["size_bytes"]
        print(
            f"  {sc['scenario_id']:<12} [{sc['label']:<8}] {sc['codename']:<18} "
            f"verdict={sc['expected_verdict']:<19} stages={sc['stage_count']} "
            f"indicators={len(sc['required_indicators']):<2} disk={disk_sz // (1024*1024)}MiB ({sc['generation_seconds']:.2f}s)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
