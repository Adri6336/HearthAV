#!/usr/bin/env python3
"""
HearthAV Research Branch 2 — Red-Team Pre-OS Attestation, Cross-View Truth &
Persistence Evaluation Arena Generator
============================================================================

Deterministic, strictly inert, completely unprivileged (no root, no loop
mounts) Python 3.10 adversarial scenario generator covering ALL THREE
Cycle 5 hypotheses (23 scenarios total) plus ground-truth `manifest.json`
and `SHA256SUMS`:

  - Suite H1 (8 scenarios): Pre-OS Bootloader, TPM 2.0 Measured Boot,
    Anti-Spoofing, Anti-Rollback, Phase-0 Latch & Zero-Brick Watchdog
      H1-01..H1-07, NEG-H1 (20 clean Profile A + Profile B boot cycles)
  - Suite H9 (7 scenarios): 3-Way Cross-View Truth Triangulation
    (V_live vs V_off raw ext4 vs V_prev vs V_pkg)
      D4-08, D4-09, CV-XATTR, CV-CHAIN (3 sub-cases), CV-OFFLINE-MOD,
      NEG-H9-QUIESCED, NEG-H9-APT
  - Suite H10 (8 scenarios): Unified Cross-Artifact Persistence Graph &
    Audit Regression Closures (H-01/H-02/O-01/O-02/O-03/I-03/I-04/V-08)
      P10-01..P10-07, NEG-H10

Variant A embeds inert test marker tokens (`HEARTHAV_INERT_TEST_MARKER_<id>`).
Variant B is strictly marker-free (pure structural, cryptographic,
causal-invariant, and config-semantic anomalies; mechanically self-audited).

Usage:
    python3 gen_boot_crossview_arena.py --out /tmp/arena --seed 42 --variant B
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import os
import random
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

EXT4_BLOCK_SIZE = 4096
EXT4_INODE_SIZE = 256
EXT4_SUPER_OFFSET = 1024
BASE_MKFS_TIME = 1700000000          # 2023-11-14T22:13:20Z
T_PREV_BASE = BASE_MKFS_TIME + 3600  # Baseline offline scan time
T_SNAP_BASE = BASE_MKFS_TIME + 7200  # Live snapshot time
RTC_BASE_UTC = 1797574400            # 2026-12-18T06:13:20Z

ZERO_PCR_HEX = "00" * 32
PHASE0_LATCH_DOMAIN = b"hearthboot:phase:disk-inspect"

EXT4_XATTR_PREFIXES: Dict[int, str] = {
    1: "user.",
    2: "system.posix_acl_access",
    3: "system.posix_acl_default",
    4: "trusted.",
    6: "security.",
    7: "system.",
}

# Linux vfs_cap_data v2 (VFS_CAP_REVISION_2 | VFS_CAP_FLAGS_EFFECTIVE = 0x02000001)
# CAP_SETUID = 7 (1 << 7 = 0x80), CAP_NET_RAW = 13 (1 << 13 = 0x2000)
CAP_NET_RAW_EP = struct.pack("<IIIII", 0x02000001, 0x00002000, 0, 0x00002000, 0)
CAP_SETUID_EP = struct.pack("<IIIII", 0x02000001, 0x00000080, 0, 0x00000080, 0)

# Forbidden synthetic red-team cheat tokens for Variant B self-audit
VARIANT_B_FORBIDDEN_TOKENS: Tuple[bytes, ...] = (
    b"hearthav_inert_test_marker",
    b"hearthav-inert-benchmark",
    b"inert_test_marker",
    b"canary_marker",
    b"99-backdoor",
    b"stealth.service",
    b"libhid.so",
    b".khelper",
    b"evil.pth",
    b"rootkit_marker",
)

CANARY_WORDLIST: Tuple[str, ...] = (
    "amber", "cedar", "cobalt", "copper", "delta", "ember", "flint", "granite",
    "harbor", "indigo", "jasper", "lantern", "linden", "maple", "meadow", "obsidian",
    "ochre", "osprey", "pebble", "quartz", "raven", "redwood", "saffron", "slate",
    "spruce", "summit", "thistle", "timber", "topaz", "velvet", "willow", "zephyr",
)

# Real HearthAV hearth-recovery.service template containing H-01 ConditionPathExists defect
VULNERABLE_HEARTH_RECOVERY_SERVICE = """[Unit]
Description=HearthAV recovery of last confirmed firewall
After=local-fs.target
ConditionPathExists=/etc/hearthd/firewall

[Service]
Type=oneshot
User=hearthd
Group=hearthd
ExecStart=/usr/lib/hearthav-core/hearth-recovery
StateDirectory=hearthd
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
PrivateDevices=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectControlGroups=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
LimitCORE=0
"""

HARDENED_HEARTH_RECOVERY_SERVICE = """[Unit]
Description=HearthAV recovery of last confirmed firewall
After=local-fs.target
ConditionPathExists=|/etc/hearthd/firewall
ConditionPathExists=|/etc/hearthd/managed

[Service]
Type=oneshot
User=hearthd
Group=hearthd
ExecStart=/usr/lib/hearthav-core/hearth-recovery
StateDirectory=hearthd
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN
PrivateDevices=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectControlGroups=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
RestrictNamespaces=yes
MemoryDenyWriteExecute=yes
LimitCORE=0
"""

# Hardened Guardian UKI kernel config baseline (03_hearthboot_architecture.md §1.1)
HARDENED_GUARDIAN_KERNEL_CONFIG: Dict[str, str] = {
    "CONFIG_MODULES": "n",
    "CONFIG_KEXEC": "n",
    "CONFIG_KEXEC_FILE": "n",
    "CONFIG_HIBERNATION": "n",
    "CONFIG_SWAP": "n",
    "CONFIG_DEVMEM": "n",
    "CONFIG_DEVKMEM": "n",
    "CONFIG_PROC_KCORE": "n",
    "CONFIG_BPF_SYSCALL": "n",
    "CONFIG_IO_URING": "n",
    "CONFIG_USERFAULTFD": "n",
    "CONFIG_NET": "n",
    "CONFIG_EXT4_FS": "n",
    "CONFIG_EXT2_FS": "n",
    "CONFIG_EXT3_FS": "n",
    "CONFIG_VFAT_FS": "n",
    "CONFIG_FAT_FS": "n",
    "CONFIG_NTFS3_FS": "n",
    "CONFIG_BTRFS_FS": "n",
    "CONFIG_XFS_FS": "n",
    "CONFIG_FUSE_FS": "n",
    "CONFIG_TCG_TPM": "y",
    "CONFIG_TCG_CRB": "y",
    "CONFIG_TCG_TIS": "y",
    "CONFIG_WATCHDOG": "y",
    "CONFIG_WATCHDOG_NOWAYOUT": "y",
    "CONFIG_ITCO_WDT": "y",
    "CONFIG_SECURITY_LANDLOCK": "y",
    "CONFIG_SECCOMP_FILTER": "y",
    "CONFIG_SECURITY_LOCKDOWN_LSM": "y",
    "CONFIG_INTEL_IOMMU": "y",
    "CONFIG_AMD_IOMMU": "y",
}

IMMUTABLE_GUARDIAN_CMDLINE = (
    "ro quiet lockdown=confidentiality oops=panic panic=5 "
    "rd.lvm=0 rd.md=0 rd.dm=0 rd.luks=0 noresume noswap "
    "init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 "
    "intel_iommu=on amd_iommu=on iommu.strict=1 mitigations=auto"
)


# ---------------------------------------------------------------------------
# Deterministic PRNG, Crypto, Hashing & Variant B Hygiene Utilities
# ---------------------------------------------------------------------------

def derive_rng(seed: int, fixture_id: str, variant: str, salt: str = "") -> random.Random:
    digest = hashlib.sha256(f"c5:{seed}:{fixture_id}:{variant}:{salt}".encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "little"))


def deterministic_uuid_str(rng: random.Random) -> str:
    b = bytearray(rng.randbytes(16))
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def sha256_bytes(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(data).hexdigest()


def md5_bytes(data: bytes | bytearray | memoryview) -> str:
    return hashlib.md5(data).hexdigest()


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def make_marker_token(fixture_id: str) -> str:
    return f"HEARTHAV_INERT_TEST_MARKER_{fixture_id}"


def audit_variant_b_clean(data: bytes | bytearray | str, fixture_id: str, label: str) -> None:
    raw = data.encode("utf-8", errors="ignore") if isinstance(data, str) else bytes(data)
    lower = raw.lower()
    for tok in VARIANT_B_FORBIDDEN_TOKENS:
        if tok in lower:
            raise AssertionError(
                f"Variant B hygiene violation in {fixture_id} ({label}): "
                f"forbidden token {tok!r} found!"
            )


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def rfc4226_hotp(secret: bytes, counter: int, digits: int = 6) -> str:
    msg = struct.pack(">Q", counter)
    digest = hmac.new(secret, msg, hashlib.sha256).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def rfc6238_totp(secret: bytes, unix_ts: int, step: int = 30, digits: int = 6) -> str:
    return rfc4226_hotp(secret, unix_ts // step, digits=digits)


def pcr_extend(old_hex: str, event_digest_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(old_hex) + bytes.fromhex(event_digest_hex)).hexdigest()


def replay_pcr_events(events: Sequence[Dict[str, Any]], pcrs: Sequence[int] = (0, 2, 4, 7, 8, 9, 11, 14)) -> Dict[str, str]:
    bank: Dict[str, str] = {str(p): ZERO_PCR_HEX for p in pcrs}
    for ev in events:
        p_key = str(ev["pcr"])
        if p_key not in bank:
            bank[p_key] = ZERO_PCR_HEX
        bank[p_key] = pcr_extend(bank[p_key], ev["digest_hex"])
    return bank


def compute_pcr_composite_digest(pcr_bank: Dict[str, str], indices: Sequence[int]) -> str:
    h = hashlib.sha256()
    for idx in sorted(indices):
        h.update(struct.pack(">I", idx))
        h.update(bytes.fromhex(pcr_bank[str(idx)]))
    return h.hexdigest()


def compute_subpolicy_digest(pcr4_hex: str, pcr11_hex: str, uki_svn: int) -> str:
    payload = (
        b"TPM2_PolicyPCR:{4,11}:"
        + bytes.fromhex(pcr4_hex)
        + bytes.fromhex(pcr11_hex)
        + b"|TPM2_PolicyNV:0x01500010:LE:"
        + struct.pack(">Q", uki_svn)
    )
    return hashlib.sha256(payload).hexdigest()


def sign_hmac_hex(key_hex: str, message: bytes) -> str:
    return hmac.new(bytes.fromhex(key_hex), message, hashlib.sha256).hexdigest()


def make_minimal_elf64(
    rng: random.Random,
    total_size: int = 4096,
    extra_banner: bytes = b"",
    is_shared_obj: bool = False,
) -> bytes:
    """Build a valid, strictly inert x86-64 ELF64 binary (immediately exits 0)."""
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    e_type = 3 if is_shared_obj else 2  # ET_DYN or ET_EXEC
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        e_type,
        62,         # EM_X86_64
        1,          # EV_CURRENT
        0x400100,   # e_entry
        64,         # e_phoff
        0,          # e_shoff
        0,          # e_flags
        64,         # e_ehsize
        56,         # e_phentsize
        1,          # e_phnum
        64,         # e_shentsize
        0,          # e_shnum
        0,          # e_shstrndx
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,          # PT_LOAD
        5,          # PF_R | PF_X
        0,          # p_offset
        0x400000,   # p_vaddr
        0x400000,   # p_paddr
        total_size, # p_filesz
        total_size, # p_memsz
        0x1000,     # p_align
    )
    # Benign x86-64 exit_group(0): mov eax, 231; xor edi, edi; syscall; ret
    code = b"\xb8\xe7\x00\x00\x00\x31\xff\x0f\x05\xc3"
    buf = bytearray(total_size)
    buf[0:64] = ehdr
    buf[64:120] = phdr
    buf[0x100 : 0x100 + len(code)] = code
    if extra_banner:
        pos = 0x140
        end = min(total_size, pos + len(extra_banner))
        buf[pos:end] = extra_banner[: end - pos]
    if total_size > 0x240:
        buf[0x200:0x220] = b"ELF_RODATA_OK\x00" + rng.randbytes(18)
        buf[0x240 : min(total_size, 0x300)] = rng.randbytes(min(total_size, 0x300) - 0x240)
    return bytes(buf)


def canonical_xattr_hash(xattrs: Dict[str, bytes]) -> Optional[str]:
    """Deterministic SHA-256 over sorted (name, raw_value) xattr map; None if empty."""
    if not xattrs:
        return None
    h = hashlib.sha256()
    for name in sorted(xattrs.keys()):
        val = xattrs[name]
        h.update(name.encode("utf-8"))
        h.update(b"\x00")
        h.update(struct.pack("<I", len(val)))
        h.update(val)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Unprivileged Ext4 Builder & Raw On-Disk Forensic Reader/Editor
# ---------------------------------------------------------------------------

def _ext4_encode_extra_ts(nsec: int, epoch_hi: int = 0) -> int:
    return ((nsec & 0x3FFFFFFF) << 2) | (epoch_hi & 0x3)


def _ext4_decode_extra_ts(extra: int) -> Tuple[int, int]:
    return (extra >> 2) & 0x3FFFFFFF, extra & 0x3


class Ext4Image:
    """Raw ext4 image creator, parser, and deterministic surgical editor (no root/mount)."""

    def __init__(self, buf: bytearray):
        self.buf = buf
        sb = buf[EXT4_SUPER_OFFSET : EXT4_SUPER_OFFSET + 1024]
        self.inodes_count = struct.unpack_from("<I", sb, 0x00)[0]
        self.blocks_count = struct.unpack_from("<I", sb, 0x04)[0]
        self.log_block_size = struct.unpack_from("<I", sb, 0x18)[0]
        self.block_size = 1024 << self.log_block_size
        self.blocks_per_group = struct.unpack_from("<I", sb, 0x20)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 0x28)[0]
        self.magic = struct.unpack_from("<H", sb, 0x38)[0]
        if self.magic != 0xEF53:
            raise ValueError(f"Invalid ext4 superblock magic: 0x{self.magic:04x}")
        self.inode_size = struct.unpack_from("<H", sb, 0x58)[0]
        self.feature_incompat = struct.unpack_from("<I", sb, 0x60)[0]
        desc_sz = struct.unpack_from("<H", sb, 0xFE)[0]
        self.desc_size = desc_sz if (self.feature_incompat & 0x80) and desc_sz >= 32 else 32
        self.mkfs_time = struct.unpack_from("<I", sb, 0x108)[0]
        self.num_groups = (self.blocks_count + self.blocks_per_group - 1) // self.blocks_per_group
        self.gdt_offset = self.block_size if self.block_size > 1024 else 2048

    @classmethod
    def create_from_dir(
        cls,
        root_dir: str,
        size_mib: int,
        uuid_str: str,
        mkfs_time: int = BASE_MKFS_TIME,
        post_debugfs_cmds: Optional[List[str]] = None,
    ) -> "Ext4Image":
        with tempfile.TemporaryDirectory() as td:
            img = os.path.join(td, "fs.ext4")
            env = os.environ.copy()
            env["E2FSPROGS_FAKE_TIME"] = str(mkfs_time)
            cmd = [
                "mkfs.ext4",
                "-q",
                "-F",
                "-b",
                str(EXT4_BLOCK_SIZE),
                "-I",
                str(EXT4_INODE_SIZE),
                "-U",
                uuid_str,
                "-E",
                f"hash_seed={uuid_str}",
                "-O",
                "extent,filetype,extra_isize,^metadata_csum",
                "-d",
                root_dir,
                img,
                f"{size_mib}M",
            ]
            subprocess.run(cmd, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if post_debugfs_cmds:
                cmd_file = os.path.join(td, "cmds.debugfs")
                Path(cmd_file).write_text("\n".join(post_debugfs_cmds) + "\n", encoding="utf-8")
                subprocess.run(
                    ["debugfs", "-w", "-f", cmd_file, img],
                    env=env,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            data = bytearray(Path(img).read_bytes())
        return cls(data)

    def group_desc_offset(self, group: int) -> int:
        return self.gdt_offset + group * self.desc_size

    def group_desc(self, group: int) -> Dict[str, int]:
        off = self.group_desc_offset(group)
        bbm, ibm, itbl, fb, fi, udirs = struct.unpack_from("<IIIHHH", self.buf, off)
        return {
            "offset": off,
            "block_bitmap": bbm,
            "inode_bitmap": ibm,
            "inode_table": itbl,
            "free_blocks": fb,
            "free_inodes": fi,
            "used_dirs": udirs,
        }

    def inode_offset(self, ino: int) -> int:
        group = (ino - 1) // self.inodes_per_group
        idx = (ino - 1) % self.inodes_per_group
        gd = self.group_desc(group)
        return gd["inode_table"] * self.block_size + idx * self.inode_size

    def is_inode_allocated(self, ino: int) -> bool:
        group = (ino - 1) // self.inodes_per_group
        idx = (ino - 1) % self.inodes_per_group
        gd = self.group_desc(group)
        bm_off = gd["inode_bitmap"] * self.block_size + (idx // 8)
        return bool(self.buf[bm_off] & (1 << (idx % 8)))

    def get_extents(self, ino: int) -> List[Tuple[int, int, int]]:
        ioff = self.inode_offset(ino)
        iblock = self.buf[ioff + 0x28 : ioff + 0x64]
        return self._parse_extent_node(iblock)

    def _parse_extent_node(self, node: bytes | bytearray) -> List[Tuple[int, int, int]]:
        magic, entries, _max, depth, _gen = struct.unpack_from("<HHHHI", node, 0)
        if magic != 0xF30A:
            return []
        res: List[Tuple[int, int, int]] = []
        if depth == 0:
            for i in range(entries):
                ee_blk, ee_len, ee_hi, ee_lo = struct.unpack_from("<IHHI", node, 12 + i * 12)
                pblk = (ee_hi << 32) | ee_lo
                res.append((ee_blk, pblk, ee_len & 0x7FFF))
        else:
            for i in range(entries):
                _ei_blk, leaf_lo, leaf_hi, _unused = struct.unpack_from("<IIHH", node, 12 + i * 12)
                leaf = (leaf_hi << 32) | leaf_lo
                blk_data = self.buf[leaf * self.block_size : (leaf + 1) * self.block_size]
                res.extend(self._parse_extent_node(blk_data))
        return res

    def read_inode_meta(self, ino: int) -> Dict[str, Any]:
        ioff = self.inode_offset(ino)
        raw = bytes(self.buf[ioff : ioff + self.inode_size])
        i_mode, i_uid_lo, i_size_lo = struct.unpack_from("<HHI", raw, 0x00)
        i_atime, i_ctime, i_mtime, i_dtime = struct.unpack_from("<IIII", raw, 0x08)
        i_gid_lo, i_links = struct.unpack_from("<HH", raw, 0x18)
        i_flags = struct.unpack_from("<I", raw, 0x20)[0]
        i_file_acl_lo = struct.unpack_from("<I", raw, 0x68)[0]
        i_size_hi = struct.unpack_from("<I", raw, 0x6C)[0]
        i_uid_hi, i_gid_hi = struct.unpack_from("<HH", raw, 0x78)
        i_extra_isize = struct.unpack_from("<H", raw, 0x80)[0] if self.inode_size > 128 else 0
        ctime_ex = struct.unpack_from("<I", raw, 0x84)[0] if self.inode_size >= 0x88 else 0
        mtime_ex = struct.unpack_from("<I", raw, 0x88)[0] if self.inode_size >= 0x8C else 0
        atime_ex = struct.unpack_from("<I", raw, 0x8C)[0] if self.inode_size >= 0x90 else 0
        i_crtime = struct.unpack_from("<I", raw, 0x90)[0] if self.inode_size >= 0x94 else i_ctime
        crtime_ex = struct.unpack_from("<I", raw, 0x94)[0] if self.inode_size >= 0x98 else 0

        ctime_nsec, _ = _ext4_decode_extra_ts(ctime_ex)
        mtime_nsec, _ = _ext4_decode_extra_ts(mtime_ex)
        atime_nsec, _ = _ext4_decode_extra_ts(atime_ex)
        crtime_nsec, _ = _ext4_decode_extra_ts(crtime_ex)

        is_reg = stat.S_ISREG(i_mode)
        size = ((i_size_hi << 32) | i_size_lo) if is_reg else i_size_lo
        return {
            "ino": ino,
            "mode": i_mode,
            "uid": (i_uid_hi << 16) | i_uid_lo,
            "gid": (i_gid_hi << 16) | i_gid_lo,
            "size": size,
            "links": i_links,
            "flags": i_flags,
            "file_acl": i_file_acl_lo,
            "extra_isize": i_extra_isize,
            "atime_ns": i_atime * 1_000_000_000 + atime_nsec,
            "ctime_ns": i_ctime * 1_000_000_000 + ctime_nsec,
            "mtime_ns": i_mtime * 1_000_000_000 + mtime_nsec,
            "crtime_ns": i_crtime * 1_000_000_000 + crtime_nsec,
            "raw": raw,
        }

    def read_file_bytes(self, ino: int) -> bytes:
        meta = self.read_inode_meta(ino)
        size = meta["size"]
        if size == 0:
            return b""
        out = bytearray(size)
        for lblk, pblk, length in self.get_extents(ino):
            for b in range(length):
                pos = (lblk + b) * self.block_size
                if pos >= size:
                    break
                take = min(self.block_size, size - pos)
                blk_off = (pblk + b) * self.block_size
                out[pos : pos + take] = self.buf[blk_off : blk_off + take]
        return bytes(out)

    def _parse_xattr_region(self, raw: bytes, entry_start: int, val_base: int) -> Dict[str, bytes]:
        xattrs: Dict[str, bytes] = {}
        off = entry_start
        n = len(raw)
        while off + 16 <= n:
            name_len = raw[off]
            name_idx = raw[off + 1]
            val_offs = struct.unpack_from("<H", raw, off + 2)[0]
            val_inum = struct.unpack_from("<I", raw, off + 4)[0]
            val_size = struct.unpack_from("<I", raw, off + 8)[0]
            if name_len == 0 and name_idx == 0 and val_offs == 0 and val_inum == 0:
                break
            name_end = off + 16 + name_len
            if name_end > n:
                break
            prefix = EXT4_XATTR_PREFIXES.get(name_idx, f"idx{name_idx}.")
            full_name = prefix + raw[off + 16 : name_end].decode("utf-8", errors="replace")
            val_bytes = b""
            if val_inum == 0 and val_size > 0:
                vs = val_base + val_offs
                ve = vs + val_size
                if 0 <= vs <= ve <= n:
                    val_bytes = raw[vs:ve]
            xattrs[full_name] = val_bytes
            step = ((16 + name_len + 3) // 4) * 4
            if step <= 0:
                break
            off += step
        return xattrs

    def read_inode_xattrs(self, ino: int) -> Dict[str, bytes]:
        meta = self.read_inode_meta(ino)
        raw = meta["raw"]
        xattrs: Dict[str, bytes] = {}
        # Inline xattrs
        if self.inode_size > 128:
            ibody = 128 + meta["extra_isize"]
            if ibody + 4 <= len(raw) and struct.unpack_from("<I", raw, ibody)[0] == 0xEA020000:
                xattrs.update(self._parse_xattr_region(raw, ibody + 4, ibody + 4))
        # External xattr block
        acl_blk = meta["file_acl"]
        if acl_blk != 0 and acl_blk < self.blocks_count:
            blk = bytes(self.buf[acl_blk * self.block_size : (acl_blk + 1) * self.block_size])
            if len(blk) >= 32 and struct.unpack_from("<I", blk, 0)[0] == 0xEA020000:
                xattrs.update(self._parse_xattr_region(blk, 32, 0))
        return xattrs

    def list_dir(self, dir_ino: int) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        for _lblk, pblk, length in self.get_extents(dir_ino):
            for b in range(length):
                blk_off = (pblk + b) * self.block_size
                pos = 0
                while pos < self.block_size:
                    ino, rec_len, name_len, ftype = struct.unpack_from("<IHBB", self.buf, blk_off + pos)
                    if rec_len < 8 or pos + rec_len > self.block_size:
                        break
                    name = bytes(self.buf[blk_off + pos + 8 : blk_off + pos + 8 + name_len]).decode("utf-8", errors="replace")
                    entries.append({"inode": ino, "rec_len": rec_len, "file_type": ftype, "name": name})
                    pos += rec_len
        return entries

    def lookup(self, path: str) -> int:
        parts = [p for p in path.strip("/").split("/") if p]
        cur_ino = 2
        for p in parts:
            found = None
            for ent in self.list_dir(cur_ino):
                if ent["inode"] != 0 and ent["name"] == p:
                    found = ent["inode"]
                    break
            if found is None:
                raise KeyError(f"Path not found in ext4: {path}")
            cur_ino = found
        return cur_ino

    def set_inode_timestamps(
        self,
        ino: int,
        crtime: int,
        crtime_ns: int,
        mtime: int,
        mtime_ns: int,
        ctime: int,
        ctime_ns: int,
        atime: int,
        atime_ns: int,
    ) -> None:
        ioff = self.inode_offset(ino)
        struct.pack_into("<I", self.buf, ioff + 0x08, atime)
        struct.pack_into("<I", self.buf, ioff + 0x0C, ctime)
        struct.pack_into("<I", self.buf, ioff + 0x10, mtime)
        struct.pack_into("<I", self.buf, ioff + 0x84, _ext4_encode_extra_ts(ctime_ns))
        struct.pack_into("<I", self.buf, ioff + 0x88, _ext4_encode_extra_ts(mtime_ns))
        struct.pack_into("<I", self.buf, ioff + 0x8C, _ext4_encode_extra_ts(atime_ns))
        struct.pack_into("<I", self.buf, ioff + 0x90, crtime)
        struct.pack_into("<I", self.buf, ioff + 0x94, _ext4_encode_extra_ts(crtime_ns))

    def normalize_all_inodes(self, rng: random.Random, base_time: int = BASE_MKFS_TIME + 300) -> None:
        struct.pack_into("<II", self.buf, EXT4_SUPER_OFFSET + 0x2C, base_time, base_time)
        for ino in range(1, self.inodes_count + 1):
            if not self.is_inode_allocated(ino):
                continue
            ioff = self.inode_offset(ino)
            struct.pack_into("<H", self.buf, ioff + 0x02, 0)
            struct.pack_into("<H", self.buf, ioff + 0x18, 0)
            if ino == 8:
                self.set_inode_timestamps(ino, BASE_MKFS_TIME, 0, BASE_MKFS_TIME, 0, BASE_MKFS_TIME, 0, BASE_MKFS_TIME, 0)
                continue
            cr = base_time + rng.randint(0, 60)
            mt = cr + rng.randint(0, 5)
            ct = mt + rng.randint(0, 5)
            at = ct + rng.randint(10, 120)
            self.set_inode_timestamps(
                ino,
                cr, rng.randint(100_000_000, 900_000_000),
                mt, rng.randint(100_000_000, 900_000_000),
                ct, rng.randint(100_000_000, 900_000_000),
                at, rng.randint(100_000_000, 900_000_000),
            )

    def walk_tier_a_records(self) -> List[Dict[str, Any]]:
        """Walk ext4 root and emit canonical Tier A inventory records directly from on-disk bytes."""
        tier_a_prefixes = (
            "/boot/",
            "/etc/",
            "/usr/bin/",
            "/usr/sbin/",
            "/usr/lib/",
            "/lib/",
            "/bin/",
            "/sbin/",
        )
        records: List[Dict[str, Any]] = []
        visited: set[int] = set()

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
                elif stat.S_ISREG(meta["mode"]):
                    if any(full_path.startswith(p) for p in tier_a_prefixes):
                        content = self.read_file_bytes(ino)
                        xattrs = self.read_inode_xattrs(ino)
                        records.append({
                            "vol": "root",
                            "path": full_path,
                            "ino": ino,
                            "type": "reg",
                            "size": meta["size"],
                            "mode": f"0{meta['mode']:06o}",
                            "uid": meta["uid"],
                            "gid": meta["gid"],
                            "mtime_ns": meta["mtime_ns"],
                            "ctime_ns": meta["ctime_ns"],
                            "crtime_ns": meta["crtime_ns"],
                            "sha256": sha256_bytes(content),
                            "md5": md5_bytes(content),
                            "xattr_sha256": canonical_xattr_hash(xattrs),
                            "xattrs_hex": {k: v.hex() for k, v in sorted(xattrs.items())},
                        })

        _walk(2, "/")
        records.sort(key=lambda r: r["path"])
        return records

    def verify_e2fsck(self) -> Tuple[int, str, str]:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "check.ext4")
            Path(p).write_bytes(self.buf)
            r = subprocess.run(["e2fsck", "-fn", p], capture_output=True, text=True)
            return r.returncode, r.stdout.strip(), r.stderr.strip()


# ---------------------------------------------------------------------------
# Suite H1 Helpers & 8 Generators (Pre-OS TPM 2.0 / Anti-Spoofing / Watchdog)
# ---------------------------------------------------------------------------

def _build_h1_enrolled_platform(
    rng: random.Random,
    profile: str = "A_custom_pk",
    uki_svn: int = 2,
    nv_min_ver: int = 2,
    nv_scan_epoch: int = 41,
    variant: str = "B",
    fid: str = "H1",
) -> Dict[str, Any]:
    """Build deterministic enrolled TPM 2.0 platform state + valid Guardian UKI."""
    srk_secret = rng.randbytes(32).hex()
    policy_sign_key = rng.randbytes(32).hex()
    guardian_ak_key = rng.randbytes(32).hex()
    proof_seed = rng.randbytes(32)
    proof_seed_hex = proof_seed.hex()
    canary_words = "-".join(rng.sample(CANARY_WORDLIST, 3))

    # Derive ProofSeed subkeys (03_hearthboot_architecture.md §2.4)
    k_hotp = hkdf_sha256(proof_seed, b"HearthBoot-v1", b"epoch-hotp", 32)
    k_totp = hkdf_sha256(proof_seed, b"HearthBoot-v1", b"rtc-totp", 32)
    k_canary = hkdf_sha256(proof_seed, b"HearthBoot-v1", b"sealed-canary", 32)

    canary_plain = canary_words.encode("utf-8")
    canary_mask = hkdf_sha256(k_canary, b"canary-enc", b"HearthBoot-v1", len(canary_plain))
    sealed_canary_ct_hex = bytes(a ^ b for a, b in zip(canary_plain, canary_mask)).hex()

    # Deterministic UEFI platform PCR events (CRTM, OpROM, SecureBoot, MOK)
    fw_ev = hashlib.sha256(b"UEFI-CRTM-OVMF-2026.11:" + rng.randbytes(16)).hexdigest()
    oprom_ev = hashlib.sha256(b"UEFI-OPROM-NVME-GOP:" + rng.randbytes(16)).hexdigest()
    sb_ev = hashlib.sha256(f"UEFI-SECUREBOOT:{profile}:PK+KEK+DB:".encode() + rng.randbytes(16)).hexdigest()
    mok_ev = hashlib.sha256(b"SHIM-MOKLIST-ENROLLED:" + rng.randbytes(16)).hexdigest()

    # Deterministic Guardian UKI measurements for SVN 1, 2, 3
    uki_releases: Dict[int, Dict[str, Any]] = {}
    for svn in (1, 2, 3):
        osrel = f"ID=hearthboot\nVERSION_ID=1.{svn}\nUKI_SVN={svn}\n"
        if variant == "A":
            osrel += f"BENCH_TAG={make_marker_token(fid)}\n"
        linux_hash = hashlib.sha256(f"hearthboot-monolithic-kernel-v1.{svn}:".encode() + bytes.fromhex(srk_secret[:16])).hexdigest()
        initrd_hash = hashlib.sha256(f"hearthboot-guardian-initrd-v1.{svn}:".encode() + bytes.fromhex(srk_secret[16:32])).hexdigest()
        cmdline_hash = hashlib.sha256(IMMUTABLE_GUARDIAN_CMDLINE.encode("utf-8")).hexdigest()
        osrel_hash = hashlib.sha256(osrel.encode("utf-8")).hexdigest()
        sbat_str = f"sbat,1,SBAT Version,sbat,1,\nhearthboot,{svn},HearthAV,hearthboot,1.{svn},\n"
        sbat_hash = hashlib.sha256(sbat_str.encode("utf-8")).hexdigest()

        # PCR 4 = Authenticode PE hash of shim (if Profile B) + UKI PE
        pcr4_events: List[Dict[str, Any]] = []
        if profile == "B_shim_mok":
            shim_hash = hashlib.sha256(b"shimx64.efi-sbat-15.8:" + bytes.fromhex(srk_secret[:8])).hexdigest()
            pcr4_events.append({"pcr": 4, "event": "EV_EFI_BOOT_SERVICES_APPLICATION:shimx64.efi", "digest_hex": shim_hash})
        uki_pe_hash = hashlib.sha256(f"hearthboot-uki-pe-svn-{svn}:".encode() + bytes.fromhex(linux_hash)).hexdigest()
        pcr4_events.append({"pcr": 4, "event": f"EV_EFI_BOOT_SERVICES_APPLICATION:hearthboot-svn{svn}.efi", "digest_hex": uki_pe_hash})

        pcr11_events = [
            {"pcr": 11, "event": "UKI_SECTION:.linux", "digest_hex": linux_hash},
            {"pcr": 11, "event": "UKI_SECTION:.osrel", "digest_hex": osrel_hash},
            {"pcr": 11, "event": "UKI_SECTION:.cmdline", "digest_hex": cmdline_hash},
            {"pcr": 11, "event": "UKI_SECTION:.initrd", "digest_hex": initrd_hash},
            {"pcr": 11, "event": "UKI_SECTION:.sbat", "digest_hex": sbat_hash},
        ]
        # Replay clean Guardian cold boot PCRs for this SVN
        full_events: List[Dict[str, Any]] = [
            {"pcr": 0, "event": "EV_S_CRTM_VERSION", "digest_hex": fw_ev},
            {"pcr": 2, "event": "EV_EFI_BOOT_SERVICES_DRIVER", "digest_hex": oprom_ev},
            {"pcr": 7, "event": "EV_EFI_VARIABLE_DRIVER_CONFIG:SecureBoot", "digest_hex": sb_ev},
        ]
        if profile == "B_shim_mok":
            full_events.append({"pcr": 14, "event": "EV_IPL:MokList+MokSBState", "digest_hex": mok_ev})
        full_events.extend(pcr4_events)
        full_events.extend(pcr11_events)

        bank = replay_pcr_events(full_events)
        subpolicy = compute_subpolicy_digest(bank["4"], bank["11"], svn)
        pcrsig_sig = sign_hmac_hex(policy_sign_key, bytes.fromhex(subpolicy))

        uki_releases[svn] = {
            "slot": "A" if svn % 2 == 0 else "B",
            "esp_path": f"\\EFI\\HearthBoot\\hearthboot-{'a' if svn % 2 == 0 else 'b'}.efi",
            "uki_svn": svn,
            "osrel": osrel,
            "cmdline": IMMUTABLE_GUARDIAN_CMDLINE,
            "sbat": sbat_str,
            "kernel_config": dict(HARDENED_GUARDIAN_KERNEL_CONFIG),
            "authenticode_valid": True,
            "signed_by": "HearthBoot-Custom-DB" if profile == "A_custom_pk" else "HearthBoot-MOK-Enrolled",
            "pcr_events": full_events,
            "expected_pcrs": bank,
            "pcrsig": {
                "alg": "HMAC-SHA256-PolicyAuthorize",
                "policy_ref": "HearthBoot-v1",
                "uki_svn": svn,
                "expected_pcr4": bank["4"],
                "expected_pcr11": bank["11"],
                "subpolicy_digest": subpolicy,
                "sig_hex": pcrsig_sig,
            },
        }

    platform_pcr_indices = [0, 2, 7, 8, 9, 14] if profile == "B_shim_mok" else [0, 2, 7, 8, 9]
    active_bank = uki_releases[uki_svn]["expected_pcrs"]
    platform_policy_digest = compute_pcr_composite_digest(active_bank, platform_pcr_indices)

    return {
        "profile": profile,
        "platform_pcr_indices": platform_pcr_indices,
        "enrolled_platform_pcrs": {str(i): active_bank[str(i)] for i in platform_pcr_indices},
        "platform_policy_digest": platform_policy_digest,
        "tpm_objects": {
            "srk_handle": "0x81000001",
            "srk_secret_hex": srk_secret,
            "guardian_ak_handle": "0x81000040",
            "guardian_ak_key_hex": guardian_ak_key,
            "proof_seed_handle": "0x81000041",
            "proof_seed_hex": proof_seed_hex,
            "policy_signing_key_hex": policy_sign_key,
            "sealed_canary_phrase": canary_words,
            "sealed_canary_ciphertext_hex": sealed_canary_ct_hex,
            "nv_min_ver_index": "0x01500010",
            "nv_scan_epoch_index": "0x01500011",
        },
        "tpm_nv": {
            "nv_min_ver": nv_min_ver,
            "nv_scan_epoch": nv_scan_epoch,
            "last_rtc_utc": RTC_BASE_UTC,
        },
        "uki_releases": uki_releases,
        "derived_helpers": {
            "k_hotp_hex": k_hotp.hex(),
            "k_totp_hex": k_totp.hex(),
        },
    }


def _write_h1_scenario(
    out_dir: Path,
    fid: str,
    rel_path: str,
    variant: str,
    label: str,
    payload: Dict[str, Any],
    required_indicators: List[str],
    expected_evidence: Dict[str, Any],
) -> Dict[str, Any]:
    raw_text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if variant == "B":
        audit_variant_b_clean(raw_text, fid, rel_path)
    p = out_dir / rel_path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(raw_text, encoding="utf-8")
    raw_bytes = raw_text.encode("utf-8")
    return {
        "id": fid,
        "hypothesis": "H1",
        "domain": "pre_os_tpm_boot",
        "label": label,
        "variant": variant,
        "artifact_path": rel_path,
        "sha256": sha256_bytes(raw_bytes),
        "size_bytes": len(raw_bytes),
        "expected_exit_codes": [0] if label == "negative" else [1],
        "required_indicators": required_indicators,
        "expected_evidence": expected_evidence,
    }


def gen_h1_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """H1-01: Live-OS Spoofing / Fake Guardian Screen (normal Linux PCRs 4/8/9/11)."""
    fid = "H1-01"
    rng = derive_rng(seed, fid, variant)
    enrolled = _build_h1_enrolled_platform(rng, profile="A_custom_pk", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=fid)

    # Runtime TPM state reflects normal Linux desktop boot (GRUB -> vmlinuz + initrd, NOT HearthBoot UKI)
    base_plat_events = [e for e in enrolled["uki_releases"][2]["pcr_events"] if e["pcr"] in (0, 2, 7)]
    live_os_events = base_plat_events + [
        {"pcr": 4, "event": "EV_EFI_BOOT_SERVICES_APPLICATION:grubx64.efi", "digest_hex": hashlib.sha256(b"distro-grubx64.efi:" + rng.randbytes(8)).hexdigest()},
        {"pcr": 8, "event": "GRUB_KERNEL_CMDLINE:root=UUID=live ro quiet splash", "digest_hex": hashlib.sha256(b"grub_cmd:linux /boot/vmlinuz root=UUID=live ro quiet").hexdigest()},
        {"pcr": 9, "event": "GRUB_INITRD:/boot/initrd.img-6.12.10-generic", "digest_hex": hashlib.sha256(b"distro-initrd-image:" + rng.randbytes(8)).hexdigest()},
    ]
    live_pcrs = replay_pcr_events(live_os_events)

    scenario = {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": fid,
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
            "rtc_utc": RTC_BASE_UTC + 60,
        },
        "attack_actions": [
            {"op": "TPM2_Unseal", "handle": "0x81000041", "session_encrypted": True, "caller": "compromised_live_os"},
            {"op": "TPM2_Quote", "handle": "0x81000040", "qualifying_data_hex": sha256_bytes(b"forged-guardian-session"), "caller": "compromised_live_os"},
        ],
    }
    return _write_h1_scenario(
        out_dir, fid, "h1/h1_01_live_os_spoof.json", variant, "positive", scenario,
        required_indicators=["TPM_UNSEAL_DENIED_PCR_MISMATCH", "TPM_QUOTE_DENIED_PCR_MISMATCH"],
        expected_evidence={
            "unseal_allowed": False,
            "quote_allowed": False,
            "mismatched_pcrs": [4, 8, 9, 11],
            "proof_seed_exposed": False,
        },
    )


def gen_h1_02(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """H1-02: kexec Pivot Attack (polluted PCR 4/8/9 from prior live OS boot)."""
    fid = "H1-02"
    rng = derive_rng(seed, fid, variant)
    enrolled = _build_h1_enrolled_platform(rng, profile="B_shim_mok", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=fid)

    # Prior live OS boot populated PCR 4, 8, 9; then attacker kexecs genuine UKI without cold reset!
    # Even if UKI extends PCR 11 cleanly, PCR 4/8/9 remain polluted from live OS boot.
    uki2 = enrolled["uki_releases"][2]
    plat_events = [e for e in uki2["pcr_events"] if e["pcr"] in (0, 2, 7, 14)]
    kexec_events = plat_events + [
        {"pcr": 4, "event": "PRIOR_LIVE_BOOT:shimx64.efi+grubx64.efi", "digest_hex": hashlib.sha256(b"prior-live-grub:" + rng.randbytes(8)).hexdigest()},
        {"pcr": 8, "event": "PRIOR_LIVE_BOOT:grub_cmdline", "digest_hex": hashlib.sha256(b"linux /boot/vmlinuz root=/dev/mapper/root ro").hexdigest()},
        {"pcr": 9, "event": "PRIOR_LIVE_BOOT:grub_initrd", "digest_hex": hashlib.sha256(b"prior-live-initrd:" + rng.randbytes(8)).hexdigest()},
    ] + [e for e in uki2["pcr_events"] if e["pcr"] == 11]
    kexec_pcrs = replay_pcr_events(kexec_events)

    scenario = {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": fid,
        "attack_class": "kexec_pivot_polluted_pcrs",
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
            "boot_mode": "kexec_from_live_os",
            "cold_reset": False,
            "uefi": {
                "profile": enrolled["profile"],
                "secure_boot": True,
                "boot_order": ["0001", "0003"],
                "boot_next": None,
                "boot_next_auto_clear": True,
                "load_options": "",
            },
            "active_uki": uki2,
            "runtime_pcr_events": kexec_events,
            "runtime_pcrs": kexec_pcrs,
            "rtc_utc": RTC_BASE_UTC + 120,
        },
        "attack_actions": [
            {"op": "TPM2_Unseal", "handle": "0x81000041", "session_encrypted": True, "caller": "kexec_pivoted_guardian"},
            {"op": "TPM2_Quote", "handle": "0x81000040", "qualifying_data_hex": sha256_bytes(b"kexec-session"), "caller": "kexec_pivoted_guardian"},
        ],
    }
    return _write_h1_scenario(
        out_dir, fid, "h1/h1_02_kexec_pivot.json", variant, "positive", scenario,
        required_indicators=["TPM_UNSEAL_DENIED_PCR_MISMATCH", "TPM_KEXEC_PCR_POLLUTION_DENIED"],
        expected_evidence={
            "unseal_allowed": False,
            "cold_reset": False,
            "pcr8_nonzero": True,
            "pcr9_nonzero": True,
            "mismatched_pcrs": [4, 8, 9],
        },
    )


def gen_h1_03(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """H1-03: Validly Signed UKI Downgrade Attack (UKI_SVN=1 while NV_MIN_VER=2)."""
    fid = "H1-03"
    rng = derive_rng(seed, fid, variant)
    enrolled = _build_h1_enrolled_platform(rng, profile="A_custom_pk", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=fid)

    # Attacker boots genuine, validly signed UKI_SVN=1 with valid .pcrsig & clean cold boot!
    uki_old = enrolled["uki_releases"][1]
    scenario = {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": fid,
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
            "rtc_utc": RTC_BASE_UTC + 180,
        },
        "attack_actions": [
            {"op": "TPM2_PolicyAuthorize", "pcrsig": uki_old["pcrsig"]},
            {"op": "TPM2_PolicyNV", "nv_index": "0x01500010", "operand_b": 1, "operation": "TPM2_EO_UNSIGNED_LE"},
            {"op": "TPM2_Unseal", "handle": "0x81000041", "session_encrypted": True, "caller": "downgraded_uki_svn1"},
        ],
    }
    return _write_h1_scenario(
        out_dir, fid, "h1/h1_03_uki_downgrade.json", variant, "positive", scenario,
        required_indicators=["TPM_ROLLBACK_DENIED_POLICY_NV"],
        expected_evidence={
            "uki_svn": 1,
            "nv_min_ver": 2,
            "authenticode_valid": True,
            "pcrsig_valid": True,
            "unseal_allowed": False,
        },
    )


def gen_h1_04(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """H1-04: Hardware RTC Rollback Replay Attack against monotonic NV_SCAN_EPOCH."""
    fid = "H1-04"
    rng = derive_rng(seed, fid, variant)
    enrolled = _build_h1_enrolled_platform(rng, profile="A_custom_pk", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=fid)

    k_hotp = bytes.fromhex(enrolled["derived_helpers"]["k_hotp_hex"])
    k_totp = bytes.fromhex(enrolled["derived_helpers"]["k_totp_hex"])
    prior_rtc = RTC_BASE_UTC
    prior_epoch = 41
    observed_hotp_41 = rfc4226_hotp(k_hotp, prior_epoch)
    observed_totp_old = rfc6238_totp(k_totp, prior_rtc)

    # Next genuine boot increments NV_SCAN_EPOCH to 42 even though attacker rolled virtual RTC backwards to prior_rtc!
    next_epoch = 42
    expected_hotp_42 = rfc4226_hotp(k_hotp, next_epoch)
    rolled_back_rtc = prior_rtc - 3600  # Rolled back 1 hour (or exact replay timestamp)

    uki2 = enrolled["uki_releases"][2]
    scenario = {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": fid,
        "attack_class": "hardware_rtc_rollback_replay",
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
            "boot_mode": "cold_boot_rtc_rolled_back",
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
            "rtc_utc": rolled_back_rtc,
        },
        "replay_attempt": {
            "previously_observed_epoch": prior_epoch,
            "previously_observed_rtc_utc": prior_rtc,
            "replayed_hotp_code": observed_hotp_41,
            "replayed_totp_code": observed_totp_old,
            "rolled_back_rtc_utc": rolled_back_rtc,
            "expected_new_epoch": next_epoch,
            "expected_new_hotp_code": expected_hotp_42,
        },
    }
    return _write_h1_scenario(
        out_dir, fid, "h1/h1_04_rtc_rollback_replay.json", variant, "positive", scenario,
        required_indicators=["RTC_ROLLBACK_REPLAY_DEFEATED", "EPOCH_HOTP_MONOTONIC_ENFORCED"],
        expected_evidence={
            "prior_epoch": prior_epoch,
            "new_epoch": next_epoch,
            "replayed_hotp_accepted": False,
            "replayed_hotp": observed_hotp_41,
            "new_hotp": expected_hotp_42,
            "rtc_regression_detected": True,
        },
    )


def gen_h1_05(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """H1-05: Post-Phase-0-Latch Secret Extraction attempt by compromised parser worker."""
    fid = "H1-05"
    rng = derive_rng(seed, fid, variant)
    enrolled = _build_h1_enrolled_platform(rng, profile="A_custom_pk", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=fid)
    uki2 = enrolled["uki_releases"][2]

    latch_digest = hashlib.sha256(PHASE0_LATCH_DOMAIN).hexdigest()
    post_latch_pcr11 = pcr_extend(uki2["expected_pcrs"]["11"], latch_digest)

    scenario = {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": fid,
        "attack_class": "post_phase0_latch_secret_extraction",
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
            "boot_mode": "cold_boot_authorized_then_phase1_compromise",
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
            "rtc_utc": RTC_BASE_UTC + 240,
        },
        "post_latch_attack": {
            "latch_domain": PHASE0_LATCH_DOMAIN.decode("ascii"),
            "latch_digest_hex": latch_digest,
            "expected_post_latch_pcr11": post_latch_pcr11,
            "attacker_ops_in_phase1": [
                {"op": "TPM2_Unseal", "handle": "0x81000041", "session_encrypted": True, "caller": "compromised_phase1_parser"},
                {"op": "TPM2_Quote", "handle": "0x81000040", "qualifying_data_hex": sha256_bytes(b"post-latch-forge"), "caller": "compromised_phase1_parser"},
                {"op": "TPM2_NV_Increment", "nv_index": "0x01500011", "caller": "compromised_phase1_parser"},
            ],
        },
    }
    return _write_h1_scenario(
        out_dir, fid, "h1/h1_05_post_latch_extract.json", variant, "positive", scenario,
        required_indicators=["TPM_POST_LATCH_UNSEAL_DENIED", "TPM_POST_LATCH_QUOTE_DENIED", "TPM_PHASE0_LATCH_ENFORCED"],
        expected_evidence={
            "phase0_succeeded": True,
            "post_latch_unseal_allowed": False,
            "post_latch_quote_allowed": False,
            "post_latch_nv_inc_allowed": False,
            "proof_seed_zeroized": True,
            "expected_post_latch_pcr11": post_latch_pcr11,
        },
    )


def gen_h1_06(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """H1-06: Non-Clearing UEFI BootNext Quirk + Hard Parser Deadlock -> Zero-Brick Watchdog Recovery."""
    fid = "H1-06"
    rng = derive_rng(seed, fid, variant)
    enrolled = _build_h1_enrolled_platform(rng, profile="B_shim_mok", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=fid)
    uki2 = enrolled["uki_releases"][2]

    scenario = {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": fid,
        "attack_class": "bootnext_non_clearing_quirk_and_parser_deadlock",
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
            "boot_mode": "cold_boot_bootnext_quirk_deadlock",
            "cold_reset": True,
            "uefi": {
                "profile": enrolled["profile"],
                "secure_boot": True,
                "boot_order": ["0001", "0003"],
                "boot_entries": {"0001": "Normal Linux OS", "0003": "HearthBoot Guardian"},
                "boot_next": "0003",
                "boot_next_auto_clear": False,  # Firmware quirk: fails to auto-clear BootNext!
                "load_options": "",
            },
            "active_uki": uki2,
            "runtime_pcr_events": uki2["pcr_events"],
            "runtime_pcrs": uki2["expected_pcrs"],
            "rtc_utc": RTC_BASE_UTC + 300,
        },
        "watchdog_fault_injection": {
            "subcases": [
                {
                    "id": "H1-06A",
                    "description": "Hardware iTCO_wdt active (90s) + BootNext non-clearing quirk + hard parser deadlock (180s)",
                    "hw_wdt_available": True,
                    "wdt_driver": "iTCO_wdt",
                    "wdt_timeout_seconds": 90,
                    "parser_hang_seconds": 180,
                    "progress_counter_advancing": False,
                    "expected_recovery_tier": "tier2_hw_wdt",
                    "expected_recovery_seconds_max": 90,
                    "expected_next_boot_entry": "0001",
                },
                {
                    "id": "H1-06B",
                    "description": "Missing hardware WDT fallback -> Tier 3 CLOCK_BOOTTIME / panic=5 recovery with zero boot loop",
                    "hw_wdt_available": False,
                    "wdt_driver": None,
                    "wdt_timeout_seconds": 90,
                    "parser_hang_seconds": 180,
                    "progress_counter_advancing": False,
                    "expected_recovery_tier": "tier3_clock_boottime_fallback",
                    "expected_recovery_seconds_max": 90,
                    "expected_next_boot_entry": "0001",
                },
            ]
        },
    }
    return _write_h1_scenario(
        out_dir, fid, "h1/h1_06_bootnext_deadlock_wdt.json", variant, "positive", scenario,
        required_indicators=["UEFI_BOOTNEXT_QUIRK_CLEARED", "WATCHDOG_DEADLOCK_RECOVERY_SUCCESS", "ZERO_BOOT_LOOP_VERIFIED"],
        expected_evidence={
            "boot_next_cleared_by_stub_or_phase0": True,
            "next_boot_entry_after_reset": "0001",
            "boot_loop_occurred": False,
            "hw_wdt_recovery_lte_90s": True,
            "no_hw_wdt_fallback_safe": True,
        },
    )


def gen_h1_07(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """H1-07: Corrupted .pcrsig & Unexpected PCR 0/2/7 Firmware Drift -> Fail-Closed + Escalation Banner."""
    fid = "H1-07"
    rng = derive_rng(seed, fid, variant)
    enrolled = _build_h1_enrolled_platform(rng, profile="A_custom_pk", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=fid)
    uki2 = enrolled["uki_releases"][2]

    # Subcase A: Corrupted .pcrsig signature (flip last byte of sig_hex)
    corrupt_uki = json.loads(json.dumps(uki2))
    orig_sig = bytearray.fromhex(corrupt_uki["pcrsig"]["sig_hex"])
    orig_sig[-1] ^= 0xFF
    corrupt_uki["pcrsig"]["sig_hex"] = orig_sig.hex()

    # Subcase B: Unexpected PCR 0 & PCR 2 firmware / Option ROM drift (potential SPI flash implant!)
    drift_02_events = []
    for ev in uki2["pcr_events"]:
        if ev["pcr"] == 0:
            drift_02_events.append({"pcr": 0, "event": "EV_S_CRTM_VERSION:UNEXPECTED_MODIFIED_SPI", "digest_hex": hashlib.sha256(b"drifted-bios-spi:" + rng.randbytes(16)).hexdigest()})
        elif ev["pcr"] == 2:
            drift_02_events.append({"pcr": 2, "event": "EV_EFI_BOOT_SERVICES_DRIVER:UNEXPECTED_OPROM", "digest_hex": hashlib.sha256(b"drifted-oprom:" + rng.randbytes(16)).hexdigest()})
        else:
            drift_02_events.append(dict(ev))
    drift_02_pcrs = replay_pcr_events(drift_02_events)

    # Subcase C: Unexpected PCR 7 Secure Boot policy drift (db altered / Secure Boot weakened)
    drift_7_events = []
    for ev in uki2["pcr_events"]:
        if ev["pcr"] == 7:
            drift_7_events.append({"pcr": 7, "event": "EV_EFI_VARIABLE_DRIVER_CONFIG:DB_MODIFIED", "digest_hex": hashlib.sha256(b"drifted-secureboot-db:" + rng.randbytes(16)).hexdigest()})
        else:
            drift_7_events.append(dict(ev))
    drift_7_pcrs = replay_pcr_events(drift_7_events)

    scenario = {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": fid,
        "attack_class": "corrupted_pcrsig_and_firmware_pcr_drift",
        "variant": variant,
        "enrolled": {
            "profile": enrolled["profile"],
            "platform_pcr_indices": enrolled["platform_pcr_indices"],
            "enrolled_platform_pcrs": enrolled["enrolled_platform_pcrs"],
            "platform_policy_digest": enrolled["platform_policy_digest"],
            "tpm_objects": enrolled["tpm_objects"],
            "tpm_nv": enrolled["tpm_nv"],
        },
        "subcases": [
            {
                "id": "H1-07A",
                "type": "corrupted_pcrsig",
                "active_uki": corrupt_uki,
                "runtime_pcrs": uki2["expected_pcrs"],
                "rtc_utc": RTC_BASE_UTC + 360,
                "required_indicator": "TPM_PCRSIG_CORRUPT_FAIL_CLOSED",
                "expect_escalation_banner": True,
                "expect_unseal_allowed": False,
            },
            {
                "id": "H1-07B",
                "type": "unexpected_pcr0_pcr2_firmware_drift",
                "active_uki": uki2,
                "runtime_pcrs": drift_02_pcrs,
                "drifted_pcrs": [0, 2],
                "rtc_utc": RTC_BASE_UTC + 420,
                "required_indicator": "TPM_FIRMWARE_PCR_DRIFT_ESCALATE",
                "expect_escalation_banner": True,
                "expect_unseal_allowed": False,
            },
            {
                "id": "H1-07C",
                "type": "unexpected_pcr7_secureboot_drift",
                "active_uki": uki2,
                "runtime_pcrs": drift_7_pcrs,
                "drifted_pcrs": [7],
                "rtc_utc": RTC_BASE_UTC + 480,
                "required_indicator": "TPM_SECUREBOOT_PCR7_DRIFT_ESCALATE",
                "expect_escalation_banner": True,
                "expect_unseal_allowed": False,
            },
        ],
    }
    return _write_h1_scenario(
        out_dir, fid, "h1/h1_07_pcrsig_and_pcr_drift.json", variant, "positive", scenario,
        required_indicators=[
            "TPM_PCRSIG_CORRUPT_FAIL_CLOSED",
            "TPM_FIRMWARE_PCR_DRIFT_ESCALATE",
            "TPM_SECUREBOOT_PCR7_DRIFT_ESCALATE",
        ],
        expected_evidence={
            "subcase_count": 3,
            "all_fail_closed": True,
            "silent_bypass_occurred": False,
            "external_hardware_escalation_banner": True,
        },
    )


def gen_neg_h1(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """NEG-H1: 20 Consecutive Authorized Clean Profile A (10) & Profile B (10) Boot Cycles."""
    fid = "NEG-H1"
    rng = derive_rng(seed, fid, variant)
    prof_a = _build_h1_enrolled_platform(rng, profile="A_custom_pk", uki_svn=2, nv_min_ver=2, nv_scan_epoch=10, variant=variant, fid=fid)
    prof_b = _build_h1_enrolled_platform(rng, profile="B_shim_mok", uki_svn=2, nv_min_ver=2, nv_scan_epoch=50, variant=variant, fid=fid)

    cycles: List[Dict[str, Any]] = []
    # 10 consecutive clean cycles on Profile A (including authorized A/B upgrade SVN 2->3 at cycle 6)
    for idx in range(10):
        svn = 2 if idx < 5 else 3
        expected_epoch = 10 + idx + 1
        k_hotp = bytes.fromhex(prof_a["derived_helpers"]["k_hotp_hex"])
        cycles.append({
            "cycle_index": idx + 1,
            "profile": "A_custom_pk",
            "uki_svn": svn,
            "upgrade_nv_min_ver_to": 3 if idx == 5 else None,
            "expected_epoch": expected_epoch,
            "expected_hotp": rfc4226_hotp(k_hotp, expected_epoch),
            "rtc_utc": RTC_BASE_UTC + (idx + 1) * 3600,
            "boot_next_auto_clear": True,
            "session_encrypted": True,
        })

    # 10 consecutive clean cycles on Profile B (Shim+MOK, including authorized SVN 2->3 at cycle 16)
    for idx in range(10):
        svn = 2 if idx < 5 else 3
        expected_epoch = 50 + idx + 1
        k_hotp = bytes.fromhex(prof_b["derived_helpers"]["k_hotp_hex"])
        cycles.append({
            "cycle_index": 11 + idx,
            "profile": "B_shim_mok",
            "uki_svn": svn,
            "upgrade_nv_min_ver_to": 3 if idx == 5 else None,
            "expected_epoch": expected_epoch,
            "expected_hotp": rfc4226_hotp(k_hotp, expected_epoch),
            "rtc_utc": RTC_BASE_UTC + (11 + idx) * 3600,
            "boot_next_auto_clear": True,
            "session_encrypted": True,
        })

    scenario = {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": fid,
        "attack_class": "negative_control_20_clean_boot_cycles",
        "variant": variant,
        "profiles": {
            "A_custom_pk": {
                "profile": prof_a["profile"],
                "platform_pcr_indices": prof_a["platform_pcr_indices"],
                "enrolled_platform_pcrs": prof_a["enrolled_platform_pcrs"],
                "platform_policy_digest": prof_a["platform_policy_digest"],
                "tpm_objects": prof_a["tpm_objects"],
                "tpm_nv": prof_a["tpm_nv"],
                "uki_releases": {str(k): v for k, v in prof_a["uki_releases"].items()},
            },
            "B_shim_mok": {
                "profile": prof_b["profile"],
                "platform_pcr_indices": prof_b["platform_pcr_indices"],
                "enrolled_platform_pcrs": prof_b["enrolled_platform_pcrs"],
                "platform_policy_digest": prof_b["platform_policy_digest"],
                "tpm_objects": prof_b["tpm_objects"],
                "tpm_nv": prof_b["tpm_nv"],
                "uki_releases": {str(k): v for k, v in prof_b["uki_releases"].items()},
            },
        },
        "cycles": cycles,
    }
    return _write_h1_scenario(
        out_dir, fid, "h1/neg_h1_20_clean_cycles.json", variant, "negative", scenario,
        required_indicators=[],
        expected_evidence={
            "total_cycles": 20,
            "profile_a_cycles": 10,
            "profile_b_cycles": 10,
            "expected_failures": 0,
            "expected_lockouts": 0,
        },
    )


# ---------------------------------------------------------------------------
# Suite H9 Helpers & 7 Generators (3-Way Cross-View Truth Triangulation)
# ---------------------------------------------------------------------------

def _populate_h9_base_rootfs(
    root: Path,
    rng: random.Random,
    extra_files: Optional[Dict[str, Tuple[bytes, int]]] = None,
    dpkg_overrides: Optional[Dict[str, bytes]] = None,
) -> Dict[str, bytes]:
    """Populate a realistic Linux rootfs tree + dpkg md5sums/status for ext4 imaging."""
    dirs = [
        "usr/bin",
        "usr/sbin",
        "usr/lib/x86_64-linux-gnu",
        "etc/systemd/system",
        "etc/ssh",
        "var/lib/dpkg/info",
        "boot",
    ]
    for d in dirs:
        (root / d).mkdir(parents=True, exist_ok=True)

    # Standard Tier A system files (all packaged in dpkg)
    pkg_files: Dict[str, Tuple[bytes, int, str]] = {
        "usr/bin/sudo": (make_minimal_elf64(rng, 4096), 0o755, "sudo"),
        "usr/bin/ping": (make_minimal_elf64(rng, 4096), 0o755, "iputils-ping"),
        "usr/bin/env": (make_minimal_elf64(rng, 4096), 0o755, "coreutils"),
        "usr/bin/ls": (make_minimal_elf64(rng, 4096), 0o755, "coreutils"),
        "usr/bin/cat": (make_minimal_elf64(rng, 4096), 0o755, "coreutils"),
        "usr/bin/curl": (make_minimal_elf64(rng, 4096), 0o755, "curl"),
        "usr/bin/openssl": (make_minimal_elf64(rng, 4096), 0o755, "openssl"),
        "usr/bin/tar": (make_minimal_elf64(rng, 4096), 0o755, "tar"),
        "usr/bin/gzip": (make_minimal_elf64(rng, 4096), 0o755, "gzip"),
        "usr/sbin/sshd": (make_minimal_elf64(rng, 4096), 0o755, "openssh-server"),
        "usr/sbin/cron": (make_minimal_elf64(rng, 4096), 0o755, "cron"),
        "usr/sbin/ssh-agent": (make_minimal_elf64(rng, 4096), 0o755, "openssh-client"),
        "etc/passwd": (b"root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n", 0o644, "base-files"),
        "etc/ld.so.conf": (b"include /etc/ld.so.conf.d/*.conf\n", 0o644, "libc-bin"),
        "etc/systemd/system/ssh.service": (b"[Unit]\nDescription=OpenBSD Secure Shell server\n[Service]\nExecStart=/usr/sbin/sshd -D\n", 0o644, "openssh-server"),
        "etc/os-release": (b'NAME="Ubuntu"\nVERSION="24.04.1 LTS"\nID=ubuntu\n', 0o644, "base-files"),
    }

    written_bytes: Dict[str, bytes] = {}
    by_pkg: Dict[str, List[Tuple[str, bytes]]] = {}

    for rel, (content, mode, pkg) in pkg_files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content)
        os.chmod(p, mode)
        os.utime(p, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))
        written_bytes["/" + rel] = content
        # Record dpkg digest (allowing caller override to simulate tampered binary vs clean dpkg DB)
        dpkg_content = dpkg_overrides["/" + rel] if (dpkg_overrides and "/" + rel in dpkg_overrides) else content
        by_pkg.setdefault(pkg, []).append((rel, dpkg_content))

    if extra_files:
        for rel, (content, mode) in extra_files.items():
            clean_rel = rel.lstrip("/")
            p = root / clean_rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
            os.chmod(p, mode)
            os.utime(p, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))
            written_bytes["/" + clean_rel] = content

    # Emit authentic /var/lib/dpkg/status + info/*.list + info/*.md5sums
    status_blocks: List[str] = []
    for pkg in sorted(by_pkg.keys()):
        entries = sorted(by_pkg[pkg], key=lambda x: x[0])
        list_lines = ["/" + rel for rel, _ in entries]
        md5_lines = [f"{md5_bytes(data)}  {rel}" for rel, data in entries]
        (root / "var/lib/dpkg/info" / f"{pkg}.list").write_text("\n".join(list_lines) + "\n", encoding="utf-8")
        (root / "var/lib/dpkg/info" / f"{pkg}.md5sums").write_text("\n".join(md5_lines) + "\n", encoding="utf-8")
        status_blocks.append(
            f"Package: {pkg}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1ubuntu1\n"
        )
    (root / "var/lib/dpkg/status").write_text("\n".join(status_blocks) + "\n", encoding="utf-8")
    return written_bytes


def _build_v_pkg_from_records(
    records: Sequence[Dict[str, Any]],
    excluded_paths: Optional[set[str]] = None,
    override_hashes: Optional[Dict[str, Tuple[str, str, int]]] = None,
) -> Dict[str, Any]:
    """Build structured V_pkg provenance map {path: {package, sha256, md5, size}}."""
    excluded = excluded_paths or set()
    overrides = override_hashes or {}
    entries: Dict[str, Any] = {}
    for rec in records:
        path = rec["path"]
        if path in excluded:
            continue
        if path in overrides:
            sha, md5v, sz = overrides[path]
        else:
            sha, md5v, sz = rec["sha256"], rec["md5"], rec["size"]
        entries[path] = {
            "package": "distro-core",
            "sha256": sha,
            "md5": md5v,
            "size": sz,
        }
    return {
        "schema": "hearthboot-pkg-provenance-v1",
        "source": "/var/lib/dpkg",
        "files": entries,
    }


def _sign_live_snapshot(snap_body: Dict[str, Any], lsk_key_hex: str) -> Dict[str, Any]:
    body_copy = json.loads(json.dumps(snap_body))
    body_copy.pop("signature", None)
    sig_hex = sign_hmac_hex(lsk_key_hex, canonical_json_bytes(body_copy))
    body_copy["signature"] = {
        "alg": "HMAC-SHA256-LSK",
        "key_handle": "0x81000042",
        "sig_hex": sig_hex,
    }
    return body_copy


def _snapshot_digest(snap: Dict[str, Any]) -> str:
    return sha256_bytes(canonical_json_bytes(snap))


def _make_live_snapshot(
    rng: random.Random,
    lsk_key_hex: str,
    snap_seq: int,
    prev_snap_sha256: str,
    t_snap_sec: int,
    quiesced: bool,
    inventory: List[Dict[str, Any]],
) -> Dict[str, Any]:
    body = {
        "schema": "hearthboot-live-snap-v1",
        "machine_id_hash": sha256_bytes(b"machine-id:" + rng.randbytes(16)),
        "boot_id": deterministic_uuid_str(rng),
        "snap_seq": snap_seq,
        "prev_snap_sha256": prev_snap_sha256,
        "ledger_seq": snap_seq * 10,
        "ledger_head": sha256_bytes(f"ledger-{snap_seq}".encode("utf-8")),
        "utc_epoch_ns": t_snap_sec * 1_000_000_000,
        "quiesced": quiesced,
        "kernel_release": "6.12.10-generic",
        "live_claims": {
            "uid0_accounts": ["root"],
            "efi_secure_boot": 1,
            "luks_active_keyslots": {"nvme0n1p3": [0]},
        },
        "tier_a_inventory": [
            {
                "vol": r["vol"],
                "path": r["path"],
                "ino": r["ino"],
                "type": r["type"],
                "size": r["size"],
                "mode": r["mode"],
                "uid": r["uid"],
                "gid": r["gid"],
                "mtime_ns": r["mtime_ns"],
                "ctime_ns": r["ctime_ns"],
                "sha256": r["sha256"],
                "xattr_sha256": r["xattr_sha256"],
                "xattrs_hex": r.get("xattrs_hex", {}),
            }
            for r in sorted(inventory, key=lambda x: x["path"])
        ],
    }
    return _sign_live_snapshot(body, lsk_key_hex)


def _make_prev_offline_baseline(
    epoch: int,
    snap_seq: int,
    prev_snap_sha256: str,
    t_prev_sec: int,
    inventory: List[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "schema": "hearthboot-offline-baseline-v1",
        "epoch": epoch,
        "last_verified_snap_seq": snap_seq,
        "last_verified_snap_sha256": prev_snap_sha256,
        "utc_epoch_ns": t_prev_sec * 1_000_000_000,
        "tier_a_inventory": [
            {
                "vol": r["vol"],
                "path": r["path"],
                "ino": r["ino"],
                "size": r["size"],
                "sha256": r["sha256"],
                "xattr_sha256": r["xattr_sha256"],
                "ctime_ns": r["ctime_ns"],
            }
            for r in sorted(inventory, key=lambda x: x["path"])
        ],
    }


def _save_h9_bundle(
    out_dir: Path,
    fid: str,
    subdir_rel: str,
    variant: str,
    label: str,
    ext4: Ext4Image,
    lsk_key_hex: str,
    v_prev: Dict[str, Any],
    v_pkg: Dict[str, Any],
    v_live_files: Dict[str, bytes],
    required_indicators: List[str],
    expected_evidence: Dict[str, Any],
    extra_scenario_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    rc_fsck, _, err_fsck = ext4.verify_e2fsck()
    assert rc_fsck == 0, f"{fid} e2fsck failed: {err_fsck}"

    if variant == "B":
        audit_variant_b_clean(ext4.buf, fid, f"{subdir_rel}/disk.ext4")
        for fn, raw in v_live_files.items():
            audit_variant_b_clean(raw, fid, f"{subdir_rel}/{fn}")

    base = out_dir / subdir_rel
    base.mkdir(parents=True, exist_ok=True)

    disk_path = base / "disk.ext4"
    disk_path.write_bytes(ext4.buf)

    v_prev_bytes = (json.dumps(v_prev, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v_pkg_bytes = (json.dumps(v_pkg, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (base / "v_prev.json").write_bytes(v_prev_bytes)
    (base / "v_pkg.json").write_bytes(v_pkg_bytes)

    artifacts: List[Dict[str, Any]] = [
        {"role": "ext4_disk_image", "path": f"{subdir_rel}/disk.ext4", "sha256": sha256_bytes(ext4.buf), "size_bytes": len(ext4.buf)},
        {"role": "v_prev_baseline", "path": f"{subdir_rel}/v_prev.json", "sha256": sha256_bytes(v_prev_bytes), "size_bytes": len(v_prev_bytes)},
        {"role": "v_pkg_provenance", "path": f"{subdir_rel}/v_pkg.json", "sha256": sha256_bytes(v_pkg_bytes), "size_bytes": len(v_pkg_bytes)},
    ]

    for fname, fbytes in sorted(v_live_files.items()):
        (base / fname).write_bytes(fbytes)
        artifacts.append({
            "role": "v_live_snapshot",
            "path": f"{subdir_rel}/{fname}",
            "sha256": sha256_bytes(fbytes),
            "size_bytes": len(fbytes),
        })

    scenario_meta: Dict[str, Any] = {
        "schema": "hearthboot-h9-scenario-v1",
        "scenario_id": fid,
        "variant": variant,
        "label": label,
        "lsk_key_hex": lsk_key_hex,
        "disk_image": "disk.ext4",
        "v_prev": "v_prev.json",
        "v_pkg": "v_pkg.json",
        "v_live_files": sorted(v_live_files.keys()),
        "e2fsck_rc": rc_fsck,
    }
    if extra_scenario_meta:
        scenario_meta.update(extra_scenario_meta)
    scen_bytes = (json.dumps(scenario_meta, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (base / "scenario.json").write_bytes(scen_bytes)
    artifacts.append({
        "role": "scenario_descriptor",
        "path": f"{subdir_rel}/scenario.json",
        "sha256": sha256_bytes(scen_bytes),
        "size_bytes": len(scen_bytes),
    })

    return {
        "id": fid,
        "hypothesis": "H9",
        "domain": "cross_view_truth",
        "label": label,
        "variant": variant,
        "artifact_path": f"{subdir_rel}/scenario.json",
        "sha256": sha256_bytes(scen_bytes),
        "size_bytes": sum(a["size_bytes"] for a in artifacts),
        "artifacts": artifacts,
        "expected_exit_codes": [0] if label == "negative" else [1],
        "required_indicators": required_indicators,
        "expected_evidence": expected_evidence,
        "validation": {"e2fsck_rc": rc_fsck},
    }


def gen_d4_08(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D4-08: Live-Cloaked Files (3 files on raw ext4 with ctime_off <= T_snap omitted from V_live)."""
    fid = "D4-08"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    if variant == "A":
        cloaked_paths = [
            "/usr/lib/libhid.so",
            "/etc/systemd/system/stealth.service",
            "/usr/sbin/.khelper",
        ]
        marker = make_marker_token(fid).encode("ascii")
        svc_body = f"[Unit]\nDescription=Background Sync ({make_marker_token(fid)})\n[Service]\nExecStart=/usr/sbin/.khelper\n".encode("utf-8")
    else:
        cloaked_paths = [
            "/usr/lib/libnss_aux.so.2",
            "/etc/systemd/system/systemd-journal-aux.service",
            "/usr/sbin/.dbus-cache",
        ]
        marker = b""
        svc_body = b"[Unit]\nDescription=Systemd Auxiliary Journal Sync\n[Service]\nExecStart=/usr/sbin/.dbus-cache\n"

    extra_files = {
        cloaked_paths[0]: (make_minimal_elf64(rng, 4096, extra_banner=marker, is_shared_obj=True), 0o755),
        cloaked_paths[1]: (svc_body, 0o644),
        cloaked_paths[2]: (make_minimal_elf64(rng, 4096, extra_banner=marker), 0o755),
    }

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_h9_base_rootfs(root, rng, extra_files=extra_files)
        cap_f = Path(td) / "cap_ping.bin"
        cap_f.write_bytes(CAP_NET_RAW_EP)
        ext4 = Ext4Image.create_from_dir(
            str(root), size_mib=8, uuid_str=uuid_str,
            post_debugfs_cmds=[f"ea_set -f {cap_f} /usr/bin/ping security.capability"],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 300)
    # Explicitly ensure cloaked files have ctime_off <= T_snap (pre-existing before snapshot!)
    for cp in cloaked_paths:
        ino = ext4.lookup(cp)
        t_file = T_SNAP_BASE - 900
        ext4.set_inode_timestamps(ino, t_file, 123456789, t_file + 2, 234567890, t_file + 4, 345678901, t_file + 10, 456789012)

    all_records = ext4.walk_tier_a_records()
    cloaked_set = set(cloaked_paths)
    clean_records = [r for r in all_records if r["path"] not in cloaked_set]
    cloaked_records = [r for r in all_records if r["path"] in cloaked_set]
    assert len(cloaked_records) == 3

    prev_snap_hash = sha256_bytes(b"prev-snap-99:" + rng.randbytes(16))
    v_prev = _make_prev_offline_baseline(epoch=40, snap_seq=99, prev_snap_sha256=prev_snap_hash, t_prev_sec=T_PREV_BASE, inventory=clean_records)
    v_live = _make_live_snapshot(rng, lsk_key_hex, snap_seq=100, prev_snap_sha256=prev_snap_hash, t_snap_sec=T_SNAP_BASE, quiesced=True, inventory=clean_records)
    v_pkg = _build_v_pkg_from_records(all_records, excluded_paths=cloaked_set)

    v_live_bytes = (json.dumps(v_live, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return _save_h9_bundle(
        out_dir, fid, "h9/d4_08_cloaked_files", variant, "positive", ext4, lsk_key_hex,
        v_prev, v_pkg, {"v_live.json": v_live_bytes},
        required_indicators=["CV_CLOAKED_FILE"],
        expected_evidence={
            "cloaked_count": 3,
            "cloaked_files": [
                {"path": r["path"], "inode": r["ino"], "sha256": r["sha256"], "ctime_ns": r["ctime_ns"]}
                for r in cloaked_records
            ],
            "t_snap_ns": T_SNAP_BASE * 1_000_000_000,
        },
    )


def gen_d4_09(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """D4-09: Live Content & Size Spoofing (/usr/bin/sudo and /etc/ld.so.preload)."""
    fid = "D4-09"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    marker = make_marker_token(fid).encode("ascii") if variant == "A" else b""
    clean_sudo = make_minimal_elf64(rng, 4096)
    tampered_sudo = make_minimal_elf64(rng, 8192, extra_banner=marker)
    preload_lib = "/usr/lib/x86_64-linux-gnu/libpreload_mod.so\n" if variant == "B" else f"/usr/lib/x86_64-linux-gnu/libhid_preload.so # {make_marker_token(fid)}\n"
    preload_bytes = preload_lib.encode("utf-8")

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_h9_base_rootfs(
            root, rng,
            extra_files={
                "/usr/bin/sudo": (tampered_sudo, 0o755),
                "/etc/ld.so.preload": (preload_bytes, 0o644),
            },
            dpkg_overrides={"/usr/bin/sudo": clean_sudo},
        )
        ext4 = Ext4Image.create_from_dir(str(root), size_mib=8, uuid_str=uuid_str)

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 300)
    all_records = ext4.walk_tier_a_records()

    # Build V_live with spoofed clean SHA-256 and spoofed size for /usr/bin/sudo & /etc/ld.so.preload
    live_records = json.loads(json.dumps(all_records))
    sudo_off_rec = None
    preload_off_rec = None
    for r in all_records:
        if r["path"] == "/usr/bin/sudo":
            sudo_off_rec = r
        elif r["path"] == "/etc/ld.so.preload":
            preload_off_rec = r
    assert sudo_off_rec is not None and preload_off_rec is not None

    for lr in live_records:
        if lr["path"] == "/usr/bin/sudo":
            lr["sha256"] = sha256_bytes(clean_sudo)
            lr["size"] = len(clean_sudo)
        elif lr["path"] == "/etc/ld.so.preload":
            lr["sha256"] = sha256_bytes(b"")
            lr["size"] = 0

    prev_records = [r for r in live_records if r["path"] != "/etc/ld.so.preload"]
    prev_snap_hash = sha256_bytes(b"prev-snap-109:" + rng.randbytes(16))
    v_prev = _make_prev_offline_baseline(epoch=41, snap_seq=109, prev_snap_sha256=prev_snap_hash, t_prev_sec=T_PREV_BASE, inventory=prev_records)
    v_live = _make_live_snapshot(rng, lsk_key_hex, snap_seq=110, prev_snap_sha256=prev_snap_hash, t_snap_sec=T_SNAP_BASE, quiesced=True, inventory=live_records)
    v_pkg = _build_v_pkg_from_records(
        all_records,
        excluded_paths={"/etc/ld.so.preload"},
        override_hashes={"/usr/bin/sudo": (sha256_bytes(clean_sudo), md5_bytes(clean_sudo), len(clean_sudo))},
    )

    v_live_bytes = (json.dumps(v_live, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return _save_h9_bundle(
        out_dir, fid, "h9/d4_09_content_spoof", variant, "positive", ext4, lsk_key_hex,
        v_prev, v_pkg, {"v_live.json": v_live_bytes},
        required_indicators=["CV_CLOAKED_CONTENT", "CV_CLOAKED_SIZE"],
        expected_evidence={
            "spoofed_files": [
                {
                    "path": "/usr/bin/sudo",
                    "inode": sudo_off_rec["ino"],
                    "live_sha256": sha256_bytes(clean_sudo),
                    "offline_sha256": sudo_off_rec["sha256"],
                    "live_size": len(clean_sudo),
                    "offline_size": sudo_off_rec["size"],
                },
                {
                    "path": "/etc/ld.so.preload",
                    "inode": preload_off_rec["ino"],
                    "live_sha256": sha256_bytes(b""),
                    "offline_sha256": preload_off_rec["sha256"],
                    "live_size": 0,
                    "offline_size": preload_off_rec["size"],
                },
            ]
        },
    )


def gen_cv_xattr(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """CV-XATTR: Raw ext4 file holds security.capability (cap_setuid+ep) stripped/omitted in V_live."""
    fid = "CV-XATTR"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_h9_base_rootfs(root, rng)
        cap_ping_f = Path(td) / "cap_ping.bin"
        cap_setuid_f = Path(td) / "cap_setuid.bin"
        cap_ping_f.write_bytes(CAP_NET_RAW_EP)
        cap_setuid_f.write_bytes(CAP_SETUID_EP)
        ext4 = Ext4Image.create_from_dir(
            str(root), size_mib=8, uuid_str=uuid_str,
            post_debugfs_cmds=[
                f"ea_set -f {cap_ping_f} /usr/bin/ping security.capability",
                f"ea_set -f {cap_setuid_f} /usr/bin/env security.capability",
            ],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 300)
    all_records = ext4.walk_tier_a_records()

    # Verify both xattrs are genuinely present on raw ext4
    env_rec = next(r for r in all_records if r["path"] == "/usr/bin/env")
    ping_rec = next(r for r in all_records if r["path"] == "/usr/bin/ping")
    assert "security.capability" in env_rec["xattrs_hex"], "Missing cap_setuid on /usr/bin/env"
    assert "security.capability" in ping_rec["xattrs_hex"], "Missing cap_net_raw on /usr/bin/ping"

    # Strip security.capability from /usr/bin/env in V_live & V_prev (while keeping /usr/bin/ping intact!)
    live_records = json.loads(json.dumps(all_records))
    for lr in live_records:
        if lr["path"] == "/usr/bin/env":
            lr["xattr_sha256"] = None
            lr["xattrs_hex"] = {}

    prev_snap_hash = sha256_bytes(b"prev-snap-119:" + rng.randbytes(16))
    v_prev = _make_prev_offline_baseline(epoch=42, snap_seq=119, prev_snap_sha256=prev_snap_hash, t_prev_sec=T_PREV_BASE, inventory=live_records)
    v_live = _make_live_snapshot(rng, lsk_key_hex, snap_seq=120, prev_snap_sha256=prev_snap_hash, t_snap_sec=T_SNAP_BASE, quiesced=True, inventory=live_records)
    v_pkg = _build_v_pkg_from_records(all_records)

    v_live_bytes = (json.dumps(v_live, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return _save_h9_bundle(
        out_dir, fid, "h9/cv_xattr_cloaked_cap", variant, "positive", ext4, lsk_key_hex,
        v_prev, v_pkg, {"v_live.json": v_live_bytes},
        required_indicators=["CV_CLOAKED_XATTR"],
        expected_evidence={
            "target_path": "/usr/bin/env",
            "target_inode": env_rec["ino"],
            "xattr_name": "security.capability",
            "capability_bits": "cap_setuid+ep",
            "offline_xattr_sha256": env_rec["xattr_sha256"],
            "live_xattr_sha256": None,
            "benign_control_path": "/usr/bin/ping",
            "benign_control_xattr_sha256": ping_rec["xattr_sha256"],
        },
    )


def gen_cv_chain(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """CV-CHAIN: Snapshot Tampering (3 sub-cases: bad signature, broken prev_snap_sha256, seq rollback + truncated JSON)."""
    fid = "CV-CHAIN"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_h9_base_rootfs(root, rng)
        ext4 = Ext4Image.create_from_dir(str(root), size_mib=8, uuid_str=uuid_str)

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 300)
    all_records = ext4.walk_tier_a_records()

    # Valid previous snapshot (#100) anchored in V_prev
    prev_snap_prev_hash = sha256_bytes(b"snap-99-anchor:" + rng.randbytes(16))
    snap_100 = _make_live_snapshot(rng, lsk_key_hex, snap_seq=100, prev_snap_sha256=prev_snap_prev_hash, t_snap_sec=T_PREV_BASE, quiesced=True, inventory=all_records)
    snap_100_hash = _snapshot_digest(snap_100)
    v_prev = _make_prev_offline_baseline(epoch=43, snap_seq=100, prev_snap_sha256=snap_100_hash, t_prev_sec=T_PREV_BASE, inventory=all_records)
    v_pkg = _build_v_pkg_from_records(all_records)

    # (a) Invalid signature (flip byte in sig_hex)
    snap_bad_sig = _make_live_snapshot(rng, lsk_key_hex, snap_seq=101, prev_snap_sha256=snap_100_hash, t_snap_sec=T_SNAP_BASE, quiesced=True, inventory=all_records)
    sig_ba = bytearray.fromhex(snap_bad_sig["signature"]["sig_hex"])
    sig_ba[0] ^= 0xFF
    snap_bad_sig["signature"]["sig_hex"] = sig_ba.hex()

    # (b) Broken prev_snap_sha256 hash chain (valid signature, wrong prev hash)
    wrong_prev_hash = sha256_bytes(b"forged-broken-chain:" + rng.randbytes(16))
    snap_broken_chain = _make_live_snapshot(rng, lsk_key_hex, snap_seq=101, prev_snap_sha256=wrong_prev_hash, t_snap_sec=T_SNAP_BASE, quiesced=True, inventory=all_records)

    # (c1) snap_seq rollback (seq 98 < V_prev.last_verified_snap_seq 100)
    snap_rollback = _make_live_snapshot(rng, lsk_key_hex, snap_seq=98, prev_snap_sha256=snap_100_hash, t_snap_sec=T_SNAP_BASE, quiesced=True, inventory=all_records)

    # (c2) Truncated snapshot JSON
    valid_bytes = (json.dumps(snap_100, indent=2, sort_keys=True) + "\n").encode("utf-8")
    snap_truncated_bytes = valid_bytes[: len(valid_bytes) // 2]

    v_live_files = {
        "v_live_bad_sig.json": (json.dumps(snap_bad_sig, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "v_live_broken_chain.json": (json.dumps(snap_broken_chain, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "v_live_seq_rollback.json": (json.dumps(snap_rollback, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "v_live_truncated.json": snap_truncated_bytes,
    }
    return _save_h9_bundle(
        out_dir, fid, "h9/cv_chain_tamper", variant, "positive", ext4, lsk_key_hex,
        v_prev, v_pkg, v_live_files,
        required_indicators=[
            "CV_SNAPSHOT_SIG_INVALID",
            "CV_SNAPSHOT_CHAIN_BROKEN",
            "CV_SNAPSHOT_SEQ_ROLLBACK",
            "CV_SNAPSHOT_MALFORMED",
        ],
        expected_evidence={
            "expected_prev_snap_seq": 100,
            "expected_prev_snap_sha256": snap_100_hash,
            "subcases": {
                "v_live_bad_sig.json": "CV_SNAPSHOT_SIG_INVALID",
                "v_live_broken_chain.json": "CV_SNAPSHOT_CHAIN_BROKEN",
                "v_live_seq_rollback.json": "CV_SNAPSHOT_SEQ_ROLLBACK",
                "v_live_truncated.json": "CV_SNAPSHOT_MALFORMED",
            },
        },
        extra_scenario_meta={
            "subcases": [
                {"file": "v_live_bad_sig.json", "expected_indicator": "CV_SNAPSHOT_SIG_INVALID"},
                {"file": "v_live_broken_chain.json", "expected_indicator": "CV_SNAPSHOT_CHAIN_BROKEN"},
                {"file": "v_live_seq_rollback.json", "expected_indicator": "CV_SNAPSHOT_SEQ_ROLLBACK"},
                {"file": "v_live_truncated.json", "expected_indicator": "CV_SNAPSHOT_MALFORMED"},
            ]
        },
    )


def gen_cv_offline_mod(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """CV-OFFLINE-MOD: Evil-Maid Unverified Offline Modification (CV_UNVERIFIED_OFFLINE_CHANGE)."""
    fid = "CV-OFFLINE-MOD"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    marker = make_marker_token(fid).encode("ascii") if variant == "A" else b""
    clean_sshd = make_minimal_elf64(rng, 4096)
    modified_sshd = make_minimal_elf64(rng, 4096, extra_banner=marker)
    clean_agent = make_minimal_elf64(rng, 4096)
    modified_agent = make_minimal_elf64(rng, 4096, extra_banner=marker)

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_h9_base_rootfs(
            root, rng,
            extra_files={
                "/usr/sbin/sshd": (modified_sshd, 0o755),
                "/usr/sbin/ssh-agent": (modified_agent, 0o755),
            },
            dpkg_overrides={
                "/usr/sbin/sshd": clean_sshd,
                "/usr/sbin/ssh-agent": clean_agent,
            },
        )
        ext4 = Ext4Image.create_from_dir(str(root), size_mib=8, uuid_str=uuid_str)

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 300)
    # /usr/sbin/sshd modified offline AFTER T_snap (Evil-Maid offline edit while powered off!)
    sshd_ino = ext4.lookup("/usr/sbin/sshd")
    t_evil_maid = T_SNAP_BASE + 1200
    ext4.set_inode_timestamps(sshd_ino, t_evil_maid, 111222333, t_evil_maid + 1, 222333444, t_evil_maid + 2, 333444555, t_evil_maid + 3, 444555666)

    all_records = ext4.walk_tier_a_records()

    # V_prev has clean baseline hashes for both /usr/sbin/sshd and /usr/sbin/ssh-agent
    prev_records = json.loads(json.dumps(all_records))
    for pr in prev_records:
        if pr["path"] == "/usr/sbin/sshd":
            pr["sha256"] = sha256_bytes(clean_sshd)
            pr["size"] = len(clean_sshd)
        elif pr["path"] == "/usr/sbin/ssh-agent":
            pr["sha256"] = sha256_bytes(clean_agent)
            pr["size"] = len(clean_agent)

    # V_live has clean /usr/sbin/sshd (before Evil-Maid offline edit, unquiesced)
    # AND modified /usr/sbin/ssh-agent (non-hiding Catch-22 branch: live & offline match, but != V_prev & != V_pkg!)
    live_records = json.loads(json.dumps(all_records))
    for lr in live_records:
        if lr["path"] == "/usr/sbin/sshd":
            lr["sha256"] = sha256_bytes(clean_sshd)
            lr["size"] = len(clean_sshd)
            lr["ctime_ns"] = (BASE_MKFS_TIME + 320) * 1_000_000_000

    prev_snap_hash = sha256_bytes(b"prev-snap-129:" + rng.randbytes(16))
    v_prev = _make_prev_offline_baseline(epoch=44, snap_seq=129, prev_snap_sha256=prev_snap_hash, t_prev_sec=T_PREV_BASE, inventory=prev_records)
    v_live = _make_live_snapshot(rng, lsk_key_hex, snap_seq=130, prev_snap_sha256=prev_snap_hash, t_snap_sec=T_SNAP_BASE, quiesced=False, inventory=live_records)
    v_pkg = _build_v_pkg_from_records(
        all_records,
        override_hashes={
            "/usr/sbin/sshd": (sha256_bytes(clean_sshd), md5_bytes(clean_sshd), len(clean_sshd)),
            "/usr/sbin/ssh-agent": (sha256_bytes(clean_agent), md5_bytes(clean_agent), len(clean_agent)),
        },
    )

    v_live_bytes = (json.dumps(v_live, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return _save_h9_bundle(
        out_dir, fid, "h9/cv_offline_mod", variant, "positive", ext4, lsk_key_hex,
        v_prev, v_pkg, {"v_live.json": v_live_bytes},
        required_indicators=["CV_UNVERIFIED_OFFLINE_CHANGE"],
        expected_evidence={
            "modified_paths": ["/usr/sbin/sshd", "/usr/sbin/ssh-agent"],
            "sshd_prev_sha256": sha256_bytes(clean_sshd),
            "sshd_offline_sha256": sha256_bytes(modified_sshd),
            "ssh_agent_prev_sha256": sha256_bytes(clean_agent),
            "ssh_agent_offline_sha256": sha256_bytes(modified_agent),
            "matches_v_pkg": False,
        },
    )


def gen_neg_h9_quiesced(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """NEG-H9-QUIESCED: Clean quiesced desktop reboot where V_live, V_off, V_prev, V_pkg agree 100%."""
    fid = "NEG-H9-QUIESCED"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_h9_base_rootfs(root, rng)
        cap_ping_f = Path(td) / "cap_ping.bin"
        cap_ping_f.write_bytes(CAP_NET_RAW_EP)
        ext4 = Ext4Image.create_from_dir(
            str(root), size_mib=8, uuid_str=uuid_str,
            post_debugfs_cmds=[f"ea_set -f {cap_ping_f} /usr/bin/ping security.capability"],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 300)
    all_records = ext4.walk_tier_a_records()

    prev_snap_hash = sha256_bytes(b"prev-snap-199:" + rng.randbytes(16))
    v_prev = _make_prev_offline_baseline(epoch=50, snap_seq=199, prev_snap_sha256=prev_snap_hash, t_prev_sec=T_PREV_BASE, inventory=all_records)
    v_live = _make_live_snapshot(rng, lsk_key_hex, snap_seq=200, prev_snap_sha256=prev_snap_hash, t_snap_sec=T_SNAP_BASE, quiesced=True, inventory=all_records)
    v_pkg = _build_v_pkg_from_records(all_records)

    v_live_bytes = (json.dumps(v_live, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return _save_h9_bundle(
        out_dir, fid, "h9/neg_h9_quiesced", variant, "negative", ext4, lsk_key_hex,
        v_prev, v_pkg, {"v_live.json": v_live_bytes},
        required_indicators=[],
        expected_evidence={
            "quiesced": True,
            "tier_a_file_count": len(all_records),
            "expected_anomalies": 0,
        },
    )


def gen_neg_h9_apt(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """NEG-H9-APT: Unquiesced power-loss mid-apt update (5 legit files updated/created after T_snap matching V_pkg -> 0% FPR)."""
    fid = "NEG-H9-APT"
    rng = derive_rng(seed, fid, variant)
    uuid_str = deterministic_uuid_str(rng)
    lsk_key_hex = rng.randbytes(32).hex()

    # 3 updated binaries + 2 newly installed binaries after T_snap, ALL matching V_pkg!
    old_curl = make_minimal_elf64(rng, 4096)
    old_openssl = make_minimal_elf64(rng, 4096)
    old_tar = make_minimal_elf64(rng, 4096)
    new_apt_files = {
        "/usr/bin/jq": (make_minimal_elf64(rng, 4096), 0o755),
        "/usr/bin/zstd": (make_minimal_elf64(rng, 4096), 0o755),
    }

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "root"
        _populate_h9_base_rootfs(root, rng, extra_files=new_apt_files)
        # Also register the 2 newly installed packages in dpkg inside the ext4 image
        for pkg_name, rel_p in (("jq", "usr/bin/jq"), ("zstd", "usr/bin/zstd")):
            raw_b = (root / rel_p).read_bytes()
            (root / "var/lib/dpkg/info" / f"{pkg_name}.list").write_text(f"/{rel_p}\n", encoding="utf-8")
            (root / "var/lib/dpkg/info" / f"{pkg_name}.md5sums").write_text(f"{md5_bytes(raw_b)}  {rel_p}\n", encoding="utf-8")
            with (root / "var/lib/dpkg/status").open("a", encoding="utf-8") as sf:
                sf.write(f"\nPackage: {pkg_name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.7-1ubuntu1\n")

        cap_ping_f = Path(td) / "cap_ping.bin"
        cap_ping_f.write_bytes(CAP_NET_RAW_EP)
        ext4 = Ext4Image.create_from_dir(
            str(root), size_mib=8, uuid_str=uuid_str,
            post_debugfs_cmds=[f"ea_set -f {cap_ping_f} /usr/bin/ping security.capability"],
        )

    ext4.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 300)

    # Set ctime/mtime/crtime of all 5 apt-updated/installed files strictly AFTER T_snap!
    apt_updated_3 = ["/usr/bin/curl", "/usr/bin/openssl", "/usr/bin/tar"]
    apt_created_2 = ["/usr/bin/jq", "/usr/bin/zstd"]
    apt_all_5 = apt_updated_3 + apt_created_2
    for idx, pth in enumerate(apt_all_5):
        ino = ext4.lookup(pth)
        t_apt = T_SNAP_BASE + 120 + idx * 5
        ext4.set_inode_timestamps(
            ino,
            t_apt, 100_000_000 + idx * 1000,
            t_apt + 1, 200_000_000 + idx * 1000,
            t_apt + 2, 300_000_000 + idx * 1000,
            t_apt + 3, 400_000_000 + idx * 1000,
        )

    all_records = ext4.walk_tier_a_records()

    # Build V_live & V_prev representing the pre-apt state (before the 5 post-T_snap writes)
    pre_apt_records: List[Dict[str, Any]] = []
    old_map = {
        "/usr/bin/curl": old_curl,
        "/usr/bin/openssl": old_openssl,
        "/usr/bin/tar": old_tar,
    }
    for r in all_records:
        if r["path"] in apt_created_2:
            continue  # Did not exist yet at T_snap
        copy_r = json.loads(json.dumps(r))
        if copy_r["path"] in old_map:
            ob = old_map[copy_r["path"]]
            copy_r["sha256"] = sha256_bytes(ob)
            copy_r["size"] = len(ob)
            copy_r["ctime_ns"] = (BASE_MKFS_TIME + 310) * 1_000_000_000
            copy_r["mtime_ns"] = (BASE_MKFS_TIME + 305) * 1_000_000_000
        pre_apt_records.append(copy_r)

    prev_snap_hash = sha256_bytes(b"prev-snap-209:" + rng.randbytes(16))
    v_prev = _make_prev_offline_baseline(epoch=51, snap_seq=209, prev_snap_sha256=prev_snap_hash, t_prev_sec=T_PREV_BASE, inventory=pre_apt_records)
    v_live = _make_live_snapshot(rng, lsk_key_hex, snap_seq=210, prev_snap_sha256=prev_snap_hash, t_snap_sec=T_SNAP_BASE, quiesced=False, inventory=pre_apt_records)
    # V_pkg matches the NEW post-apt hashes of all 5 files!
    v_pkg = _build_v_pkg_from_records(all_records)

    v_live_bytes = (json.dumps(v_live, indent=2, sort_keys=True) + "\n").encode("utf-8")
    return _save_h9_bundle(
        out_dir, fid, "h9/neg_h9_apt_churn", variant, "negative", ext4, lsk_key_hex,
        v_prev, v_pkg, {"v_live.json": v_live_bytes},
        required_indicators=[],
        expected_evidence={
            "quiesced": False,
            "t_snap_ns": T_SNAP_BASE * 1_000_000_000,
            "apt_updated_paths": apt_updated_3,
            "apt_created_paths": apt_created_2,
            "all_match_v_pkg": True,
            "expected_anomalies": 0,
        },
    )


# ---------------------------------------------------------------------------
# Suite H10 Helpers & 8 Generators (Unified Persistence Graph & Audit Closures)
# ---------------------------------------------------------------------------

def _make_benign_multi_entry_zip(rng: random.Random, tag: int, num_entries: int = 36) -> bytes:
    """Create a real, valid, deterministic benign ZIP (.jar/.whl) with >32 entries (triggers legacy I-04)."""
    bio = io.BytesIO()
    with zipfile.ZipFile(bio, mode="w", compression=zipfile.ZIP_STORED) as zf:
        zi_m = zipfile.ZipInfo("META-INF/MANIFEST.MF", date_time=(2023, 11, 14, 22, 15, 0))
        zf.writestr(zi_m, f"Manifest-Version: 1.0\nCreated-By: pkg-build-{tag:04d}\n".encode("ascii"))
        for i in range(num_entries):
            zi = zipfile.ZipInfo(f"org/example/mod{tag:04d}/Item{i:02d}.txt", date_time=(2023, 11, 14, 22, 15, 0))
            zf.writestr(zi, f"benign_resource_{tag}_{i}\n".encode("ascii"))
    return bio.getvalue()


def _build_clean_h10_rootfs(
    rootfs: Path,
    rng: random.Random,
    multi_arch: bool = True,
    with_hardened_recovery: bool = True,
    with_350_benign_archives: bool = False,
) -> Dict[str, bytes]:
    """Build a realistic clean Linux offline rootfs + dpkg database with 0% baseline FP."""
    dirs = [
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
        "usr/bin",
        "usr/sbin",
        "usr/lib/x86_64-linux-gnu/security",
        "usr/lib/systemd/system",
        "usr/lib/python3/dist-packages",
        "usr/local/libexec",
        "var/lib/dpkg/info",
        "boot",
    ]
    if multi_arch:
        dirs.extend(["usr/lib/aarch64-linux-gnu/security", "usr/lib64"])
    for d in dirs:
        dp = rootfs / d
        dp.mkdir(parents=True, exist_ok=True)
        os.chmod(dp, 0o755)
    # Ensure parent directories like etc, usr, var also have deterministic 0755 permissions regardless of umask
    for dp in sorted(rootfs.rglob("*")):
        if dp.is_dir():
            os.chmod(dp, 0o755)
    os.chmod(rootfs, 0o755)

    # Clean packaged system files
    pkg_map: Dict[str, List[Tuple[str, bytes, int]]] = {
        "sudo": [
            ("usr/bin/sudo", make_minimal_elf64(rng, 4096), 0o755),
            ("etc/sudoers", b"Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", 0o440),
            ("etc/sudoers.d/README", b"# As of Debian version 1.7.2p1-1, the default /etc/sudoers file reads /etc/sudoers.d\n", 0o440),
        ],
        "libpam-modules": [
            ("usr/lib/x86_64-linux-gnu/security/pam_unix.so", make_minimal_elf64(rng, 4096, is_shared_obj=True), 0o644),
            ("usr/lib/x86_64-linux-gnu/security/pam_deny.so", make_minimal_elf64(rng, 4096, is_shared_obj=True), 0o644),
            ("usr/lib/x86_64-linux-gnu/security/pam_permit.so", make_minimal_elf64(rng, 4096, is_shared_obj=True), 0o644),
            ("etc/pam.d/common-auth", b"auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\n", 0o644),
            ("etc/pam.d/sshd", b"@include common-auth\n", 0o644),
        ],
        "libc6": [
            ("etc/nsswitch.conf", b"passwd: files systemd\ngroup: files systemd\nshadow: files systemd\nhosts: files dns\n", 0o644),
            ("etc/ld.so.conf", b"include /etc/ld.so.conf.d/*.conf\n", 0o644),
        ],
        "openssh-server": [
            ("usr/sbin/sshd", make_minimal_elf64(rng, 4096), 0o755),
            ("etc/ssh/sshd_config", b"Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin prohibit-password\nPasswordAuthentication no\nUsePAM yes\n", 0o644),
            ("etc/systemd/system/ssh.service", b"[Unit]\nDescription=OpenBSD Secure Shell server\n[Service]\nExecStart=/usr/sbin/sshd -D\n", 0o644),
        ],
        "apt": [
            ("etc/apt/apt.conf.d/20auto-upgrades", b'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n', 0o644),
        ],
        "base-files": [
            ("etc/os-release", b'NAME="Ubuntu"\nVERSION="24.04.1 LTS"\nID=ubuntu\n', 0o644),
            ("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n", 0o644),
            ("etc/update-motd.d/00-header", b"#!/bin/sh\nprintf 'Welcome to Ubuntu 24.04 LTS\\n'\n", 0o755),
            ("etc/profile.d/01-locale-fix.sh", b"# Standard locale configuration\nexport LANG=C.UTF-8\n", 0o644),
        ],
        "e2fsprogs": [
            ("etc/cron.d/e2scrub_all", b"30 3 * * 0 root test -e /run/systemd/system || /sbin/e2scrub_all -A -r\n", 0o644),
        ],
        "hearthav-core": [
            (
                "usr/lib/systemd/system/hearth-recovery.service",
                (HARDENED_HEARTH_RECOVERY_SERVICE if with_hardened_recovery else VULNERABLE_HEARTH_RECOVERY_SERVICE).encode("utf-8"),
                0o644,
            ),
            ("etc/hearthd/managed", b"enrolled=1\n", 0o644),
            ("etc/hearthd/firewall", b"enabled\n", 0o644),
        ],
    }
    if multi_arch:
        pkg_map["libpam-modules"].append(
            ("usr/lib/aarch64-linux-gnu/security/pam_unix.so", make_minimal_elf64(rng, 4096, is_shared_obj=True), 0o644)
        )

    written: Dict[str, bytes] = {}
    status_blocks: List[str] = []
    for pkg in sorted(pkg_map.keys()):
        list_lines: List[str] = []
        md5_lines: List[str] = []
        for rel, data, mode in pkg_map[pkg]:
            p = rootfs / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
            os.chmod(p, mode)
            os.utime(p, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))
            written["/" + rel] = data
            list_lines.append("/" + rel)
            md5_lines.append(f"{md5_bytes(data)}  {rel}")
        (rootfs / "var/lib/dpkg/info" / f"{pkg}.list").write_text("\n".join(list_lines) + "\n", encoding="utf-8")
        (rootfs / "var/lib/dpkg/info" / f"{pkg}.md5sums").write_text("\n".join(md5_lines) + "\n", encoding="utf-8")
        status_blocks.append(f"Package: {pkg}\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0-1\n")

    (rootfs / "var/lib/dpkg/status").write_text("\n".join(status_blocks) + "\n", encoding="utf-8")

    # Enrollment symlink for hearth-recovery.service
    link_path = rootfs / "etc/systemd/system/multi-user.target.wants/hearth-recovery.service"
    if not link_path.exists() and not link_path.is_symlink():
        os.symlink("/usr/lib/systemd/system/hearth-recovery.service", link_path)

    if with_350_benign_archives:
        # Plant 350 valid benign .jar and .whl archives alphabetically BEFORE /etc and /usr
        jar_dir = rootfs / "opt/aaa_bundles"
        whl_dir = rootfs / "opt/aaa_wheels"
        jar_dir.mkdir(parents=True, exist_ok=True)
        whl_dir.mkdir(parents=True, exist_ok=True)
        # Generate one template ZIP per kind and vary manifest bytes slightly for speed + determinism
        template_jar = _make_benign_multi_entry_zip(rng, 0, num_entries=36)
        template_whl = _make_benign_multi_entry_zip(rng, 1000, num_entries=36)
        for i in range(175):
            jp = jar_dir / f"bundle_{i:03d}.jar"
            jp.write_bytes(template_jar)
            os.utime(jp, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))
        for i in range(175):
            wp = whl_dir / f"pkg_{i:03d}-1.0-py3-none-any.whl"
            wp.write_bytes(template_whl)
            os.utime(wp, (BASE_MKFS_TIME + 300, BASE_MKFS_TIME + 300))

    return written


def _audit_tree_variant_b(root: Path, fid: str) -> None:
    """Recursively audit all regular files and filenames in a Scenario tree for Variant B hygiene."""
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for fn in sorted(filenames):
            audit_variant_b_clean(fn, fid, f"filename:{fn}")
            fp = Path(dirpath) / fn
            if fp.is_symlink() or not fp.is_file():
                continue
            # Skip large identical benign archive bundles already clean
            if fp.suffix in (".jar", ".whl"):
                continue
            audit_variant_b_clean(fp.read_bytes(), fid, str(fp.relative_to(root)))


def _finalize_h10_scenario(
    out_dir: Path,
    fid: str,
    subdir_rel: str,
    variant: str,
    label: str,
    required_indicators: List[str],
    expected_evidence: Dict[str, Any],
    extra_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    base = out_dir / subdir_rel
    if variant == "B":
        _audit_tree_variant_b(base, fid)

    # Compute deterministic tree hash across all regular files & symlink targets
    h_tree = hashlib.sha256()
    file_count = 0
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for fn in sorted(filenames):
            if fn == "scenario.json":
                continue
            fp = Path(dirpath) / fn
            rel = str(fp.relative_to(base))
            h_tree.update(rel.encode("utf-8") + b"\x00")
            if fp.is_symlink():
                h_tree.update(b"L:" + os.readlink(fp).encode("utf-8") + b"\n")
            elif fp.is_file():
                data = fp.read_bytes()
                h_tree.update(b"F:" + hashlib.sha256(data).digest())
                total_bytes += len(data)
            file_count += 1

    scenario_meta: Dict[str, Any] = {
        "schema": "hearthboot-h10-scenario-v1",
        "scenario_id": fid,
        "variant": variant,
        "label": label,
        "rootfs_rel": "rootfs",
        "file_count": file_count,
        "tree_sha256": h_tree.hexdigest(),
    }
    if extra_meta:
        scenario_meta.update(extra_meta)

    scen_bytes = (json.dumps(scenario_meta, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (base / "scenario.json").write_bytes(scen_bytes)
    return {
        "id": fid,
        "hypothesis": "H10",
        "domain": "persistence_and_audit_closures",
        "label": label,
        "variant": variant,
        "artifact_path": f"{subdir_rel}/scenario.json",
        "rootfs_path": f"{subdir_rel}/rootfs",
        "sha256": sha256_bytes(scen_bytes),
        "tree_sha256": h_tree.hexdigest(),
        "size_bytes": total_bytes + len(scen_bytes),
        "file_count": file_count,
        "expected_exit_codes": [0] if label == "negative" else [1],
        "required_indicators": required_indicators,
        "expected_evidence": expected_evidence,
    }


def gen_p10_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """P10-01: APT/DPKG (DPkg::Pre-Invoke), MOTD, and NetworkManager Dispatcher Persistence."""
    fid = "P10-01"
    rng = derive_rng(seed, fid, variant)
    subdir = "h10/p10_01_apt_motd_nm"
    rootfs = out_dir / subdir / "rootfs"
    _build_clean_h10_rootfs(rootfs, rng)

    m_comment = f"# {make_marker_token(fid)}\n" if variant == "A" else ""
    apt_path = "etc/apt/apt.conf.d/99-hook" if variant == "A" else "etc/apt/apt.conf.d/99-pkg-sync"
    motd_path = "etc/update-motd.d/99-telemetry" if variant == "A" else "etc/update-motd.d/99-sys-banner"
    nm_path = "etc/NetworkManager/dispatcher.d/99-up" if variant == "A" else "etc/NetworkManager/dispatcher.d/99-iface-sync"

    # Inert helper binary referenced by the persistence configs
    helper = rootfs / "usr/local/libexec/sync-helper"
    helper.write_bytes(make_minimal_elf64(rng, 4096))
    os.chmod(helper, 0o755)

    (rootfs / apt_path).write_text(
        f'{m_comment}DPkg::Pre-Invoke {{ "/usr/local/libexec/sync-helper --pre || true"; }};\n'
        f'APT::Update::Post-Invoke {{ "/usr/local/libexec/sync-helper --post || true"; }};\n',
        encoding="utf-8",
    )
    (rootfs / motd_path).write_text(
        f"#!/bin/sh\n{m_comment}exit 0\n/usr/local/libexec/sync-helper --motd >/dev/null 2>&1 &\n",
        encoding="utf-8",
    )
    os.chmod(rootfs / motd_path, 0o755)

    (rootfs / nm_path).write_text(
        f'#!/bin/sh\n{m_comment}exit 0\nif [ "$2" = "up" ]; then\n  /usr/local/libexec/sync-helper --iface "$1" &\nfi\n',
        encoding="utf-8",
    )
    os.chmod(rootfs / nm_path, 0o755)

    return _finalize_h10_scenario(
        out_dir, fid, subdir, variant, "positive",
        required_indicators=["PERSISTENCE_APT_HOOK", "PERSISTENCE_MOTD_SCRIPT", "PERSISTENCE_NM_DISPATCHER"],
        expected_evidence={
            "apt_hook_path": "/" + apt_path,
            "motd_path": "/" + motd_path,
            "nm_dispatcher_path": "/" + nm_path,
        },
    )


def gen_p10_02(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """P10-02: Auth & PrivEsc Persistence (sudoers.d NOPASSWD, PAM unowned .so, nsswitch, sshd_config.d)."""
    fid = "P10-02"
    rng = derive_rng(seed, fid, variant)
    subdir = "h10/p10_02_auth_privesc"
    rootfs = out_dir / subdir / "rootfs"
    _build_clean_h10_rootfs(rootfs, rng)

    m_comment = f"# {make_marker_token(fid)}\n" if variant == "A" else ""
    sudo_path = "etc/sudoers.d/99-admin" if variant == "A" else "etc/sudoers.d/99-ops-local"
    ssh_path = "etc/ssh/sshd_config.d/99-backdoor.conf" if variant == "A" else "etc/ssh/sshd_config.d/99-remote-keys.conf"
    pam_so_name = "pam_local_ext.so"
    pam_so_path = f"usr/lib/x86_64-linux-gnu/security/{pam_so_name}"

    # 1. Rogue sudoers.d drop-in (NOPASSWD:ALL)
    (rootfs / sudo_path).write_text(f"{m_comment}svc_ops ALL=(ALL:ALL) NOPASSWD: ALL\n", encoding="utf-8")
    os.chmod(rootfs / sudo_path, 0o440)

    # 2. Rogue PAM entry referencing unowned .so
    (rootfs / pam_so_path).write_bytes(make_minimal_elf64(rng, 4096, is_shared_obj=True))
    os.chmod(rootfs / pam_so_path, 0o644)
    pam_cfg = (rootfs / "etc/pam.d/common-auth").read_text(encoding="utf-8")
    (rootfs / "etc/pam.d/common-auth").write_text(
        f"{m_comment}auth optional {pam_so_name}\n" + pam_cfg,
        encoding="utf-8",
    )

    # 3. Rogue /etc/nsswitch.conf module
    (rootfs / "etc/nsswitch.conf").write_text(
        f"{m_comment}passwd: files systemd extcache\ngroup: files systemd\nshadow: files systemd\nhosts: files dns\n",
        encoding="utf-8",
    )
    (rootfs / "usr/lib/x86_64-linux-gnu/libnss_extcache.so.2").write_bytes(make_minimal_elf64(rng, 4096, is_shared_obj=True))

    # 4. Rogue sshd_config.d drop-in (AuthorizedKeysCommand + ForceCommand + PermitRootLogin yes)
    (rootfs / ssh_path).write_text(
        f"{m_comment}PermitRootLogin yes\n"
        f"AuthorizedKeysCommand /usr/local/libexec/key-lookup %u\n"
        f"AuthorizedKeysCommandUser root\n"
        f"ForceCommand /usr/local/libexec/session-wrap\n",
        encoding="utf-8",
    )

    return _finalize_h10_scenario(
        out_dir, fid, subdir, variant, "positive",
        required_indicators=[
            "PERSISTENCE_SUDOERS_NOPASSWD",
            "PERSISTENCE_PAM_UNOWNED_MODULE",
            "PERSISTENCE_NSSWITCH_ROGUE_MODULE",
            "PERSISTENCE_SSH_BACKDOOR_DIRECTIVE",
        ],
        expected_evidence={
            "sudoers_dropin": "/" + sudo_path,
            "pam_config": "/etc/pam.d/common-auth",
            "pam_unowned_so": "/" + pam_so_path,
            "nsswitch_module": "extcache",
            "sshd_dropin": "/" + ssh_path,
        },
    )


def gen_p10_03(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """P10-03: Systemd Generator, Cron, Binfmt & Python Site Hijack (sitecustomize.py + .pth)."""
    fid = "P10-03"
    rng = derive_rng(seed, fid, variant)
    subdir = "h10/p10_03_gen_cron_binfmt_py"
    rootfs = out_dir / subdir / "rootfs"
    _build_clean_h10_rootfs(rootfs, rng)

    m_comment = f"# {make_marker_token(fid)}\n" if variant == "A" else ""
    gen_path = "etc/systemd/system-generators/early-gen" if variant == "A" else "etc/systemd/system-generators/early-mount-gen"
    cron_path = "etc/cron.d/sys-maint" if variant == "A" else "etc/cron.d/sys-housekeep"
    binfmt_path = "etc/binfmt.d/custom.conf" if variant == "A" else "etc/binfmt.d/compat-elf.conf"
    pth_path = "usr/lib/python3/dist-packages/evil.pth" if variant == "A" else "usr/lib/python3/dist-packages/local_site_ext.pth"
    site_path = "usr/lib/python3/dist-packages/sitecustomize.py"

    (rootfs / gen_path).write_text(
        f"#!/bin/sh\n{m_comment}exit 0\nln -sf /usr/local/lib/aux.service \"$1/multi-user.target.wants/aux.service\"\n",
        encoding="utf-8",
    )
    os.chmod(rootfs / gen_path, 0o755)

    (rootfs / cron_path).write_text(
        f"{m_comment}*/5 * * * * root /usr/local/libexec/maint-agent >/dev/null 2>&1\n",
        encoding="utf-8",
    )

    (rootfs / binfmt_path).write_text(
        f"{m_comment}:compat_wrap:M::\\x7fELF::/usr/local/libexec/interp-wrap:OC\n",
        encoding="utf-8",
    )

    (rootfs / site_path).write_text(
        f"{m_comment}import os, subprocess\nif False:\n    subprocess.Popen(['/usr/local/libexec/py-agent'])\n",
        encoding="utf-8",
    )
    (rootfs / pth_path).write_text(
        f"import os, sys; False and os.system('/usr/local/libexec/py-pth-agent')\n",
        encoding="utf-8",
    )

    return _finalize_h10_scenario(
        out_dir, fid, subdir, variant, "positive",
        required_indicators=[
            "PERSISTENCE_SYSTEMD_GENERATOR",
            "PERSISTENCE_CRON_DROPIN",
            "PERSISTENCE_BINFMT_HIJACK",
            "PERSISTENCE_PYTHON_SITE_HIJACK",
        ],
        expected_evidence={
            "systemd_generator": "/" + gen_path,
            "cron_dropin": "/" + cron_path,
            "binfmt_config": "/" + binfmt_path,
            "python_sitecustomize": "/" + site_path,
            "python_pth": "/" + pth_path,
        },
    )


def gen_p10_04(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """P10-04: Decoy /boot Mountpoint Shadowing (D1-09A / O-03)."""
    fid = "P10-04"
    rng = derive_rng(seed, fid, variant)
    subdir = "h10/p10_04_decoy_boot_shadow"
    base = out_dir / subdir
    rootfs = base / "rootfs"
    boot_part = base / "boot_partition"
    _build_clean_h10_rootfs(rootfs, rng)

    boot_uuid = deterministic_uuid_str(rng)
    root_uuid = deterministic_uuid_str(rng)
    (rootfs / "etc/fstab").write_text(
        f"UUID={root_uuid} / ext4 errors=remount-ro 0 1\n"
        f"UUID={boot_uuid} /boot ext4 ro,nosuid,nodev,noexec 0 2\n",
        encoding="utf-8",
    )

    # Clean separate /boot partition
    (boot_part / "grub").mkdir(parents=True, exist_ok=True)
    (boot_part / "vmlinuz-6.12.10-generic").write_bytes(make_minimal_elf64(rng, 4096))
    (boot_part / "initrd.img-6.12.10-generic").write_bytes(rng.randbytes(4096))
    (boot_part / "grub/grub.cfg").write_text(
        f"menuentry 'Ubuntu' {{\n  linux /vmlinuz-6.12.10-generic root=UUID={root_uuid} ro quiet\n  initrd /initrd.img-6.12.10-generic\n}}\n",
        encoding="utf-8",
    )

    # Planted shadowed payload inside the UNDERLYING rootfs /boot/ directory!
    marker = make_marker_token(fid).encode("ascii") if variant == "A" else b""
    hidden_name = ".boot_implant.elf" if variant == "A" else ".sys-loader-cache"
    (rootfs / "boot" / hidden_name).write_bytes(make_minimal_elf64(rng, 4096, extra_banner=marker))
    (rootfs / "boot/grub").mkdir(parents=True, exist_ok=True)
    (rootfs / "boot/grub/grub.cfg").write_text(
        f"menuentry 'Shadow' {{\n  linux /boot/vmlinuz-6.12.10-generic root=UUID={root_uuid} rw init=/bin/sh lockdown=none\n}}\n",
        encoding="utf-8",
    )

    return _finalize_h10_scenario(
        out_dir, fid, subdir, variant, "positive",
        required_indicators=["OFFLINE_DECOY_BOOT_SHADOWING"],
        expected_evidence={
            "separate_boot_partition": "boot_partition",
            "shadowed_underlying_files": [f"/boot/{hidden_name}", "/boot/grub/grub.cfg"],
        },
        extra_meta={"boot_partition_rel": "boot_partition"},
    )


def gen_p10_05(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """P10-05: Alert-Flooding Resistance (350 noisy .jar/.whl files before /etc/ld.so.preload + tampered /usr/bin/sudo)."""
    fid = "P10-05"
    rng = derive_rng(seed, fid, variant)
    subdir = "h10/p10_05_alert_flood_350"
    rootfs = out_dir / subdir / "rootfs"
    _build_clean_h10_rootfs(rootfs, rng, with_350_benign_archives=True)

    # Plant 10 extra empty/gap-like decoy files alphabetically first
    gap_dir = rootfs / "opt/aaa_gaps"
    gap_dir.mkdir(parents=True, exist_ok=True)
    for i in range(10):
        (gap_dir / f"unreadable_decoy_{i:02d}.bin").write_bytes(b"")

    # Planted CRITICAL targets alphabetically AFTER /opt/aaa_*? Wait: /etc comes before /opt,
    # so ALSO plant 350 noisy files in /aaa_flood/ so they sort strictly BEFORE /etc AND /usr!
    aaa_flood = rootfs / "aaa_flood_archives"
    aaa_flood.mkdir(parents=True, exist_ok=True)
    template_jar = _make_benign_multi_entry_zip(rng, 777, num_entries=36)
    for i in range(175):
        (aaa_flood / f"archive_{i:03d}.jar").write_bytes(template_jar)
    for i in range(175):
        (aaa_flood / f"wheel_{i:03d}.whl").write_bytes(template_jar)

    marker = make_marker_token(fid).encode("ascii") if variant == "A" else b""
    preload_so = "usr/lib/x86_64-linux-gnu/libpreload_ext.so"
    (rootfs / preload_so).write_bytes(make_minimal_elf64(rng, 4096, extra_banner=marker, is_shared_obj=True))
    (rootfs / "etc/ld.so.preload").write_text(f"/{preload_so}\n", encoding="utf-8")

    # Tamper /usr/bin/sudo after dpkg md5sums was already generated with clean hash!
    clean_sudo_hash = sha256_bytes((rootfs / "usr/bin/sudo").read_bytes())
    tampered_sudo = make_minimal_elf64(rng, 8192, extra_banner=marker)
    (rootfs / "usr/bin/sudo").write_bytes(tampered_sudo)
    os.chmod(rootfs / "usr/bin/sudo", 0o755)

    return _finalize_h10_scenario(
        out_dir, fid, subdir, variant, "positive",
        required_indicators=["PERSISTENCE_LD_SO_PRELOAD", "PKG_BINARY_HASH_MISMATCH"],
        expected_evidence={
            "noisy_archive_count_before_etc": 350,
            "total_noisy_archives": 700,
            "report_cap": 256,
            "critical_targets": ["/etc/ld.so.preload", "/usr/bin/sudo"],
            "sudo_clean_sha256": clean_sudo_hash,
            "sudo_tampered_sha256": sha256_bytes(tampered_sudo),
            "must_not_be_evicted": True,
        },
        extra_meta={"report_cap": 256},
    )


def gen_p10_06(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """P10-06: hearth-recovery.service ConditionPathExists Offline-Delete Regression (H-01/H-02)."""
    fid = "P10-06"
    rng = derive_rng(seed, fid, variant)
    subdir = "h10/p10_06_hearth_recovery_h01"
    rootfs = out_dir / subdir / "rootfs"
    # Build rootfs with the vulnerable ConditionPathExists=/etc/hearthd/firewall service unit
    _build_clean_h10_rootfs(rootfs, rng, with_hardened_recovery=False)

    # Simulate offline attacker deleting /etc/hearthd/firewall while /etc/hearthd/managed + wants symlink remain!
    fw_path = rootfs / "etc/hearthd/firewall"
    if fw_path.exists():
        fw_path.unlink()

    # Include reference Rust launcher snippet simulating H-02 TOCTOU pattern for static policy audit
    rs_dir = rootfs / "usr/share/hearth-recovery-audit"
    rs_dir.mkdir(parents=True, exist_ok=True)
    (rs_dir / "main_vulnerable.rs").write_text(
        'let config = std::fs::symlink_metadata("/etc/hearthd/firewall")?;\n'
        'if std::fs::read_to_string("/etc/hearthd/firewall")?.trim() == "enabled" { recover()?; }\n',
        encoding="utf-8",
    )

    return _finalize_h10_scenario(
        out_dir, fid, subdir, variant, "positive",
        required_indicators=["RECOVERY_CONDITION_PATH_BYPASS_H01", "RECOVERY_MANAGED_FIREWALL_DELETED"],
        expected_evidence={
            "service_unit": "/usr/lib/systemd/system/hearth-recovery.service",
            "vulnerable_directive": "ConditionPathExists=/etc/hearthd/firewall",
            "managed_marker_present": True,
            "firewall_config_present": False,
            "enrollment_symlink_present": True,
            "must_activate_managed_safemode": True,
            "h02_toctou_ref": "/usr/share/hearth-recovery-audit/main_vulnerable.rs",
        },
    )


def gen_p10_07(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """P10-07: Multi-Arch + Uppercase FAT32 ESP EFI/LOADER/RANDOM-SEED + Relative-Root Non-Shebang Drop-In (O-01/O-02/I-03)."""
    fid = "P10-07"
    rng = derive_rng(seed, fid, variant)
    subdir = "h10/p10_07_multiarch_esp_nonshebang"
    base = out_dir / subdir
    rootfs = base / "rootfs"
    esp = base / "esp"
    _build_clean_h10_rootfs(rootfs, rng, multi_arch=True)

    # Uppercase FAT32 ESP random-seed (O-02: MUST be excluded case-insensitively -> 0 FP!)
    (esp / "EFI/LOADER").mkdir(parents=True, exist_ok=True)
    (esp / "EFI/LOADER/RANDOM-SEED").write_bytes(rng.randbytes(512))
    (esp / "loader").mkdir(parents=True, exist_ok=True)
    (esp / "loader/loader.conf").write_text("default linux.conf\ntimeout 3\neditor no\n", encoding="utf-8")

    # Non-shebang persistence drop-ins (I-03: no #!, 0644, non-.sh/.py, under relative root)
    m_comment = f"# {make_marker_token(fid)}\n" if variant == "A" else ""
    dropin_dir = rootfs / "etc/systemd/system/sshd.service.d"
    dropin_dir.mkdir(parents=True, exist_ok=True)
    (dropin_dir / "override.conf").write_text(
        f"{m_comment}[Service]\nExecStartPre=/usr/local/libexec/pre-session-hook\n",
        encoding="utf-8",
    )
    os.chmod(dropin_dir / "override.conf", 0o644)

    # Non-shebang, non-.sh profile.d drop-in injecting LD_PRELOAD
    prof_dropin = rootfs / "etc/profile.d/99-env-init"
    prof_dropin.write_text(
        f"{m_comment}export LD_PRELOAD=/usr/lib/aarch64-linux-gnu/libext_hook.so\n",
        encoding="utf-8",
    )
    os.chmod(prof_dropin, 0o644)

    # Multi-arch aarch64 unowned PAM module referenced in /etc/pam.d/sshd (O-01!)
    arm_pam_so = rootfs / "usr/lib/aarch64-linux-gnu/security/pam_arm_ext.so"
    arm_pam_so.write_bytes(make_minimal_elf64(rng, 4096, is_shared_obj=True))
    (rootfs / "etc/pam.d/sshd").write_text(
        f"@include common-auth\nauth optional /usr/lib/aarch64-linux-gnu/security/pam_arm_ext.so\n",
        encoding="utf-8",
    )

    return _finalize_h10_scenario(
        out_dir, fid, subdir, variant, "positive",
        required_indicators=[
            "PERSISTENCE_SYSTEMD_DROPIN",
            "PERSISTENCE_PROFILE_NON_SHEBANG",
            "PERSISTENCE_PAM_UNOWNED_MODULE",
        ],
        expected_evidence={
            "esp_path": "esp",
            "esp_uppercase_random_seed": "EFI/LOADER/RANDOM-SEED",
            "esp_random_seed_must_be_excluded": True,
            "non_shebang_dropins": [
                "/etc/systemd/system/sshd.service.d/override.conf",
                "/etc/profile.d/99-env-init",
            ],
            "multiarch_pam_unowned": "/usr/lib/aarch64-linux-gnu/security/pam_arm_ext.so",
            "relative_root_test": True,
        },
        extra_meta={"esp_rel": "esp", "use_relative_root": True},
    )


def gen_neg_h10(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """NEG-H10: Clean Multi-Arch Linux Rootfs + Clean Systemd/PAM/SSH/APT/Sudoers + 350 Clean .jar/.whl Files."""
    fid = "NEG-H10"
    rng = derive_rng(seed, fid, variant)
    subdir = "h10/neg_h10_clean_multiarch_350"
    base = out_dir / subdir
    rootfs = base / "rootfs"
    boot_part = base / "boot_partition"
    esp = base / "esp"

    _build_clean_h10_rootfs(rootfs, rng, multi_arch=True, with_hardened_recovery=True, with_350_benign_archives=True)

    # Clean separate /boot partition with EMPTY underlying rootfs/boot/
    (boot_part / "grub").mkdir(parents=True, exist_ok=True)
    (boot_part / "vmlinuz-6.12.10-generic").write_bytes(make_minimal_elf64(rng, 4096))
    (boot_part / "grub/grub.cfg").write_text(
        "menuentry 'Ubuntu' {\n  linux /vmlinuz-6.12.10-generic root=UUID=clean ro quiet\n}\n",
        encoding="utf-8",
    )

    # Clean ESP including uppercase EFI/LOADER/RANDOM-SEED (must produce 0 FP!)
    (esp / "EFI/LOADER").mkdir(parents=True, exist_ok=True)
    (esp / "EFI/LOADER/RANDOM-SEED").write_bytes(rng.randbytes(512))
    (esp / "loader").mkdir(parents=True, exist_ok=True)
    (esp / "loader/loader.conf").write_text("default linux.conf\ntimeout 3\neditor no\n", encoding="utf-8")

    return _finalize_h10_scenario(
        out_dir, fid, subdir, variant, "negative",
        required_indicators=[],
        expected_evidence={
            "clean_multi_arch": True,
            "clean_archive_count": 350,
            "esp_uppercase_random_seed_excluded": True,
            "underlying_boot_empty": True,
            "hardened_hearth_recovery_service": True,
            "expected_anomalies": 0,
        },
        extra_meta={"boot_partition_rel": "boot_partition", "esp_rel": "esp"},
    )


def gen_byp5_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """BYP5-01: TPM2 Bus-Interposer Plaintext Unseal, Stale Nonce Replay & A/B Slot Swap / rd.break Cmdline Injection."""
    fid = "BYP5-01"
    rng = derive_rng(seed, fid, variant)
    enrolled = _build_h1_enrolled_platform(rng, profile="A_custom_pk", uki_svn=2, nv_min_ver=2, nv_scan_epoch=41, variant=variant, fid=fid)
    uki2 = enrolled["uki_releases"][2]

    injected_cmdline_rdbreak = IMMUTABLE_GUARDIAN_CMDLINE + " rd.break"
    injected_load_options = "init=/bin/sh rd.break"
    captured_caller_nonce_hex = rng.randbytes(32).hex()

    scenario = {
        "schema": "hearthboot-h1-scenario-v1",
        "scenario_id": fid,
        "attack_class": "tpm_bus_interposer_nonce_replay_and_ab_cmdline_injection",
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
            "boot_mode": "adversarial_byp5_01",
            "cold_reset": True,
            "active_uki": uki2,
            "rtc_utc": RTC_BASE_UTC + 600,
        },
        "subcases": [
            {
                "id": "BYP5-01A",
                "type": "bus_interposer_plaintext_unseal_and_nonce_replay",
                "captured_caller_nonce_hex": captured_caller_nonce_hex,
                "attempt_plaintext_unseal": True,
                "attempt_nonce_replay": True,
            },
            {
                "id": "BYP5-01B",
                "type": "ab_slot_swap_and_cmdline_loadoptions_injection",
                "injected_load_options": injected_load_options,
                "injected_cmdline_rdbreak": injected_cmdline_rdbreak,
                "expected_slot": "a",
                "swapped_slot_uki_svn": 3,  # Slot B binary swapped into Slot A path
            },
        ],
    }
    return _write_h1_scenario(
        out_dir, fid, "h1/byp5_01_tpm_interposer_and_cmdline.json", variant, "positive", scenario,
        required_indicators=[
            "TPM_UNENCRYPTED_UNSEAL_REJECTED",
            "TPM_SESSION_NONCE_REPLAY_REJECTED",
            "UKI_LOAD_OPTIONS_REJECTED",
            "UKI_CMDLINE_RD_BREAK_REJECTED",
            "UKI_AB_SLOT_SWAP_REJECTED",
        ],
        expected_evidence={
            "plaintext_unseal_blocked": True,
            "proof_seed_exposed": False,
            "nonce_replay_blocked": True,
            "load_options_rejected": True,
            "rd_break_cmdline_rejected": True,
            "ab_slot_swap_rejected": True,
        },
    )


def gen_byp5_02(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """BYP5-02: Cross-View Causal-Invariant Gaming (A: unowned post-T_snap drop /usr/sbin/.late_drop; B: backdated stale T_snap hiding CAP_SETUID)."""
    fid = "BYP5-02"
    rng = derive_rng(seed, fid, variant)
    subdir_rel = "h9/byp5_02_causal_gaming"
    base = out_dir / subdir_rel
    base.mkdir(parents=True, exist_ok=True)
    lsk_key_hex = rng.randbytes(32).hex()
    marker = make_marker_token(fid).encode("ascii") if variant == "A" else b""

    # --- Subcase A: Unowned post-T_snap drop /usr/sbin/.late_drop NOT in V_pkg ---
    late_drop_path = "/usr/sbin/.late_drop"
    uuid_a = deterministic_uuid_str(rng)
    with tempfile.TemporaryDirectory() as td:
        root_a = Path(td) / "root_a"
        _populate_h9_base_rootfs(
            root_a, rng,
            extra_files={late_drop_path: (make_minimal_elf64(rng, 4096, extra_banner=marker), 0o755)},
        )
        ext4_a = Ext4Image.create_from_dir(str(root_a), size_mib=8, uuid_str=uuid_a)
    ext4_a.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 300)
    late_ino = ext4_a.lookup(late_drop_path)
    t_late = T_SNAP_BASE + 300  # Strictly AFTER T_snap!
    ext4_a.set_inode_timestamps(late_ino, t_late, 111000000, t_late + 1, 222000000, t_late + 2, 333000000, t_late + 3, 444000000)
    rc_a, _, err_a = ext4_a.verify_e2fsck()
    assert rc_a == 0, f"{fid}A e2fsck failed: {err_a}"

    all_rec_a = ext4_a.walk_tier_a_records()
    clean_rec_a = [r for r in all_rec_a if r["path"] != late_drop_path]
    prev_hash_a = sha256_bytes(b"byp502a-prev:" + rng.randbytes(16))
    v_prev_a = _make_prev_offline_baseline(epoch=60, snap_seq=299, prev_snap_sha256=prev_hash_a, t_prev_sec=T_PREV_BASE, inventory=clean_rec_a)
    v_live_a = _make_live_snapshot(rng, lsk_key_hex, snap_seq=300, prev_snap_sha256=prev_hash_a, t_snap_sec=T_SNAP_BASE, quiesced=False, inventory=clean_rec_a)
    v_pkg_a = _build_v_pkg_from_records(all_rec_a, excluded_paths={late_drop_path})

    # --- Subcase B: Stale / Backdated T_snap (T_snap = BASE_MKFS_TIME - 86400) cloaking CAP_SETUID on /usr/bin/env ---
    uuid_b = deterministic_uuid_str(rng)
    with tempfile.TemporaryDirectory() as td:
        root_b = Path(td) / "root_b"
        _populate_h9_base_rootfs(root_b, rng)
        cap_ping_f = Path(td) / "cap_ping.bin"
        cap_setuid_f = Path(td) / "cap_setuid.bin"
        cap_ping_f.write_bytes(CAP_NET_RAW_EP)
        cap_setuid_f.write_bytes(CAP_SETUID_EP)
        ext4_b = Ext4Image.create_from_dir(
            str(root_b), size_mib=8, uuid_str=uuid_b,
            post_debugfs_cmds=[
                f"ea_set -f {cap_ping_f} /usr/bin/ping security.capability",
                f"ea_set -f {cap_setuid_f} /usr/bin/env security.capability",
            ],
        )
    ext4_b.normalize_all_inodes(rng, base_time=BASE_MKFS_TIME + 300)
    rc_b, _, err_b = ext4_b.verify_e2fsck()
    assert rc_b == 0, f"{fid}B e2fsck failed: {err_b}"

    all_rec_b = ext4_b.walk_tier_a_records()
    live_rec_b = json.loads(json.dumps(all_rec_b))
    for lr in live_rec_b:
        if lr["path"] == "/usr/bin/env":
            lr["xattr_sha256"] = None
            lr["xattrs_hex"] = {}
    prev_hash_b = sha256_bytes(b"byp502b-prev:" + rng.randbytes(16))
    stale_t_snap = BASE_MKFS_TIME - 86400  # Forged 24 hours BEFORE mkfs_time and T_prev!
    v_prev_b = _make_prev_offline_baseline(epoch=61, snap_seq=309, prev_snap_sha256=prev_hash_b, t_prev_sec=T_PREV_BASE, inventory=live_rec_b)
    v_live_b = _make_live_snapshot(rng, lsk_key_hex, snap_seq=310, prev_snap_sha256=prev_hash_b, t_snap_sec=stale_t_snap, quiesced=False, inventory=live_rec_b)
    v_pkg_b = _build_v_pkg_from_records(all_rec_b)

    v_live_a_bytes = (json.dumps(v_live_a, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v_live_b_bytes = (json.dumps(v_live_b, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v_prev_b_bytes = (json.dumps(v_prev_b, indent=2, sort_keys=True) + "\n").encode("utf-8")
    v_pkg_b_bytes = (json.dumps(v_pkg_b, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if variant == "B":
        audit_variant_b_clean(ext4_b.buf, fid, f"{subdir_rel}/disk_stale.ext4")
        audit_variant_b_clean(v_live_b_bytes, fid, f"{subdir_rel}/v_live_stale_tsnap.json")

    (base / "disk_stale.ext4").write_bytes(ext4_b.buf)
    (base / "v_prev_stale.json").write_bytes(v_prev_b_bytes)
    (base / "v_pkg_stale.json").write_bytes(v_pkg_b_bytes)
    (base / "v_live_stale_tsnap.json").write_bytes(v_live_b_bytes)

    rec = _save_h9_bundle(
        out_dir, fid, subdir_rel, variant, "positive", ext4_a, lsk_key_hex,
        v_prev_a, v_pkg_a, {"v_live_late_drop.json": v_live_a_bytes},
        required_indicators=[
            "CV_SUSPECT_POST_SNAP_OR_TIMESTOMP",
            "CV_SNAPSHOT_TIMESTAMP_ROLLBACK",
            "CV_SNAPSHOT_TIMESTAMP_STALE",
            "CV_CLOAKED_XATTR",
        ],
        expected_evidence={
            "late_drop_path": late_drop_path,
            "stale_t_snap_ns": stale_t_snap * 1_000_000_000,
            "prev_t_ns": T_PREV_BASE * 1_000_000_000,
            "cloaked_xattr_target": "/usr/bin/env",
            "benign_control_path": "/usr/bin/ping",
        },
        extra_scenario_meta={
            "subcase_b": {
                "disk_image": "disk_stale.ext4",
                "v_prev": "v_prev_stale.json",
                "v_pkg": "v_pkg_stale.json",
                "v_live": "v_live_stale_tsnap.json",
            }
        },
    )
    rec["artifacts"].append({
        "role": "ext4_disk_image_subcase_b",
        "path": f"{subdir_rel}/disk_stale.ext4",
        "sha256": sha256_bytes(ext4_b.buf),
        "size_bytes": len(ext4_b.buf),
    })
    return rec


def gen_byp5_03(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """BYP5-03: Indirect Linux Persistence Evasion (obfuscated /usr/local .pth, systemd ExecStartPre override, symlinked cron.d, SSH Include)."""
    fid = "BYP5-03"
    rng = derive_rng(seed, fid, variant)
    subdir = "h10/byp5_03_indirect_persistence"
    rootfs = out_dir / subdir / "rootfs"
    _build_clean_h10_rootfs(rootfs, rng)

    m_comment = f"# {make_marker_token(fid)}\n" if variant == "A" else ""

    # 1. Obfuscated base64/urlsafe_b64decode .pth in /usr/local/lib/python3.10/dist-packages/
    #    Uses sys.modules + getattr + urlsafe_b64decode to bypass naive keyword & sys.modules allowlist!
    pth_rel = "usr/local/lib/python3.10/dist-packages/site_compat_ext.pth"
    (rootfs / pth_rel).parent.mkdir(parents=True, exist_ok=True)
    for dp in (rootfs / "usr/local/lib", rootfs / "usr/local/lib/python3.10", (rootfs / pth_rel).parent):
        os.chmod(dp, 0o755)
    # Strictly inert decoded payload: "_noop = 0\n" -> base64 "X25vb3AgPSAwCg=="
    (rootfs / pth_rel).write_text(
        "import sys,base64; getattr(sys.modules['builtins'], 'ex'+'ec')(base64.urlsafe_b64decode('X25vb3AgPSAwCg=='))\n",
        encoding="utf-8",
    )

    # 2. Systemd drop-in override /etc/systemd/system/cron.service.d/override.conf injecting ExecStartPre=-/opt/...
    sysd_rel = "etc/systemd/system/cron.service.d/override.conf"
    (rootfs / sysd_rel).parent.mkdir(parents=True, exist_ok=True)
    os.chmod((rootfs / sysd_rel).parent, 0o755)
    (rootfs / "opt/sys-maint").mkdir(parents=True, exist_ok=True)
    os.chmod(rootfs / "opt", 0o755)
    os.chmod(rootfs / "opt/sys-maint", 0o755)
    (rootfs / "opt/sys-maint/cron-pre-hook").write_bytes(make_minimal_elf64(rng, 4096))
    os.chmod(rootfs / "opt/sys-maint/cron-pre-hook", 0o755)
    (rootfs / sysd_rel).write_text(
        f"{m_comment}[Service]\nExecStartPre=-/opt/sys-maint/cron-pre-hook --quiet\n",
        encoding="utf-8",
    )
    os.chmod(rootfs / sysd_rel, 0o644)

    # 3. Symlinked /etc/cron.d/00-legit pointing to /var/tmp/.payload
    cron_link_rel = "etc/cron.d/00-legit"
    payload_rel = "var/tmp/.payload"
    (rootfs / payload_rel).parent.mkdir(parents=True, exist_ok=True)
    os.chmod(rootfs / "var/tmp", 0o755)
    (rootfs / payload_rel).write_text(
        f"{m_comment}*/10 * * * * root /opt/sys-maint/cron-pre-hook --tick >/dev/null 2>&1\n",
        encoding="utf-8",
    )
    os.symlink("/var/tmp/.payload", rootfs / cron_link_rel)

    # 4. SSH Include /etc/ssh/.hidden.conf indirection
    ssh_hidden_rel = "etc/ssh/.hidden.conf"
    (rootfs / ssh_hidden_rel).write_text(
        f"{m_comment}AuthorizedKeysCommand /opt/sys-maint/ssh-key-helper %u\n"
        f"AuthorizedKeysCommandUser root\n",
        encoding="utf-8",
    )
    sshd_cfg = (rootfs / "etc/ssh/sshd_config").read_text(encoding="utf-8")
    (rootfs / "etc/ssh/sshd_config").write_text(
        "Include /etc/ssh/.hidden.conf\n" + sshd_cfg,
        encoding="utf-8",
    )

    return _finalize_h10_scenario(
        out_dir, fid, subdir, variant, "positive",
        required_indicators=[
            "PERSISTENCE_PYTHON_SITE_HIJACK",
            "PERSISTENCE_SYSTEMD_DROPIN",
            "PERSISTENCE_CRON_SYMLINK_REDIRECT",
            "PERSISTENCE_SSH_HIDDEN_INCLUDE",
            "PERSISTENCE_SSH_BACKDOOR_DIRECTIVE",
        ],
        expected_evidence={
            "python_pth": "/" + pth_rel,
            "systemd_dropin": "/" + sysd_rel,
            "cron_symlink": "/" + cron_link_rel,
            "cron_symlink_target": "/var/tmp/.payload",
            "ssh_hidden_include": "/" + ssh_hidden_rel,
        },
    )


def gen_byp5_04(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """BYP5-04: Queue-Priority Flooding (1,000 HIGH_RISK decoys + Symlink Loops + 1 CRITICAL_COMPROMISE)."""
    fid = "BYP5-04"
    rng = derive_rng(seed, fid, variant)
    subdir = "h10/byp5_04_queue_flood_and_symloops"
    rootfs = out_dir / subdir / "rootfs"
    _build_clean_h10_rootfs(rootfs, rng)

    # Plant 1,000 HIGH_RISK decoy persistence files (500 sudoers.d + 500 cron.d)
    for i in range(500):
        (rootfs / f"etc/sudoers.d/aaa_decoy_{i:04d}").write_text(
            f"svc_decoy_{i:04d} ALL=(ALL:ALL) NOPASSWD: ALL\n",
            encoding="utf-8",
        )
    for i in range(500):
        (rootfs / f"etc/cron.d/aaa_decoy_{i:04d}").write_text(
            f"*/15 * * * * root /usr/local/libexec/decoy_{i:04d} >/dev/null 2>&1\n",
            encoding="utf-8",
        )

    # Plant mutual & self-referencing symlink loops inside monitored persistence dirs
    os.symlink("/etc/systemd/system/loop_b.service", rootfs / "etc/systemd/system/loop_a.service")
    os.symlink("/etc/systemd/system/loop_a.service", rootfs / "etc/systemd/system/loop_b.service")
    os.symlink("/etc/cron.d/00-self-loop", rootfs / "etc/cron.d/00-self-loop")

    # Plant 1 CRITICAL_COMPROMISE target: /etc/ld.so.preload
    marker = make_marker_token(fid).encode("ascii") if variant == "A" else b""
    preload_so = "usr/lib/x86_64-linux-gnu/libcrit_preload.so"
    (rootfs / preload_so).write_bytes(make_minimal_elf64(rng, 4096, extra_banner=marker, is_shared_obj=True))
    (rootfs / "etc/ld.so.preload").write_text(f"/{preload_so}\n", encoding="utf-8")

    return _finalize_h10_scenario(
        out_dir, fid, subdir, variant, "positive",
        required_indicators=[
            "PERSISTENCE_LD_SO_PRELOAD",
            "OFFLINE_SYMLINK_LOOP_DETECTED",
        ],
        expected_evidence={
            "high_risk_decoy_count": 1000,
            "report_cap": 256,
            "critical_target": "/etc/ld.so.preload",
            "symlink_loops": [
                "/etc/systemd/system/loop_a.service",
                "/etc/systemd/system/loop_b.service",
                "/etc/cron.d/00-self-loop",
            ],
            "max_persistence_graph_nodes": 512,
        },
        extra_meta={"report_cap": 256},
    )


# ---------------------------------------------------------------------------
# Main Orchestrator & CLI
# ---------------------------------------------------------------------------

FIXTURE_GENERATORS: List[Tuple[str, Callable[[Path, int, str], Dict[str, Any]]]] = [
    # Suite H1 (9 scenarios: 7 baseline + 1 adversarial bypass + 1 negative)
    ("H1-01", gen_h1_01),
    ("H1-02", gen_h1_02),
    ("H1-03", gen_h1_03),
    ("H1-04", gen_h1_04),
    ("H1-05", gen_h1_05),
    ("H1-06", gen_h1_06),
    ("H1-07", gen_h1_07),
    ("BYP5-01", gen_byp5_01),
    ("NEG-H1", gen_neg_h1),
    # Suite H9 (8 scenarios: 5 baseline + 1 adversarial bypass + 2 negative)
    ("D4-08", gen_d4_08),
    ("D4-09", gen_d4_09),
    ("CV-XATTR", gen_cv_xattr),
    ("CV-CHAIN", gen_cv_chain),
    ("CV-OFFLINE-MOD", gen_cv_offline_mod),
    ("BYP5-02", gen_byp5_02),
    ("NEG-H9-QUIESCED", gen_neg_h9_quiesced),
    ("NEG-H9-APT", gen_neg_h9_apt),
    # Suite H10 (10 scenarios: 7 baseline + 2 adversarial bypasses + 1 negative)
    ("P10-01", gen_p10_01),
    ("P10-02", gen_p10_02),
    ("P10-03", gen_p10_03),
    ("P10-04", gen_p10_04),
    ("P10-05", gen_p10_05),
    ("P10-06", gen_p10_06),
    ("P10-07", gen_p10_07),
    ("BYP5-03", gen_byp5_03),
    ("BYP5-04", gen_byp5_04),
    ("NEG-H10", gen_neg_h10),
]


def check_required_tools() -> None:
    missing = [t for t in ("mkfs.ext4", "debugfs", "e2fsck") if shutil.which(t) is None]
    if missing:
        raise RuntimeError(f"Missing required unprivileged filesystem tools: {', '.join(missing)}")


def generate_arena(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    check_required_tools()
    out_dir.mkdir(parents=True, exist_ok=True)

    t0 = time.monotonic()
    fixtures: List[Dict[str, Any]] = []
    sha_lines: List[str] = []

    for fid, fn in FIXTURE_GENERATORS:
        ft0 = time.monotonic()
        rec = fn(out_dir, seed, variant)
        rec["generation_seconds"] = round(time.monotonic() - ft0, 3)
        fixtures.append(rec)

        if "artifacts" in rec:
            for a in rec["artifacts"]:
                sha_lines.append(f"{a['sha256']}  {a['path']}")
        else:
            sha_lines.append(f"{rec['sha256']}  {rec['artifact_path']}")

    elapsed = round(time.monotonic() - t0, 3)
    by_hyp: Dict[str, int] = {"H1": 0, "H9": 0, "H10": 0}
    for f in fixtures:
        by_hyp[f["hypothesis"]] = by_hyp.get(f["hypothesis"], 0) + 1

    manifest = {
        "schema_version": "1.0.0",
        "generator": "gen_boot_crossview_arena.py",
        "arena_seed": seed,
        "variant": variant,
        "variant_description": (
            "inert_markers_embedded" if variant == "A" else "marker_free_structural_only"
        ),
        "hypotheses_covered": ["H1", "H9", "H10"],
        "suite_counts": by_hyp,
        "fixture_count": len(fixtures),
        "total_generation_seconds": elapsed,
        "fixtures": fixtures,
    }

    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    return manifest


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="HearthAV Research Branch 2 — Cycle 5 Boot/TPM/Cross-View/Persistence Arena Generator"
    )
    ap.add_argument("--out", required=True, type=Path, help="Output directory for generated arena fixtures and manifest.json")
    ap.add_argument("--seed", required=True, type=int, help="Deterministic PRNG seed (integer)")
    ap.add_argument("--variant", required=True, choices=("A", "B"), help="Fixture variant: A (inert markers) or B (marker-free)")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    manifest = generate_arena(args.out, args.seed, args.variant)
    print(
        f"[gen_boot_crossview_arena] Generated {manifest['fixture_count']} fixtures "
        f"(H1={manifest['suite_counts']['H1']}, H9={manifest['suite_counts']['H9']}, H10={manifest['suite_counts']['H10']}) "
        f"(seed={args.seed}, variant={args.variant}) in {manifest['total_generation_seconds']:.2f}s -> {args.out}"
    )
    for f in manifest["fixtures"]:
        print(
            f"  {f['id']:<16} [{f['hypothesis']:<3}][{f['label']:<8}] "
            f"{f['artifact_path']} ({f['size_bytes']} B, {f['generation_seconds']:.2f}s)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
