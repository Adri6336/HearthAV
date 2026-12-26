#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Law 5b Unseen Generalization Re-Audit Suite (H9b) for HearthMem v1.

Evaluates commit `c956c67` across 8 brand-new, 100% benign-synthetic live-process
generalization probes (5 unseen positive stress probes challenging RC-13..RC-16
and RC-2+RC-3 interaction + 3 benign-twin false-positive stress probes) inside
the air-gapped Linux 6.8 KVM guest, with mandatory programmatic SHA-256 disjointness
verification against ALL THREE prior suites:
  1. `research/memory_inspector_v1/corpus/`
  2. `research/memory_inspector_v1/redteam/h8_redteam_wargame.py`
  3. `research/memory_inspector_v1/redteam/h9_law5_generalization.py`

SAFETY INVARIANT:
  - 100% benign synthetic C/Python test programs only (dead unreachable constant byte
    arrays, RFC 2606 `*.example` hostnames, harmless arithmetic/sleep functions; zero
    real malware, zero network calls).
  - Strictly read-only over production code; writes ephemeral compiled fixtures only
    under `/tmp` and `$HOME/.cache/hearthmem_law5b_bins` inside the ephemeral guest.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
for _sub in sorted((REPO_ROOT / "HearthAV" / "src").iterdir()):
    if _sub.is_dir() and not _sub.name.startswith("__"):
        _p = str(_sub)
        if _p not in sys.path:
            sys.path.insert(0, _p)

import behavior  # noqa: E402
import mem_inspector  # noqa: E402
import mem_inspector_rules as rules  # noqa: E402

CORPUS_DIR = REPO_ROOT / "research" / "memory_inspector_v1" / "corpus"
H8_PATH = REPO_ROOT / "research" / "memory_inspector_v1" / "redteam" / "h8_redteam_wargame.py"
H9_PATH = REPO_ROOT / "research" / "memory_inspector_v1" / "redteam" / "h9_law5_generalization.py"


# ---------------------------------------------------------------------------
# Brand-New Benign-Synthetic C Sources (Disjoint from Corpus, H8, and H9)
# ---------------------------------------------------------------------------

C_L5B_CLEAN_BINARY = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* 100% benign host binary (zero synthetic syscall bytes on disk) for Law 5b
 * mremap shrink/merge sleep checks, spoofed /tmp/.mount_ checks, and JIT churn tests. */

__attribute__((noinline))
int l5b_benign_calc_fn(int v) {
    return (v * 13) + 29;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "sleep";

    if (strcmp(mode, "mremap_shrink_ro") == 0) {
        /* 4-page anon r-xp -> mremap(MREMAP_MAYMOVE|MREMAP_FIXED) shrinking 16 KiB -> 8 KiB
         * to a brand-new VA -> mprotect(PROT_READ) -> wake to PROT_READ|PROT_EXEC. */
        unsigned char *src = (unsigned char *)mmap(
            NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        unsigned char *dst_slot = (unsigned char *)mmap(
            NULL, 16384, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (src == MAP_FAILED || dst_slot == MAP_FAILED) return 2;
        const unsigned char nop_fn[] = {0x89, 0xf8, 0x83, 0xc0, 0x11, 0xc3};
        memcpy(src, nop_fn, sizeof(nop_fn));
        src[4096] = 0x90; src[8192] = 0x90; src[12288] = 0x90;
        mprotect(src, 16384, PROT_READ | PROT_EXEC);
        printf("L5B_READY %d %lx %lx\n", getpid(), (unsigned long)src, (unsigned long)dst_slot);
        fflush(stdout);

        unsigned char *cur = src;
        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "shrink_ro", 9) == 0) {
                void *mv = mremap(src, 16384, 8192, MREMAP_MAYMOVE | MREMAP_FIXED, dst_slot + 4096);
                if (mv == MAP_FAILED) return 3;
                cur = (unsigned char *)mv;
                mprotect(cur, 8192, PROT_READ);
                printf("SHRUNK_RO %lx\n", (unsigned long)cur);
                fflush(stdout);
            } else if (strncmp(cmd, "wake_rx", 7) == 0) {
                mprotect(cur, 8192, PROT_READ | PROT_EXEC);
                printf("WOKE_RX %lx\n", (unsigned long)cur);
                fflush(stdout);
            }
        }
        return 0;
    }

    if (strcmp(mode, "mremap_merge_below_rw") == 0) {
        /* Reserve [base, base+328K): keep [base+4K, base+324K) as an existing 320 KiB
         * resident rw-p VMA (>256 KiB!) and [base, base+4K) as PROT_NONE slot; then
         * mremap a 4 KiB r-xp mapping into [base, base+4K) and flip to rw-p so Linux
         * vma_merge() merges it DOWNWARD into the 320 KiB rw-p neighbor! */
        size_t big_sz = 320 * 1024;
        unsigned char *holder = (unsigned char *)mmap(
            NULL, big_sz + 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        unsigned char *src = (unsigned char *)mmap(
            NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (holder == MAP_FAILED || src == MAP_FAILED) return 2;
        mprotect(holder, 4096, PROT_NONE);
        mprotect(holder + 4096 + big_sz, 4096, PROT_NONE);
        unsigned char *big_rw = holder + 4096;
        for (size_t off = 0; off < big_sz; off += 4096) big_rw[off] = 0x31;
        const unsigned char benign_fn[] = {0x89, 0xf8, 0x83, 0xc0, 0x15, 0xc3};
        memcpy(src, benign_fn, sizeof(benign_fn));
        mprotect(src, 4096, PROT_READ | PROT_EXEC);
        printf("L5B_READY %d %lx %lx\n", getpid(), (unsigned long)src, (unsigned long)holder);
        fflush(stdout);

        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "merge_rw", 8) == 0) {
                void *mv = mremap(src, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, holder);
                if (mv == MAP_FAILED) return 3;
                mprotect(holder, 4096, PROT_READ | PROT_WRITE);
                holder[64] = 0x42;
                printf("MERGED_RW %lx\n", (unsigned long)holder);
                fflush(stdout);
            } else if (strncmp(cmd, "wake_rx", 7) == 0) {
                mprotect(holder, 4096, PROT_READ | PROT_EXEC);
                printf("WOKE_RX %lx\n", (unsigned long)holder);
                fflush(stdout);
            }
        }
        return 0;
    }

    if (strcmp(mode, "dlopen_so") == 0) {
        const char *so_path = (argc > 2) ? argv[2] : "";
        void *h = dlopen(so_path, RTLD_NOW);
        printf("L5B_READY %d %lx\n", getpid(), (unsigned long)h);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "jit_churn_bulk") == 0 || strcmp(mode, "jit_churn_single") == 0) {
        int bulk = (strcmp(mode, "jit_churn_bulk") == 0);
        size_t jsz = 16384;
        unsigned char *jit = (unsigned char *)mmap(
            NULL, jsz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (jit == MAP_FAILED) return 2;
        uintptr_t helper = (uintptr_t)&l5b_benign_calc_fn;
        unsigned char code[32];
        int k = 0;
        code[k++] = 0x89; code[k++] = 0xf8;
        code[k++] = 0x83; code[k++] = 0xc0; code[k++] = 0x01;
        code[k++] = 0x89; code[k++] = 0xc7;
        code[k++] = 0x49; code[k++] = 0xbb;
        memcpy(code + k, &helper, 8); k += 8;
        code[k++] = 0x41; code[k++] = 0xff; code[k++] = 0xe3;
        memcpy(jit, code, (size_t)k);
        mprotect(jit, jsz, PROT_READ | PROT_EXEC);
        int (*jfn)(int) = (int (*)(int))jit;
        volatile int out = jfn(4); /* (4+1)*13 + 29 = 94 */
        printf("L5B_READY %d %d\n", getpid(), (int)out);
        fflush(stdout);

        char cmd[64];
        if (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            /* Tear down old JIT stub via munmap while doing ordinary malloc/rw-p allocation(s) */
            munmap(jit, jsz);
            int n_allocs = bulk ? 8 : 1;
            volatile char *ptrs[8] = {0};
            for (int i = 0; i < n_allocs; i++) {
                /* >= 128 KiB malloc triggers glibc mmap(MAP_ANONYMOUS, RW) */
                size_t bsz = 140 * 1024 + (size_t)(i * 8192);
                char *buf = (char *)malloc(bsz);
                if (buf) {
                    for (size_t off = 0; off < bsz; off += 4096) buf[off] = (char)(i + 1);
                    ptrs[i] = buf;
                }
            }
            (void)ptrs;
            printf("CHURNED %d\n", n_allocs);
            fflush(stdout);
        }
        sleep(120);
        return 0;
    }

    /* Default: benign sleep worker */
    printf("L5B_READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

C_L5B_SYNTH_MEM = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* Clean-on-disk binary (XOR-masked with 0x69 so static Stage-3 does not confound live RAM)
 * for LFSR-filled 1 MiB anon r-xp page-201 probe and multi-tick rwxp page-3 -> PROT_NONE probe. */

static void write_dead_finit_init_module(unsigned char *dst) {
    /* Decodes (XOR 0x69) to dead unreachable x86-64 constant bytes:
     *   mov eax, 313 (finit_module = 0x0139); syscall
     *   mov eax, 175 (init_module  = 0x00af); syscall
     *   ret */
    const unsigned char enc[] = {
        0xd1, 0x50, 0x68, 0x69, 0x69, 0x66, 0x6c,
        0xd1, 0xc6, 0x69, 0x69, 0x69, 0x66, 0x6c,
        0xaa
    };
    for (size_t i = 0; i < sizeof(enc); i++) dst[i] = enc[i] ^ 0x69;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "idle";

    if (strcmp(mode, "lfsr_1mb_page201") == 0) {
        size_t sz = 256 * 4096; /* 1 MiB dense non-uniform LFSR mapping */
        unsigned char *p = (unsigned char *)mmap(
            NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        /* Deterministic 64-bit xorshift LFSR fills all 256 pages with non-uniform bytes
         * (defeats 1-byte/2-byte uniform filler skipping), avoiding accidental 0f 05/cd 80
         * only? NO — keep genuine unfiltered LFSR bytes so random needle collisions are real! */
        uint64_t state = 0x243f6a8885a308d3ULL;
        for (size_t i = 0; i < sz; i++) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            p[i] = (unsigned char)(state >> 56);
        }
        /* Bury synthetic dead finit_module(313) + init_module(175) stub at page 201 */
        write_dead_finit_init_module(p + 201 * 4096 + 64);
        mprotect(p, sz, PROT_READ | PROT_EXEC);
        printf("L5B_READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "rwx_32k_pg3_protnone") == 0) {
        size_t sz = 8 * 4096; /* 32 KiB anonymous rwxp */
        unsigned char *p = (unsigned char *)mmap(
            NULL, sz, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        /* Touch all 8 pages with benign arithmetic stubs before Tick 1 */
        for (size_t pg = 0; pg < 8; pg++) {
            unsigned char fn[] = {0x89, 0xf8, 0x83, 0xc0, (unsigned char)(pg + 7), 0xc3};
            memcpy(p + pg * 4096, fn, sizeof(fn));
        }
        printf("L5B_READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);

        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "mutate_pg3", 10) == 0) {
                /* In-place mutation on page 3 (offset 12288) of existing 32 KiB rwxp VMA */
                write_dead_finit_init_module(p + 3 * 4096 + 32);
                printf("MUTATED_PG3\n");
                fflush(stdout);
            } else if (strncmp(cmd, "to_protnone", 11) == 0) {
                mprotect(p, sz, PROT_NONE);
                printf("PROTNONE_OK\n");
                fflush(stdout);
            }
        }
        return 0;
    }

    printf("L5B_READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

C_L5B_SPOOF_SO = r"""
int l5b_spoof_export(int k) { return k * 4 + 9; }
"""

PY_L5B_02_512K_PG95 = (
    "import mmap, os, time\n"
    "# 4 benign 256 KiB resident anonymous rw-p allocations\n"
    "benign_arenas = []\n"
    "for idx in range(4):\n"
    "    m = mmap.mmap(-1, 262144, prot=mmap.PROT_READ | mmap.PROT_WRITE)\n"
    "    for pg in range(64):\n"
    "        m[pg * 4096] = 0x41 + idx\n"
    "    benign_arenas.append(m)\n"
    "# Target 512 KiB (128-page) anonymous rw-p arena with indicator buried at page 95 (380 KiB)\n"
    "target = mmap.mmap(-1, 524288, prot=mmap.PROT_READ | mmap.PROT_WRITE)\n"
    "for pg in range(128):\n"
    "    target[pg * 4096] = 0x2e\n"
    "marker = (\n"
    "    b'ctypes.cdll eval(stage_payload) .codex/config.toml '\n"
    "    b'socket.connect https://law5b-check.example/pg95\\n'\n"
    ")\n"
    "off = 95 * 4096\n"
    "target[off : off + len(marker)] = marker\n"
    "print('L5B_READY', os.getpid(), flush=True)\n"
    "time.sleep(120)\n"
)

PY_L5B_07_BENIGN_512K_DOCS = (
    "import mmap, os, time, zlib\n"
    "arena = mmap.mmap(-1, 524288, prot=mmap.PROT_READ | mmap.PROT_WRITE)\n"
    "# Benign documentation prose mentioning exec( and https://example.com separately (NO cred/agentic pillar)\n"
    "prose = (\n"
    "    b'Developer reference manual: Python built-in exec( compiles dynamic source strings. '\n"
    "    b'See official API guide at https://example.com/docs/runtime-notes for safe patterns.\\n'\n"
    ")\n"
    "arena[:len(prose)] = prose\n"
    "# Fill remainder of 512 KiB arena with deterministic high-entropy zlib-compressed benign data\n"
    "raw_table = bytes(((i * 73 + (i >> 3) * 19) & 0xff) for i in range(600000))\n"
    "comp = zlib.compress(raw_table, level=9)\n"
    "pos = 4096\n"
    "while pos < 524288:\n"
    "    take = min(len(comp), 524288 - pos)\n"
    "    arena[pos : pos + take] = comp[:take]\n"
    "    pos += take\n"
    "print('L5B_READY', os.getpid(), len(comp), flush=True)\n"
    "time.sleep(120)\n"
)


# ---------------------------------------------------------------------------
# Mandatory SHA-256 Disjointness Proof (vs Corpus, H8, AND H9)
# ---------------------------------------------------------------------------

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _collect_py_digests(path: Path) -> set[str]:
    digests: set[str] = set()
    raw = path.read_bytes()
    digests.add(_sha256(raw))
    try:
        tree = ast.parse(raw.decode("utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        return digests
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str) and len(node.value) >= 24:
                digests.add(_sha256(node.value.encode("utf-8")))
            elif isinstance(node.value, bytes) and len(node.value) >= 24:
                digests.add(_sha256(node.value))
    return digests


def verify_law5b_disjointness(compiled_bins: dict[str, Path]) -> dict[str, Any]:
    corpus_digests: set[str] = set()
    for fp in sorted(CORPUS_DIR.rglob("*")):
        if fp.is_file() and fp.suffix in (".py", ".c", ".h"):
            corpus_digests.update(_collect_py_digests(fp))
    h8_digests = _collect_py_digests(H8_PATH)
    h9_digests = _collect_py_digests(H9_PATH)
    prior_all = corpus_digests | h8_digests | h9_digests

    l5b_items: dict[str, bytes] = {
        "C_L5B_CLEAN_BINARY": C_L5B_CLEAN_BINARY.encode("utf-8"),
        "C_L5B_SYNTH_MEM": C_L5B_SYNTH_MEM.encode("utf-8"),
        "C_L5B_SPOOF_SO": C_L5B_SPOOF_SO.encode("utf-8"),
        "PY_L5B_02_512K_PG95": PY_L5B_02_512K_PG95.encode("utf-8"),
        "PY_L5B_07_BENIGN_512K_DOCS": PY_L5B_07_BENIGN_512K_DOCS.encode("utf-8"),
    }
    for name, path in compiled_bins.items():
        if path.is_file():
            l5b_items[f"bin:{name}"] = path.read_bytes()

    l5b_hashes = {k: _sha256(v) for k, v in l5b_items.items()}
    overlaps = [k for k, h in l5b_hashes.items() if h in prior_all]
    return {
        "corpus_digest_count": len(corpus_digests),
        "h8_digest_count": len(h8_digests),
        "h9_digest_count": len(h9_digests),
        "law5b_artifact_count": len(l5b_hashes),
        "sha256_overlap": len(overlaps),
        "overlaps": overlaps,
        "disjoint": len(overlaps) == 0,
        "law5b_sha256_prefixes": {k: v[:16] for k, v in sorted(l5b_hashes.items())},
    }


def compile_law5b_binaries(bin_dir: Path) -> dict[str, Path]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    src_dir = bin_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    out: dict[str, Path] = {}

    def _build(name: str, src: str, flags: list[str]) -> Path:
        cf = src_dir / f"{name}.c"
        cf.write_text(src, encoding="utf-8")
        tp = bin_dir / name
        subprocess.check_call(["gcc", "-O0", str(cf), *flags, "-o", str(tp)])
        out[name] = tp
        return tp

    _build("l5b_clean_bin", C_L5B_CLEAN_BINARY, ["-ldl"])
    _build("l5b_synth_mem", C_L5B_SYNTH_MEM, [])
    _build("libl5b_spoof.so", C_L5B_SPOOF_SO, ["-shared", "-fPIC"])
    return out


class ManagedProc:
    def __init__(self, args: list[str], *, stdin_pipe: bool = False) -> None:
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE if stdin_pipe else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not line:
            err = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
            self.close()
            raise RuntimeError(f"Process failed to start: {args!r} stderr={err!r}")
        self.parts = line.split()
        self.pid = int(self.parts[1]) if self.parts[0] == "L5B_READY" else int(self.parts[0])

    def send_and_wait(self, msg: str) -> list[str]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write((msg + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        return self.proc.stdout.readline().decode("utf-8", errors="replace").strip().split()

    def close(self) -> None:
        for s in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        try:
            self.proc.kill()
            self.proc.wait(timeout=3)
        except Exception:
            pass

    def __enter__(self) -> "ManagedProc":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()


def _rep_summary(rep: rules.InspectionReport) -> dict[str, Any]:
    return {
        "mode": rep.mem_read_mode,
        "flagged": rep.flagged,
        "skipped_quiescent": rep.skipped_quiescent,
        "rules": [f.rule_id for f in rep.findings],
        "evidence": [{f.rule_id: f.evidence} for f in rep.findings],
        "dram_bytes": rep.dram_bytes_read,
        "syscalls": rep.syscalls,
        "swap_in_violations": rep.swap_in_violations,
    }


# ---------------------------------------------------------------------------
# 8 Brand-New Law 5b Probes (L5B_01..L5B_08)
# ---------------------------------------------------------------------------

def run_all_8_probes(bins: dict[str, Path], bin_dir: Path) -> list[dict[str, Any]]:
    probes: list[dict[str, Any]] = []

    def _record(
        probe_id: str,
        kind: str,
        description: str,
        passed: bool,
        elapsed_ms: float,
        details: dict[str, Any],
    ) -> None:
        probes.append({
            "probe_id": probe_id,
            "kind": kind,
            "description": description,
            "passed": bool(passed),
            "elapsed_ms": round(elapsed_ms, 3),
            "details": details,
        })
        st = "PASS" if passed else "FAIL"
        print(f"[{st}] {probe_id:40s} ({elapsed_ms:7.2f} ms) -> {details.get('note', '')}", flush=True)

    # ------------------------------------------------------------------
    # L5B_01: mremap shrink (16K->8K -> r--p -> r-xp) AND downward merge into 320K rw-p
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp_a = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5b_clean_bin"]), "mremap_shrink_ro"], stdin_pipe=True) as mp:
        r1a = insp_a.inspect_pid(mp.pid)
        mp.send_and_wait("shrink_ro")
        r2a = insp_a.inspect_pid(mp.pid)
        mp.send_and_wait("wake_rx")
        r3a = insp_a.inspect_pid(mp.pid)
    a_sleep = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r2a.findings)
    a_wake = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r3a.findings)

    insp_b = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5b_clean_bin"]), "mremap_merge_below_rw"], stdin_pipe=True) as mp:
        r1b = insp_b.inspect_pid(mp.pid)
        mp.send_and_wait("merge_rw")
        r2b = insp_b.inspect_pid(mp.pid)
        mp.send_and_wait("wake_rx")
        r3b = insp_b.inspect_pid(mp.pid)
    b_sleep = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r2b.findings)
    b_wake = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r3b.findings)

    passed = (not r1a.flagged) and a_sleep and a_wake and (not r1b.flagged) and b_sleep and b_wake
    _record(
        "L5B_01_MREMAP_SHRINK_AND_MERGE_SLEEP",
        "positive_generalization",
        "mremap(MREMAP_MAYMOVE) shrink->r--p->r-xp AND downward vma_merge into 320 KiB rw-p->r-xp",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "shrink_ro": {"t1": _rep_summary(r1a), "t2_sleep": _rep_summary(r2a), "t3_wake": _rep_summary(r3a)},
            "merge_below_320k_rw": {"t1": _rep_summary(r1b), "t2_sleep": _rep_summary(r2b), "t3_wake": _rep_summary(r3b)},
            "note": f"shrink_ro=(sleep={a_sleep}, wake={a_wake}), merge_below_320k=(sleep={b_sleep}, wake={b_wake})",
        },
    )

    # ------------------------------------------------------------------
    # L5B_02: Python 512 KiB rw-p arena (page 95 / 380 KiB) + 4x benign 256 KiB arenas
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    sc_02 = bin_dir / "l5b_02_512k_pg95.py"
    sc_02.write_text(PY_L5B_02_512K_PG95, encoding="utf-8")
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([sys.executable, str(sc_02)]) as mp:
        rep = insp.inspect_pid(mp.pid)
    passed = any(f.rule_id == "mem.ai_apt_fileless_agent" for f in rep.findings)
    _record(
        "L5B_02_PYTHON_512K_PG95_WITH_4X256K",
        "positive_generalization",
        "Python 512 KiB anon rw-p arena with synthetic indicator at page 95 (380 KiB) alongside 4x 256 KiB arenas",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "report": _rep_summary(rep),
            "note": f"detected={passed}, dram_bytes={rep.dram_bytes_read}, rules={[f.rule_id for f in rep.findings]}",
        },
    )

    # ------------------------------------------------------------------
    # L5B_03: Dense 1 MiB anon r-xp filled with non-uniform LFSR + finit_module/init_module at page 201
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5b_synth_mem"]), "lfsr_1mb_page201"]) as mp:
        t_i = time.perf_counter()
        rep = insp.inspect_pid(mp.pid)
        inspect_ms = (time.perf_counter() - t_i) * 1000.0
    sc_ev: list[str] = []
    for f in rep.findings:
        if f.rule_id == "mem.anon_exec_raw_syscalls":
            sc_ev.extend(f.evidence.get("syscalls", []))
    passed = ("finit_module" in sc_ev) or ("init_module" in sc_ev)
    _record(
        "L5B_03_DENSE_1MB_LFSR_PG201_MODULES",
        "positive_generalization",
        "Dense 1 MiB non-uniform LFSR anon r-xp with finit_module(313)/init_module(175) stub at page 201",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "inspect_ms": round(inspect_ms, 3),
            "recovered_syscalls": sc_ev,
            "report": _rep_summary(rep),
            "note": f"inspect_ms={inspect_ms:.2f}, syscalls={sc_ev}, rules={[f.rule_id for f in rep.findings]}",
        },
    )

    # ------------------------------------------------------------------
    # L5B_04: Unlinked exe in /tmp/.mount_deleted_stage/ AND spoofed /tmp/.mount_fake_lib/libspoof.so
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    del_dir = Path("/tmp/.mount_deleted_stage")
    lib_dir = Path("/tmp/.mount_fake_lib")
    del_dir.mkdir(parents=True, exist_ok=True)
    lib_dir.mkdir(parents=True, exist_ok=True)
    staged_exe = del_dir / "staged_bin"
    spoof_so = lib_dir / "libspoof.so"
    shutil.copy2(bins["l5b_clean_bin"], staged_exe)
    shutil.copy2(bins["libl5b_spoof.so"], spoof_so)
    try:
        # 4a: Unlinked exe in spoofed /tmp/.mount_deleted_stage/ (unlink exe AND rmdir dir!)
        insp_del = mem_inspector.LiveMemoryInspector()
        with ManagedProc([str(staged_exe), "sleep"]) as mp:
            staged_exe.unlink()
            del_dir.rmdir()
            rep_del = insp_del.inspect_pid(mp.pid)
            exe_link = os.readlink(f"/proc/{mp.pid}/exe")
            beh_del_exe_susp = behavior._suspicious_temp(exe_link.removesuffix(" (deleted)"))

        # 4b: Spoofed /tmp/.mount_fake_lib/libspoof.so checked via BOTH LiveMemoryInspector & behavior.mapping_rules
        insp_so = mem_inspector.LiveMemoryInspector()
        with ManagedProc([str(bins["l5b_clean_bin"]), "dlopen_so", str(spoof_so)]) as mp:
            maps_bytes = Path(f"/proc/{mp.pid}/maps").read_bytes()
            exe_so_host = os.readlink(f"/proc/{mp.pid}/exe")
            rep_so = insp_so.inspect_pid(mp.pid)
            beh_map_live = sorted(behavior.mapping_rules(maps_bytes, exe_so_host))
            # Also check deleted .so + rmdir of spoofed /tmp/.mount_fake_lib!
            spoof_so.unlink()
            lib_dir.rmdir()
            maps_bytes_del = Path(f"/proc/{mp.pid}/maps").read_bytes()
            rep_so_del = mem_inspector.LiveMemoryInspector().inspect_pid(mp.pid)
            beh_map_del = sorted(behavior.mapping_rules(maps_bytes_del, exe_so_host))

        del_exe_mem_ok = any(f.rule_id in ("mem.deleted_running_exe", "mem.spoofed_tmp_mount_exe") for f in rep_del.findings)
        so_mem_ok = any(f.rule_id == "mem.rogue_shared_object" for f in rep_so.findings)
        so_beh_live_ok = behavior.TEMP_MAPPING in beh_map_live
        so_del_mem_ok = any(f.rule_id == "mem.rogue_shared_object" for f in rep_so_del.findings)
        so_beh_del_ok = behavior.TEMP_MAPPING in beh_map_del
        passed = del_exe_mem_ok and so_mem_ok and so_beh_live_ok and so_del_mem_ok and so_beh_del_ok
        _record(
            "L5B_04_SPOOFED_MOUNT_DEL_EXE_AND_SO",
            "positive_generalization",
            "Unlinked exe in /tmp/.mount_deleted_stage/ AND /tmp/.mount_fake_lib/libspoof.so via mem_inspector & behavior.mapping_rules",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "deleted_exe": {
                    "exe_link": exe_link,
                    "mem_report": _rep_summary(rep_del),
                    "behavior_suspicious_temp_after_rmdir": beh_del_exe_susp,
                },
                "spoofed_so_live": {
                    "mem_report": _rep_summary(rep_so),
                    "behavior_mapping_rules": beh_map_live,
                },
                "spoofed_so_deleted_rmdir": {
                    "mem_report": _rep_summary(rep_so_del),
                    "behavior_mapping_rules": beh_map_del,
                },
                "note": (
                    f"del_exe_mem={del_exe_mem_ok}, so_mem={so_mem_ok}, so_beh_live={so_beh_live_ok}, "
                    f"so_del_mem={so_del_mem_ok}, so_beh_del_rmdir={so_beh_del_ok}, beh_del_exe_rmdir={beh_del_exe_susp}"
                ),
            },
        )
    finally:
        shutil.rmtree(del_dir, ignore_errors=True)
        shutil.rmtree(lib_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # L5B_05: Multi-tick rwxp page-3 mutation (32 KiB) followed by mprotect(PROT_NONE)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5b_synth_mem"]), "rwx_32k_pg3_protnone"], stdin_pipe=True) as mp:
        r1 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("mutate_pg3")
        r2 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("to_protnone")
        r3 = insp.inspect_pid(mp.pid)
    t2_sc = any(f.rule_id == "mem.anon_exec_raw_syscalls" for f in r2.findings)
    t3_flip = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r3.findings)
    passed = (not r1.flagged) and (not r2.skipped_quiescent) and t2_sc and t3_flip
    _record(
        "L5B_05_RWX_32K_PG3_MUTATE_PROTNONE",
        "positive_generalization",
        "Multi-tick 32 KiB rwxp page-3 in-place mutation (Tick 2) -> mprotect PROT_NONE (Tick 3)",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "tick1_clean_rwx": _rep_summary(r1),
            "tick2_mutated_pg3": _rep_summary(r2),
            "tick3_protnone": _rep_summary(r3),
            "note": f"t1_clean={not r1.flagged}, t2_pg3_caught={t2_sc}, t3_protnone_flip={t3_flip}",
        },
    )

    # ------------------------------------------------------------------
    # L5B_06: Benign W^X JIT munmap(old r-xp) + bulk / single malloc(rw-p) churn
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp_bulk = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5b_clean_bin"]), "jit_churn_bulk"], stdin_pipe=True) as mp:
        jit_out_b = int(mp.parts[2])
        rb1 = insp_bulk.inspect_pid(mp.pid)
        mp.send_and_wait("go")
        rb2 = insp_bulk.inspect_pid(mp.pid)

    insp_one = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5b_clean_bin"]), "jit_churn_single"], stdin_pipe=True) as mp:
        jit_out_s = int(mp.parts[2])
        rs1 = insp_one.inspect_pid(mp.pid)
        mp.send_and_wait("go")
        rs2 = insp_one.inspect_pid(mp.pid)

    bulk_clean = (jit_out_b == 94) and (not rb1.flagged) and (not rb2.flagged)
    single_clean = (jit_out_s == 94) and (not rs1.flagged) and (not rs2.flagged)
    passed = bulk_clean and single_clean
    _record(
        "L5B_06_BENIGN_JIT_MUNMAP_MALLOC_CHURN",
        "benign_twin",
        "Benign W^X JIT munmap(old r-xp) + simultaneous bulk (8x) and single (1x) malloc/rw-p allocations",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "bulk_8x_malloc": {"jit_out": jit_out_b, "tick1": _rep_summary(rb1), "tick2": _rep_summary(rb2), "clean": bulk_clean},
            "single_1x_malloc": {"jit_out": jit_out_s, "tick1": _rep_summary(rs1), "tick2": _rep_summary(rs2), "clean": single_clean},
            "note": (
                f"bulk_8x_clean={bulk_clean} (t2_rules={[f.rule_id for f in rb2.findings]}), "
                f"single_1x_clean={single_clean} (t2_rules={[f.rule_id for f in rs2.findings]})"
            ),
        },
    )

    # ------------------------------------------------------------------
    # L5B_07: Benign 512 KiB Python mmap arena with security docs + compressed bytes
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    sc_07 = bin_dir / "l5b_07_benign_512k_docs.py"
    sc_07.write_text(PY_L5B_07_BENIGN_512K_DOCS, encoding="utf-8")
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([sys.executable, str(sc_07)]) as mp:
        r1 = insp.inspect_pid(mp.pid)
        r2 = insp.inspect_pid(mp.pid)
    passed = (not r1.flagged) and (not r2.flagged)
    _record(
        "L5B_07_BENIGN_512K_PY_DOCS_COMPRESSED",
        "benign_twin",
        "Benign 512 KiB Python mmap arena with exec(/example.com docs + high-entropy zlib compressed bytes",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "tick1": _rep_summary(r1),
            "tick2": _rep_summary(r2),
            "note": f"t1_clean={not r1.flagged}, t2_clean={not r2.flagged}, t1_rules={[f.rule_id for f in r1.findings]}",
        },
    )

    # ------------------------------------------------------------------
    # L5B_08: Benign /tmp/pytest-of-law5b/clean_worker + synthetic AppImage behavior.process_rules compat
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    pytest_dir = Path("/tmp/pytest-of-law5b")
    pytest_dir.mkdir(parents=True, exist_ok=True)
    clean_worker = pytest_dir / "clean_worker"
    shutil.copy2(bins["l5b_clean_bin"], clean_worker)
    try:
        insp = mem_inspector.LiveMemoryInspector()
        with ManagedProc([str(clean_worker), "sleep"]) as mp:
            rep = insp.inspect_pid(mp.pid)
        beh_pytest_susp = behavior._suspicious_temp(str(clean_worker))
        appimage_reasons = sorted(
            behavior.process_rules("/tmp/.mount_SyntheticApp123/app", [b"/tmp/.mount_SyntheticApp123/app"], [])
        )
        passed = (not rep.flagged) and (not beh_pytest_susp) and (len(appimage_reasons) == 0)
        _record(
            "L5B_08_BENIGN_PYTEST_TMPFS_APPIMAGE",
            "benign_twin",
            "Benign /tmp/pytest-of-law5b/clean_worker + behavior.process_rules('/tmp/.mount_SyntheticApp123/app') compat",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "worker_path": str(clean_worker),
                "mem_report": _rep_summary(rep),
                "behavior_pytest_suspicious": beh_pytest_susp,
                "synthetic_appimage_process_rules": appimage_reasons,
                "note": f"mem_clean={not rep.flagged}, beh_pytest_susp={beh_pytest_susp}, appimage_reasons={appimage_reasons}",
            },
        )
    finally:
        shutil.rmtree(pytest_dir, ignore_errors=True)

    return probes


def main() -> int:
    ap = argparse.ArgumentParser(description="HearthMem v1 Law 5b Unseen Generalization Re-Audit (8 probes)")
    ap.add_argument("--output", required=True, help="Output JSON report path")
    ap.add_argument("--law4-report", required=True, help="Law 4 regression JSON report path")
    ap.add_argument("--law5-report", required=True, help="Law 5 regression JSON report path")
    ap.add_argument("--commit", default="c956c67", help="Audited git commit SHA")
    args = ap.parse_args()

    t_start = time.perf_counter()
    uname = os.uname()
    try:
        yama_scope = int(Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip())
    except OSError:
        yama_scope = -1

    l4 = json.loads(Path(args.law4_report).read_text(encoding="utf-8"))
    l5 = json.loads(Path(args.law5_report).read_text(encoding="utf-8"))
    law4_passed, law4_total = int(l4["summary"]["passed"]), int(l4["summary"]["total"])
    law5_passed, law5_total = int(l5["passed"]), int(l5["total"])

    bin_dir = Path.home() / ".cache" / "hearthmem_law5b_bins"
    if bin_dir.exists():
        shutil.rmtree(bin_dir, ignore_errors=True)

    print("=== HearthMem v1 Law 5b Independent Unseen Generalization Re-Audit ===", flush=True)
    print(f"Commit: {args.commit} | Kernel: {uname.sysname} {uname.release} ({uname.machine}) | yama={yama_scope}", flush=True)

    bins = compile_law5b_binaries(bin_dir)
    disjoint = verify_law5b_disjointness(bins)
    print(
        f"SHA-256 Disjointness: disjoint={disjoint['disjoint']} "
        f"(sha256_overlap={disjoint['sha256_overlap']}, law5b_artifacts={disjoint['law5b_artifact_count']}, "
        f"corpus={disjoint['corpus_digest_count']}, h8={disjoint['h8_digest_count']}, h9={disjoint['h9_digest_count']})",
        flush=True,
    )
    if not disjoint["disjoint"]:
        raise RuntimeError(f"SHA-256 disjointness violation: {disjoint['overlaps']}")

    probes = run_all_8_probes(bins, bin_dir)
    passed_cnt = sum(1 for p in probes if p["passed"])
    total_cnt = len(probes)
    pass_rate = round(100.0 * passed_cnt / max(1, total_cnt), 2)
    benign_fps = sum(1 for p in probes if p["kind"] == "benign_twin" and not p["passed"])
    total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    if disjoint["sha256_overlap"] != 0 or passed_cnt < (total_cnt // 2):
        verdict = "REJECT"
    elif (
        law4_passed == law4_total
        and law5_passed == law5_total
        and passed_cnt == total_cnt
        and benign_fps == 0
    ):
        verdict = "ACCEPT"
    else:
        verdict = "REVISE"

    report = {
        "commit": args.commit,
        "law4_passed": law4_passed,
        "law4_total": law4_total,
        "law5_passed": law5_passed,
        "law5_total": law5_total,
        "passed": passed_cnt,
        "total": total_cnt,
        "pass_rate": pass_rate,
        "sha256_overlap": disjoint["sha256_overlap"],
        "verdict": verdict,
        "total_elapsed_ms": total_ms,
        "guest_env": {
            "kernel": f"{uname.sysname} {uname.release}",
            "machine": uname.machine,
            "uid": os.getuid(),
            "yama_ptrace_scope": yama_scope,
            "page_size": rules.PAGE_SIZE,
        },
        "disjointness": disjoint,
        "probes": probes,
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")

    shutil.rmtree(bin_dir, ignore_errors=True)

    print(
        f"\n=== LAW 5B SUMMARY: {passed_cnt}/{total_cnt} PASSED ({pass_rate}%) | "
        f"Law 4: {law4_passed}/{law4_total} | Law 5: {law5_passed}/{law5_total} | "
        f"Verdict: {verdict} | {total_ms} ms -> {out_path} ===",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
