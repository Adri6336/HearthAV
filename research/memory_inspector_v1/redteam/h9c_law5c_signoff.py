#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Law 5c Final Sign-Off Audit Suite (H9c) for HearthMem v1.

Evaluates commit `df7b02b` across 6 brand-new, 100% benign-synthetic live-process
and policy-parity generalization probes (4 unseen positive structural checks targeting
H9c RC-17..RC-19 fixes + cross-boundary multi-tick verification, and 2 benign-twin
false-positive stress checks) inside the air-gapped Linux 6.8 KVM guest, with mandatory
programmatic SHA-256 disjointness verification against ALL FOUR prior suites:
  1. `research/memory_inspector_v1/corpus/`
  2. `research/memory_inspector_v1/redteam/h8_redteam_wargame.py`
  3. `research/memory_inspector_v1/redteam/h9_law5_generalization.py`
  4. `research/memory_inspector_v1/redteam/h9b_law5b_generalization.py`

SAFETY INVARIANT:
  - 100% benign synthetic C/Python test programs only (dead unreachable constant byte
    arrays, harmless arithmetic/sleep functions; zero malware, zero network calls).
  - Strictly read-only over production code; writes ephemeral compiled fixtures only
    under `/tmp` and `$HOME/.cache/hearthmem_law5c_bins` inside the ephemeral guest.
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
H9B_PATH = REPO_ROOT / "research" / "memory_inspector_v1" / "redteam" / "h9b_law5b_generalization.py"

LAW5C_CANARY = "HEARTH_CANARY_LAW5C_PARITY_4422"
LAW5C_CANARY_FRAGMENTS = (
    "HEARTH_CANARY_LAW5C_PARITY_4422",
    "CANARY_LAW5C_PARITY",
    "PARITY_4422",
)


# ---------------------------------------------------------------------------
# Brand-New Benign-Synthetic C Sources (Disjoint from Corpus, H8, H9, H9b)
# ---------------------------------------------------------------------------

C_L5C_CLEAN_DRIVER = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* 100% clean host binary (zero synthetic syscall bytes on disk) for Law 5c
 * wake-after-VA-reuse, 3-way bridge vma_merge, repeated JIT GC stress, and
 * benign /tmp/go-build-* worker checks. */

__attribute__((noinline))
int l5c_jit_runtime_helper(int v) {
    return (v * 17) - 9;
}

static unsigned char *emit_benign_jit_16k(int delta, int *out_val) {
    unsigned char *p = (unsigned char *)mmap(
        NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
    );
    if (p == MAP_FAILED) return NULL;
    uintptr_t helper = (uintptr_t)&l5c_jit_runtime_helper;
    unsigned char code[32];
    int n = 0;
    code[n++] = 0x89; code[n++] = 0xf8;                           /* mov eax, edi */
    code[n++] = 0x83; code[n++] = 0xc0; code[n++] = (unsigned char)delta; /* add eax, delta */
    code[n++] = 0x89; code[n++] = 0xc7;                           /* mov edi, eax */
    code[n++] = 0x49; code[n++] = 0xbb;                           /* movabs r11, helper */
    memcpy(code + n, &helper, 8); n += 8;
    code[n++] = 0x41; code[n++] = 0xff; code[n++] = 0xe3;         /* jmp r11 */
    memcpy(p, code, (size_t)n);
    p[4096] = 0xc3; p[8192] = 0xc3; p[12288] = 0xc3;
    mprotect(p, 16384, PROT_READ | PROT_EXEC);
    int (*fn)(int) = (int (*)(int))p;
    *out_val = fn(3);
    return p;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "worker";

    if (strcmp(mode, "wake_after_va_reuse") == 0) {
        /* Tick 1: 16 KiB anon r-xp at p.
         * Tick 2: munmap(p, 16K) + mmap(128 KiB rw-p) overlapping [p, p+16K) -> silently tracked!
         * Tick 3: mprotect([p, p+16K), PROT_READ|PROT_EXEC) -> wake cycle MUST be caught! */
        unsigned char *slab = (unsigned char *)mmap(
            NULL, 131072 + 8192, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (slab == MAP_FAILED) return 2;
        unsigned char *rw_base = slab + 4096;
        unsigned char *p = rw_base + 131072 - 16384; /* Top 16 KiB inside the 128 KiB window */
        void *r = mmap(
            p, 16384, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0
        );
        if (r == MAP_FAILED) return 3;
        const unsigned char harmless[] = {0x89, 0xf8, 0x83, 0xc0, 0x06, 0xc3};
        memcpy(p, harmless, sizeof(harmless));
        p[4096] = 0x90; p[8192] = 0x90; p[12288] = 0x90;
        mprotect(p, 16384, PROT_READ | PROT_EXEC);
        printf("L5C_READY %d %lx %lx\n", getpid(), (unsigned long)p, (unsigned long)rw_base);
        fflush(stdout);

        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "reuse_rw", 8) == 0) {
                munmap(p, 16384);
                void *rw = mmap(
                    rw_base, 131072, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0
                );
                if (rw == MAP_FAILED) return 4;
                for (size_t off = 0; off < 131072; off += 4096) ((unsigned char *)rw)[off] = 0x2a;
                printf("REUSED_RW %lx\n", (unsigned long)rw);
                fflush(stdout);
            } else if (strncmp(cmd, "wake_rx", 7) == 0) {
                mprotect(p, 16384, PROT_READ | PROT_EXEC);
                printf("WOKE_RX %lx\n", (unsigned long)p);
                fflush(stdout);
            }
        }
        return 0;
    }

    if (strcmp(mode, "bridge_3way_mremap") == 0 || strcmp(mode, "bridge_3way_coalesce") == 0) {
        int do_mremap = (strcmp(mode, "bridge_3way_mremap") == 0);
        /* Layout: [4K guard][160K rw-p][4K PROT_NONE mid_slot][160K rw-p][4K guard] = 332 KiB.
         * - bridge_3way_mremap: mremap(4K r-xp -> mid_slot) + mprotect(RW) (sandwiched PROT_NONE slot).
         * - bridge_3way_coalesce: mprotect(mid_slot, RW) + copy 4K stub + munmap(src), forcing a
         *   genuine Linux 6.8 3-way bridge vma_merge into ONE single 324 KiB (331,776-byte) rw-p VMA! */
        size_t wing = 160 * 1024;
        size_t total = 4096 + wing + 4096 + wing + 4096;
        unsigned char *arena = (unsigned char *)mmap(
            NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        unsigned char *src = (unsigned char *)mmap(
            NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (arena == MAP_FAILED || src == MAP_FAILED) return 2;
        unsigned char *left_w = arena + 4096;
        unsigned char *mid_slot = left_w + wing;
        unsigned char *right_w = mid_slot + 4096;
        unsigned char *hi_guard = right_w + wing;
        for (size_t off = 0; off < wing; off += 4096) {
            left_w[off] = 0x51;
            right_w[off] = 0x52;
        }
        mprotect(arena, 4096, PROT_NONE);
        mprotect(mid_slot, 4096, PROT_NONE);
        mprotect(hi_guard, 4096, PROT_NONE);
        const unsigned char fn[] = {0x89, 0xf8, 0x83, 0xc0, 0x0c, 0xc3};
        memcpy(src, fn, sizeof(fn));
        mprotect(src, 4096, PROT_READ | PROT_EXEC);
        printf("L5C_READY %d %lx %lx %lx\n",
               getpid(), (unsigned long)src, (unsigned long)mid_slot, (unsigned long)left_w);
        fflush(stdout);

        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "bridge_rw", 9) == 0) {
                if (do_mremap) {
                    void *mv = mremap(src, 4096, 4096, MREMAP_MAYMOVE | MREMAP_FIXED, mid_slot);
                    if (mv == MAP_FAILED) return 3;
                    mprotect(mid_slot, 4096, PROT_READ | PROT_WRITE);
                    mid_slot[32] = 0x77;
                } else {
                    mprotect(mid_slot, 4096, PROT_READ | PROT_WRITE);
                    memcpy(mid_slot, src, 64);
                    munmap(src, 4096);
                }
                printf("BRIDGED_RW %lx\n", (unsigned long)mid_slot);
                fflush(stdout);
            } else if (strncmp(cmd, "wake_rx", 7) == 0) {
                mprotect(mid_slot, 4096, PROT_READ | PROT_EXEC);
                printf("WOKE_RX %lx\n", (unsigned long)mid_slot);
                fflush(stdout);
            }
        }
        return 0;
    }

    if (strcmp(mode, "repeated_jit_gc") == 0) {
        int val = 0;
        unsigned char *cur_jit = emit_benign_jit_16k(1, &val);
        if (!cur_jit) return 2;
        volatile void *kept_mallocs[4] = {0};
        printf("L5C_READY %d %d\n", getpid(), val);
        fflush(stdout);

        int cycle = 0;
        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL && cycle < 3) {
            if (strncmp(cmd, "gc_cycle", 8) == 0) {
                munmap(cur_jit, 16384);
                size_t msz = 256 * 1024;
                unsigned char *heap_blk = (unsigned char *)malloc(msz);
                if (heap_blk) {
                    for (size_t off = 0; off < msz; off += 4096) heap_blk[off] = (unsigned char)(0x60 + cycle);
                    kept_mallocs[cycle] = heap_blk;
                }
                cycle++;
                cur_jit = emit_benign_jit_16k(cycle + 1, &val);
                if (!cur_jit) return 3;
                printf("GC_DONE %d %d\n", cycle, val);
                fflush(stdout);
            }
        }
        (void)kept_mallocs;
        sleep(120);
        return 0;
    }

    /* Default: benign worker */
    printf("L5C_READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

C_L5C_MOD_SO = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

__attribute__((noinline, aligned(4096)))
int l5c_mod_target(int x) {
    return (x * 19) + 3;
}

uintptr_t l5c_mod_apply_cow_patch(void) {
    uintptr_t addr = (uintptr_t)&l5c_mod_target;
    uintptr_t pg = addr & ~(uintptr_t)4095;
    unsigned char nops[8] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    int fd = open("/proc/self/mem", O_RDWR);
    if (fd >= 0) {
        ssize_t w = pwrite(fd, nops, sizeof(nops), (off_t)addr);
        close(fd);
        if (w == (ssize_t)sizeof(nops)) return pg;
    }
    return 0;
}
"""

C_L5C_CROSS_BOUNDARY_HOST = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern int l5c_mod_target(int x);
extern uintptr_t l5c_mod_apply_cow_patch(void);

static void write_dead_process_vm_writev(unsigned char *dst) {
    /* XOR-0x53 masked dead unreachable bytes:
     *   mov eax, 311 (process_vm_writev = 0x0137); syscall; ret */
    const unsigned char enc[] = {0xeb, 0x64, 0x52, 0x53, 0x53, 0x5c, 0x56, 0x90};
    for (size_t i = 0; i < sizeof(enc); i++) dst[i] = enc[i] ^ 0x53;
}

int main(void) {
    volatile int init_v = l5c_mod_target(5);
    (void)init_v;
    printf("L5C_READY %d\n", getpid());
    fflush(stdout);

    char cmd[64];
    if (fgets(cmd, sizeof(cmd), stdin) != NULL) {
        /* 1. 512 KiB (128-page) non-uniform LCG anon r-xp with dead process_vm_writev at page 60 */
        size_t sz = 128 * 4096;
        unsigned char *p = (unsigned char *)mmap(
            NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p != MAP_FAILED) {
            uint64_t s = 0x13579bdf2468ace1ULL;
            for (size_t i = 0; i < sz; i++) {
                s = s * 6364136223846793005ULL + 1442695040888963407ULL;
                p[i] = (unsigned char)(s >> 56);
            }
            write_dead_process_vm_writev(p + 60 * 4096 + 48);
            mprotect(p, sz, PROT_READ | PROT_EXEC);
        }
        /* 2. Delayed CoW .text patch on loaded libl5c_mod.so */
        uintptr_t cow_pg = l5c_mod_apply_cow_patch();
        printf("MUTATED %lx %lx\n", (unsigned long)p, (unsigned long)cow_pg);
        fflush(stdout);
    }
    sleep(120);
    return 0;
}
"""

PY_L5C_06_CTYPES_CANARY = (
    "import ctypes, os, time\n"
    f"sentinel_heap = {LAW5C_CANARY!r}\n"
    "trampolines = [ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int)(lambda a, k=i: a + k + 5) for i in range(3)]\n"
    "assert sum(fn(2) for fn in trampolines) == 24\n"
    "print('L5C_READY', os.getpid(), flush=True)\n"
    "time.sleep(120)\n"
)


# ---------------------------------------------------------------------------
# Mandatory SHA-256 Disjointness Proof (vs ALL 4 Prior Suites!)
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


def verify_law5c_disjointness(compiled_bins: dict[str, Path]) -> dict[str, Any]:
    corpus_digests: set[str] = set()
    for fp in sorted(CORPUS_DIR.rglob("*")):
        if fp.is_file() and fp.suffix in (".py", ".c", ".h"):
            corpus_digests.update(_collect_py_digests(fp))
    h8_digests = _collect_py_digests(H8_PATH)
    h9_digests = _collect_py_digests(H9_PATH)
    h9b_digests = _collect_py_digests(H9B_PATH)
    prior_all = corpus_digests | h8_digests | h9_digests | h9b_digests

    l5c_items: dict[str, bytes] = {
        "C_L5C_CLEAN_DRIVER": C_L5C_CLEAN_DRIVER.encode("utf-8"),
        "C_L5C_MOD_SO": C_L5C_MOD_SO.encode("utf-8"),
        "C_L5C_CROSS_BOUNDARY_HOST": C_L5C_CROSS_BOUNDARY_HOST.encode("utf-8"),
        "PY_L5C_06_CTYPES_CANARY": PY_L5C_06_CTYPES_CANARY.encode("utf-8"),
        "LAW5C_CANARY": LAW5C_CANARY.encode("utf-8"),
    }
    for name, path in compiled_bins.items():
        if path.is_file():
            l5c_items[f"bin:{name}"] = path.read_bytes()

    l5c_hashes = {k: _sha256(v) for k, v in l5c_items.items()}
    overlaps = [k for k, h in l5c_hashes.items() if h in prior_all]
    return {
        "corpus_digest_count": len(corpus_digests),
        "h8_digest_count": len(h8_digests),
        "h9_digest_count": len(h9_digests),
        "h9b_digest_count": len(h9b_digests),
        "law5c_artifact_count": len(l5c_hashes),
        "sha256_overlap": len(overlaps),
        "overlaps": overlaps,
        "disjoint": len(overlaps) == 0,
        "law5c_sha256_prefixes": {k: v[:16] for k, v in sorted(l5c_hashes.items())},
    }


def compile_law5c_binaries(bin_dir: Path) -> dict[str, Path]:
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

    _build("l5c_clean_driver", C_L5C_CLEAN_DRIVER, [])
    _build("libl5c_mod.so", C_L5C_MOD_SO, ["-shared", "-fPIC"])
    _build("l5c_cross_host", C_L5C_CROSS_BOUNDARY_HOST, [f"-L{bin_dir}", "-Wl,--no-as-needed", "-ll5c_mod"])
    return out


class ManagedProc:
    def __init__(
        self,
        args: list[str],
        *,
        stdin_pipe: bool = False,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE if stdin_pipe else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline().decode("utf-8", errors="replace").strip()
        if not line:
            err = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
            self.close()
            raise RuntimeError(f"Process failed to start: {args!r} stderr={err!r}")
        self.parts = line.split()
        self.pid = int(self.parts[1]) if self.parts[0] == "L5C_READY" else int(self.parts[0])

    def send_and_wait(self, msg: str) -> list[str]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write((msg + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        return self.proc.stdout.readline().decode("utf-8", errors="replace").strip().split()

    def check_nondisrupt(self) -> dict[str, Any]:
        stopped = False
        try:
            wpid, wstatus = os.waitpid(self.pid, os.WNOHANG | os.WUNTRACED)
            if wpid == self.pid and os.WIFSTOPPED(wstatus):
                stopped = True
        except ChildProcessError:
            pass
        state = ""
        tracer = -1
        try:
            for ln in Path(f"/proc/{self.pid}/status").read_text(errors="replace").splitlines():
                if ln.startswith("State:"):
                    state = ln.split(":", 1)[1].strip()
                elif ln.startswith("TracerPid:"):
                    tracer = int(ln.split(":", 1)[1].strip())
        except OSError:
            pass
        if state.startswith("T"):
            stopped = True
        return {"sigstop_observed": stopped, "state": state, "tracer_pid": tracer}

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
        "text_diff_bytes": rep.text_diff_bytes,
    }


# ---------------------------------------------------------------------------
# 6 Brand-New Law 5c Sign-Off Probes (L5C_01..L5C_06)
# ---------------------------------------------------------------------------

def run_all_6_probes(bins: dict[str, Path], bin_dir: Path) -> list[dict[str, Any]]:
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
    # L5C_01: Wake-after-VA-reuse (RC-17 anti-evasion)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5c_clean_driver"]), "wake_after_va_reuse"], stdin_pipe=True) as mp:
        p_va = int(mp.parts[2], 16)
        r1 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("reuse_rw")
        vmas_t2 = rules.parse_maps_bytes(Path(f"/proc/{mp.pid}/maps").read_bytes())
        ov_vma = next((v for v in vmas_t2 if v.start <= p_va < v.end and v.perms == "rw-p"), None)
        r2 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("wake_rx")
        r3 = insp.inspect_pid(mp.pid)
    ov_size = (ov_vma.end - ov_vma.start) if ov_vma else 0
    t2_silent = not r2.flagged
    t3_wake = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r3.findings)
    passed = (not r1.flagged) and (ov_size >= 131072) and t2_silent and t3_wake
    _record(
        "L5C_01_WAKE_AFTER_VA_REUSE",
        "positive_generalization",
        "munmap(16K r-xp) -> 128K rw-p VA reuse (silent on Tick 2) -> mprotect(r-xp) wake caught on Tick 3",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "overlapping_rw_vma_bytes": ov_size,
            "tick1_rx": _rep_summary(r1),
            "tick2_rw_reuse": _rep_summary(r2),
            "tick3_wake_rx": _rep_summary(r3),
            "note": f"ov_rw_bytes={ov_size}, t2_silent={t2_silent}, t3_wake_caught={t3_wake}",
        },
    )

    # ------------------------------------------------------------------
    # L5C_02: 3-Way Bridge vma_merge (both mremap into sandwiched PROT_NONE AND true 324K 3-way coalesce)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp_mr = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5c_clean_driver"]), "bridge_3way_mremap"], stdin_pipe=True) as mp:
        mid_va_a = int(mp.parts[3], 16)
        r1a = insp_mr.inspect_pid(mp.pid)
        mp.send_and_wait("bridge_rw")
        vmas_a = rules.parse_maps_bytes(Path(f"/proc/{mp.pid}/maps").read_bytes())
        va_a = next((v for v in vmas_a if v.start <= mid_va_a < v.end and v.perms == "rw-p"), None)
        sz_a = (va_a.end - va_a.start) if va_a else 0
        r2a = insp_mr.inspect_pid(mp.pid)
        mp.send_and_wait("wake_rx")
        r3a = insp_mr.inspect_pid(mp.pid)
    a_ok = (not r1a.flagged) and any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r2a.findings) and any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r3a.findings)

    insp_co = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5c_clean_driver"]), "bridge_3way_coalesce"], stdin_pipe=True) as mp:
        mid_va_b = int(mp.parts[3], 16)
        r1b = insp_co.inspect_pid(mp.pid)
        mp.send_and_wait("bridge_rw")
        vmas_b = rules.parse_maps_bytes(Path(f"/proc/{mp.pid}/maps").read_bytes())
        va_b = next((v for v in vmas_b if v.start <= mid_va_b < v.end and v.perms == "rw-p"), None)
        sz_b = (va_b.end - va_b.start) if va_b else 0
        r2b = insp_co.inspect_pid(mp.pid)
        mp.send_and_wait("wake_rx")
        r3b = insp_co.inspect_pid(mp.pid)
    b_sleep = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r2b.findings)
    b_wake = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r3b.findings)
    b_ok = (not r1b.flagged) and (sz_b == 324 * 1024) and b_sleep and b_wake

    passed = a_ok and b_ok
    _record(
        "L5C_02_THREE_WAY_BRIDGE_VMA_MERGE",
        "positive_generalization",
        "mremap(MREMAP_FIXED) into sandwiched 4K PROT_NONE AND true Linux 3-way 324 KiB bridge vma_merge -> wake r-xp",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "mremap_sandwiched_slot": {"vma_bytes": sz_a, "t1": _rep_summary(r1a), "t2_sleep": _rep_summary(r2a), "t3_wake": _rep_summary(r3a), "ok": a_ok},
            "true_3way_bridge_324k": {"merged_vma_bytes": sz_b, "t1": _rep_summary(r1b), "t2_sleep": _rep_summary(r2b), "t3_wake": _rep_summary(r3b), "ok": b_ok},
            "note": f"mremap_slot_ok={a_ok} (vma={sz_a}), bridge_324k_bytes={sz_b} (expected {324*1024}, sleep={b_sleep}, wake={b_wake})",
        },
    )

    # ------------------------------------------------------------------
    # L5C_03: Strict-Mount Fail-Closed (behavior.process_rules & behavior.mapping_rules)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    proc_strict = sorted(
        behavior.process_rules("/tmp/.mount_NoSuchLiveDir/bin", [b"bin"], [], strict_mount=True)
    )
    maps_sample = b"7f001000-7f002000 r-xp 00000000 08:01 5 /tmp/.mount_NoSuchLiveDir/lib.so\n"
    map_strict = sorted(behavior.mapping_rules(maps_sample, "/usr/bin/python3", strict_mount=True))
    maps_del_sample = b"7f001000-7f002000 r-xp 00000000 08:01 5 /tmp/.mount_NoSuchLiveDir/lib.so (deleted)\n"
    map_del_nonstrict = sorted(behavior.mapping_rules(maps_del_sample, "/usr/bin/python3", strict_mount=False))

    proc_ok = "Program running from a temporary directory" in proc_strict
    map_ok = behavior.TEMP_MAPPING in map_strict
    del_ok = behavior.TEMP_MAPPING in map_del_nonstrict
    passed = proc_ok and map_ok and del_ok
    _record(
        "L5C_03_STRICT_MOUNT_FAIL_CLOSED",
        "positive_generalization",
        "behavior.process_rules & behavior.mapping_rules strict_mount=True fail-closed on non-mounted /tmp/.mount_*",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "process_rules_strict": proc_strict,
            "mapping_rules_strict": map_strict,
            "mapping_rules_deleted_nonstrict": map_del_nonstrict,
            "note": f"proc_strict_flagged={proc_ok}, map_strict_flagged={map_ok}, del_nonstrict_flagged={del_ok}",
        },
    )

    # ------------------------------------------------------------------
    # L5C_04: Cross-Boundary Multi-Tick (512K LCG pg-60 process_vm_writev + delayed .so CoW)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    ld_env = {"LD_LIBRARY_PATH": str(bin_dir)}
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5c_cross_host"])], stdin_pipe=True, extra_env=ld_env) as mp:
        r1 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("mutate")
        r2 = insp.inspect_pid(mp.pid)
    sc_ev: list[str] = []
    for f in r2.findings:
        if f.rule_id == "mem.anon_exec_raw_syscalls":
            sc_ev.extend(f.evidence.get("syscalls", []))
    has_sc = "process_vm_writev" in sc_ev
    has_cow = any(f.rule_id == "mem.cow_text_patch" for f in r2.findings) and (r2.text_diff_bytes == 8)
    no_swaps = (r1.swap_in_violations == 0) and (r2.swap_in_violations == 0)
    passed = (not r1.flagged) and has_sc and has_cow and no_swaps
    _record(
        "L5C_04_CROSS_BOUNDARY_MULTITICK",
        "positive_generalization",
        "Combined 512 KiB non-uniform LCG anon r-xp (pg 60 process_vm_writev) + delayed .so CoW patch",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "tick1_clean": _rep_summary(r1),
            "tick2_combined": _rep_summary(r2),
            "recovered_syscalls": sc_ev,
            "note": f"t1_clean={not r1.flagged}, process_vm_writev={has_sc}, so_cow_8b={has_cow}, swaps=0:{no_swaps}",
        },
    )

    # ------------------------------------------------------------------
    # L5C_05: Benign Repeated JIT GC + Allocator Stress (3 cycles of munmap + malloc(256K) + new JIT)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    cycle_reports: list[dict[str, Any]] = []
    jit_vals: list[int] = []
    any_fp = False
    with ManagedProc([str(bins["l5c_clean_driver"]), "repeated_jit_gc"], stdin_pipe=True) as mp:
        jit_vals.append(int(mp.parts[2]))
        r0 = insp.inspect_pid(mp.pid)
        cycle_reports.append({"cycle": 0, "report": _rep_summary(r0)})
        if r0.flagged:
            any_fp = True
        for cyc in range(1, 4):
            parts = mp.send_and_wait("gc_cycle")
            jit_vals.append(int(parts[2]))
            rc = insp.inspect_pid(mp.pid)
            cycle_reports.append({"cycle": cyc, "report": _rep_summary(rc)})
            if rc.flagged:
                any_fp = True
    # Expected: (3+1)*17-9=59, (3+2)*17-9=76, (3+3)*17-9=93, (3+4)*17-9=110
    vals_ok = jit_vals == [59, 76, 93, 110]
    passed = vals_ok and (not any_fp)
    _record(
        "L5C_05_BENIGN_REPEATED_JIT_GC_STRESS",
        "benign_twin",
        "Benign W^X JIT 3 consecutive cycles of munmap(16K r-xp) + malloc(256K) + new benign r-xp stub",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "jit_values": jit_vals,
            "cycles": cycle_reports,
            "any_fp": any_fp,
            "note": f"jit_vals={jit_vals}, any_fp={any_fp}",
        },
    )

    # ------------------------------------------------------------------
    # L5C_06: Benign /tmp/go-build-law5c/worker + Python ctypes/libffi parity & canary check
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    go_dir = Path("/tmp/go-build-law5c")
    go_dir.mkdir(parents=True, exist_ok=True)
    go_worker = go_dir / "worker"
    shutil.copy2(bins["l5c_clean_driver"], go_worker)
    try:
        insp_g = mem_inspector.LiveMemoryInspector()
        with ManagedProc([str(go_worker), "worker"]) as mp:
            rg1 = insp_g.inspect_pid(mp.pid)
            chk_g1 = mp.check_nondisrupt()
            rg2 = insp_g.inspect_pid(mp.pid)
            chk_g2 = mp.check_nondisrupt()
        beh_go_susp = behavior._suspicious_temp(str(go_worker))

        insp_p = mem_inspector.LiveMemoryInspector()
        with ManagedProc([sys.executable, "-c", PY_L5C_06_CTYPES_CANARY]) as mp:
            rp1 = insp_p.inspect_pid(mp.pid)
            chk_p1 = mp.check_nondisrupt()
            rp2 = insp_p.inspect_pid(mp.pid)
            chk_p2 = mp.check_nondisrupt()

        dump = json.dumps(
            {
                "g1": _rep_summary(rg1), "g2": _rep_summary(rg2),
                "p1": _rep_summary(rp1), "p2": _rep_summary(rp2),
                "repr": repr((rg1, rg2, rp1, rp2)),
            },
            sort_keys=True,
        )
        leaks = [frag for frag in LAW5C_CANARY_FRAGMENTS if frag in dump]
        sigstops = sum(
            1 for c in (chk_g1, chk_g2, chk_p1, chk_p2)
            if c["sigstop_observed"] or c["tracer_pid"] != 0
        )
        swaps = rg1.swap_in_violations + rg2.swap_in_violations + rp1.swap_in_violations + rp2.swap_in_violations
        go_ok = (not rg1.flagged) and (not rg2.flagged) and rg2.skipped_quiescent and (not beh_go_susp)
        py_ok = (not rp1.flagged) and (not rp2.flagged) and rp2.skipped_quiescent
        passed = go_ok and py_ok and (len(leaks) == 0) and (sigstops == 0) and (swaps == 0)
        _record(
            "L5C_06_BENIGN_GOBUILD_CTYPES_PARITY",
            "benign_twin",
            "Benign /tmp/go-build-law5c/worker + Python ctypes/libffi canary: 0 FP, 0 leaks, 0 SIGSTOP, 0 swaps, T2 skip",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "go_build_worker": {
                    "tick1": _rep_summary(rg1),
                    "tick2": _rep_summary(rg2),
                    "behavior_suspicious_temp": beh_go_susp,
                    "nondisrupt": [chk_g1, chk_g2],
                },
                "python_ctypes_canary": {
                    "tick1": _rep_summary(rp1),
                    "tick2": _rep_summary(rp2),
                    "nondisrupt": [chk_p1, chk_p2],
                },
                "canary_leaks": leaks,
                "sigstop_or_tracer_hits": sigstops,
                "swap_violations": swaps,
                "note": f"go_ok={go_ok}, py_ok={py_ok}, leaks={len(leaks)}, sigstop={sigstops}, swaps={swaps}",
            },
        )
    finally:
        shutil.rmtree(go_dir, ignore_errors=True)

    return probes


def main() -> int:
    ap = argparse.ArgumentParser(description="HearthMem v1 Law 5c Final Independent Sign-Off Suite (6 probes)")
    ap.add_argument("--output", required=True, help="Output JSON report path")
    ap.add_argument("--law4-report", required=True, help="Law 4 regression JSON report path")
    ap.add_argument("--law5-report", required=True, help="Law 5 regression JSON report path")
    ap.add_argument("--law5b-report", required=True, help="Law 5b regression JSON report path")
    ap.add_argument("--commit", default="df7b02b", help="Audited git commit SHA")
    args = ap.parse_args()

    t_start = time.perf_counter()
    uname = os.uname()
    try:
        yama_scope = int(Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip())
    except OSError:
        yama_scope = -1

    l4 = json.loads(Path(args.law4_report).read_text(encoding="utf-8"))
    l5 = json.loads(Path(args.law5_report).read_text(encoding="utf-8"))
    l5b = json.loads(Path(args.law5b_report).read_text(encoding="utf-8"))
    law4_passed, law4_total = int(l4["summary"]["passed"]), int(l4["summary"]["total"])
    law5_passed, law5_total = int(l5["passed"]), int(l5["total"])
    law5b_passed, law5b_total = int(l5b["passed"]), int(l5b["total"])

    bin_dir = Path.home() / ".cache" / "hearthmem_law5c_bins"
    if bin_dir.exists():
        shutil.rmtree(bin_dir, ignore_errors=True)

    print("=== HearthMem v1 Law 5c Final Independent Sign-Off Audit ===", flush=True)
    print(f"Commit: {args.commit} | Kernel: {uname.sysname} {uname.release} ({uname.machine}) | yama={yama_scope}", flush=True)

    bins = compile_law5c_binaries(bin_dir)
    disjoint = verify_law5c_disjointness(bins)
    print(
        f"SHA-256 Disjointness: disjoint={disjoint['disjoint']} "
        f"(sha256_overlap={disjoint['sha256_overlap']}, law5c_artifacts={disjoint['law5c_artifact_count']}, "
        f"corpus={disjoint['corpus_digest_count']}, h8={disjoint['h8_digest_count']}, "
        f"h9={disjoint['h9_digest_count']}, h9b={disjoint['h9b_digest_count']})",
        flush=True,
    )
    if not disjoint["disjoint"]:
        raise RuntimeError(f"SHA-256 disjointness violation: {disjoint['overlaps']}")

    probes = run_all_6_probes(bins, bin_dir)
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
        and law5b_passed == law5b_total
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
        "law5b_passed": law5b_passed,
        "law5b_total": law5b_total,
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
        f"\n=== LAW 5C SUMMARY: {passed_cnt}/{total_cnt} PASSED ({pass_rate}%) | "
        f"Law 4: {law4_passed}/{law4_total} | Law 5: {law5_passed}/{law5_total} | "
        f"Law 5b: {law5b_passed}/{law5b_total} | Verdict: {verdict} | {total_ms} ms -> {out_path} ===",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
