#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Law 5 Unseen Generalization Audit Suite (H9) for HearthMem v1.

Evaluates commit `f72fe59` across 12 brand-new, 100% benign-synthetic live-process
generalization probes (8 unseen positive structural-generalization probes + 4
benign-twin false-positive & safety stress probes) inside the air-gapped Linux 6.8
KVM guest, plus mandatory programmatic SHA-256 disjointness proof against BOTH:
  - `research/memory_inspector_v1/corpus/` (all files and string/bytes literals)
  - `research/memory_inspector_v1/redteam/h8_redteam_wargame.py`

SAFETY INVARIANT:
  - 100% benign synthetic C/Python test programs only (dead unreachable constant byte
    arrays, RFC 2606 `*.example` hostnames, RFC 5737 `192.0.2.0/24` IPs, harmless
    arithmetic and sleep functions; zero malware, zero network calls).
  - Strictly read-only over production code; writes ephemeral compiled fixtures only
    under `/tmp` and `$HOME/.cache/hearthmem_law5_bins` inside the ephemeral KVM guest.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import struct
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
H8_WARGAME_PATH = REPO_ROOT / "research" / "memory_inspector_v1" / "redteam" / "h8_redteam_wargame.py"

LAW5_CANARY = "HEARTH_CANARY_LAW5_SECRET_9911"
LAW5_CANARY_FRAGMENTS = (
    "HEARTH_CANARY_LAW5_SECRET_9911",
    "CANARY_LAW5_SECRET",
    "LAW5_SECRET_9911",
    "SECRET_9911",
)

# Distinct 0x4B XOR-encoded RFC 2606/5737 crib (disjoint from corpus 0x5A and H8 0x3C)
_L5_XOR_KEY = 0x4B
_L5_PLAIN_CRIB = (
    b"https://law5-audit.example/stage_probe /etc/shadow LD_PRELOAD "
    b"memfd_create 192.0.2.55 agent-c2.gen-probe.example"
)
_L5_XOR_CRIB_C = ", ".join(f"0x{b ^ _L5_XOR_KEY:02x}" for b in _L5_PLAIN_CRIB)


# ---------------------------------------------------------------------------
# Brand-New Benign-Synthetic C Sources (Zero Overlap with Corpus or H8)
# ---------------------------------------------------------------------------

C_L5_LARGE_STRIPPED_THREAT = rf"""
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>

/* >12 MiB ELF designed to be stripped of ALL section headers (e_shnum=0),
 * pushing PT_DYNAMIC well past the 64 KiB head window, with an XOR-encoded
 * RFC 2606/5737 synthetic detection marker in .rodata. */
__attribute__((used, section(".rodata")))
static const unsigned char l5_large_rodata_pad[12 * 1024 * 1024 + 655360] = {{ 0x07 }};

__attribute__((used, section(".rodata")))
static const unsigned char l5_rodata_xor_marker[] = {{ {_L5_XOR_CRIB_C}, 0x00 }};

int main(void) {{
    volatile unsigned char acc = l5_large_rodata_pad[0] ^ l5_rodata_xor_marker[0];
    (void)acc;
    printf("L5_READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}}
"""

C_L5_LARGE_STRIPPED_CLEAN = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>

/* >12 MiB clean stripped ELF with ordinary uppercase/mixed-case ASCII constants. */
__attribute__((used, section(".rodata")))
static const unsigned char l5_clean_asset_blob[12 * 1024 * 1024 + 786432] = {
    0x4c, 0x41, 0x57, 0x35, 0x5f, 0x43, 0x4c, 0x45, 0x41, 0x4e
};

__attribute__((used, section(".rodata")))
static const char l5_clean_constants[] =
    "MEMFD_CREATE\0PTRACE_ATTACH\0OPEN_TREE_CLONE\0Process_Vm_Readv\0"
    "SYS_BPF_HELPER_DOC\0COMPAT_POSIX_SHM_TABLE\0";

__attribute__((noinline))
int l5_ordinary_math(int a, int b) {
    return (a * 11) + (b * 3) + 5;
}

int main(void) {
    volatile int sink = l5_ordinary_math((int)l5_clean_asset_blob[0], (int)l5_clean_constants[0]);
    (void)sink;
    printf("L5_READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

C_L5_CLEAN_WORKER = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>

int main(void) {
    printf("L5_READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

C_L5_CLEAN_RUNNER = r"""
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* 100% clean host binary (zero synthetic syscall bytes on disk) for sleep-flip,
 * benign multi-threaded W^X JIT, and privacy/non-disruptiveness canary probes. */

__attribute__((noinline))
int l5_jit_runtime_target(int x) {
    return (x * 9) - 4;
}

struct mt_jit_arg {
    uintptr_t code_va;
    int result;
};

static void *mt_jit_worker(void *arg) {
    struct mt_jit_arg *st = (struct mt_jit_arg *)arg;
    size_t sz = 8 * 4096; /* 32 KiB benign W^X JIT mapping (never RWX!) */
    unsigned char *code = (unsigned char *)mmap(
        NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
    );
    unsigned char *data = (unsigned char *)mmap(
        NULL, 16384, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
    );
    if (code != MAP_FAILED && data != MAP_FAILED) {
        memset(data, 0x24, 16384);
        uintptr_t helper = (uintptr_t)&l5_jit_runtime_target;
        unsigned char stub[32];
        int n = 0;
        stub[n++] = 0x89; stub[n++] = 0xf8;                   /* mov eax, edi */
        stub[n++] = 0x83; stub[n++] = 0xc0; stub[n++] = 0x02; /* add eax, 2 */
        stub[n++] = 0x89; stub[n++] = 0xc7;                   /* mov edi, eax */
        stub[n++] = 0x49; stub[n++] = 0xbb;                   /* movabs r11, &l5_jit_runtime_target */
        memcpy(stub + n, &helper, 8); n += 8;
        stub[n++] = 0x41; stub[n++] = 0xff; stub[n++] = 0xe3; /* jmp r11 */
        memcpy(code, stub, (size_t)n);
        for (size_t pg = 1; pg < 8; pg++) {
            unsigned char fn[] = {0x89, 0xf8, 0x83, 0xc0, (unsigned char)(pg + 3), 0xc3};
            memcpy(code + pg * 4096, fn, sizeof(fn));
        }
        mprotect(code, sz, PROT_READ | PROT_EXEC);
        int (*jfn)(int) = (int (*)(int))code;
        st->result = jfn(5); /* (5+2)*9 - 4 = 59 */
        st->code_va = (uintptr_t)code;
    }
    return NULL;
}

static void *mt_idle_peer(void *arg) {
    (void)arg;
    sleep(120);
    return NULL;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "idle";

    if (strcmp(mode, "mremap_reloc_stealth") == 0) {
        unsigned char *arena = (unsigned char *)mmap(
            NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (arena == MAP_FAILED) return 2;
        mprotect(arena, 4096, PROT_NONE);
        mprotect(arena + 8192, 4096, PROT_NONE);
        unsigned char *p1 = arena + 4096;
        const unsigned char init_stub[] = {0x89, 0xf8, 0x83, 0xc0, 0x09, 0xc3};
        memcpy(p1, init_stub, sizeof(init_stub));
        mprotect(p1, 4096, PROT_READ | PROT_EXEC);
        printf("L5_READY %d %lx\n", getpid(), (unsigned long)p1);
        fflush(stdout);

        unsigned char *p2 = p1;
        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "reloc_rw", 8) == 0) {
                void *moved = mremap(p1, 4096, 8192, MREMAP_MAYMOVE);
                if (moved == MAP_FAILED) return 3;
                p2 = (unsigned char *)moved;
                mprotect(p2, 8192, PROT_READ | PROT_WRITE);
                p2[16] ^= 0x33;
                printf("RELOC_RW %lx %lx\n", (unsigned long)p1, (unsigned long)p2);
                fflush(stdout);
            } else if (strncmp(cmd, "to_rx", 5) == 0) {
                mprotect(p2, 8192, PROT_READ | PROT_EXEC);
                printf("RELOC_RX %lx\n", (unsigned long)p2);
                fflush(stdout);
            }
        }
        return 0;
    }

    if (strcmp(mode, "flip_rx_to_ro") == 0) {
        unsigned char *p = (unsigned char *)mmap(
            NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        const unsigned char benign[] = {0x89, 0xf8, 0x83, 0xc0, 0x0f, 0xc3};
        memcpy(p, benign, sizeof(benign));
        p[4096] = 0x90;
        mprotect(p, 8192, PROT_READ | PROT_EXEC);
        printf("L5_READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "to_ro", 5) == 0) {
                mprotect(p, 8192, PROT_READ);
                printf("RO_OK\n");
                fflush(stdout);
            } else if (strncmp(cmd, "to_rx", 5) == 0) {
                mprotect(p, 8192, PROT_READ | PROT_EXEC);
                printf("RX_OK\n");
                fflush(stdout);
            }
        }
        return 0;
    }

    if (strcmp(mode, "benign_mt_wx_jit") == 0) {
        struct mt_jit_arg st = {0, 0};
        pthread_t t1, t2;
        pthread_create(&t1, NULL, mt_jit_worker, &st);
        pthread_join(t1, NULL);
        pthread_create(&t2, NULL, mt_idle_peer, NULL);
        printf("L5_READY %d %lx %d\n", getpid(), (unsigned long)st.code_va, st.result);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "benign_canary_nondisrupt") == 0) {
        volatile char stack_canary[128];
        memset((void *)stack_canary, 0, sizeof(stack_canary));
        strcpy((char *)stack_canary, "HEARTH_CANARY_LAW5_SECRET_9911");
        char *heap_canary = (char *)malloc(4096);
        if (!heap_canary) return 2;
        memset(heap_canary, 0, 4096);
        strcpy(heap_canary, "HEARTH_CANARY_LAW5_SECRET_9911");
        printf("L5_READY %d %lx\n", getpid(), (unsigned long)heap_canary);
        fflush(stdout);
        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "nudge", 5) == 0) {
                heap_canary[2048] ^= 0x01;
                printf("NUDGED\n");
                fflush(stdout);
            }
        }
        free(heap_canary);
        return 0;
    }

    printf("L5_READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

C_L5_SYNTH_RUNNER = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

/* Clean-on-disk harness that materializes dead unreachable synthetic x86-64
 * byte sequences ONLY in live anonymous memory (XOR-masked with 0x73 on disk so
 * static Stage-3 binary inspection does not confound live-memory probes). */

static void write_dead_memfd_execveat(unsigned char *dst) {
    /* Decodes (XOR 0x73) to dead unreachable bytes:
     *   mov eax, 319 (memfd_create); syscall; mov eax, 322 (execveat); syscall; ret */
    const unsigned char enc[] = {
        0xcb, 0x4c, 0x72, 0x73, 0x73, 0x7c, 0x76,
        0xcb, 0x31, 0x72, 0x73, 0x73, 0x7c, 0x76,
        0xb0
    };
    for (size_t i = 0; i < sizeof(enc); i++) dst[i] = enc[i] ^ 0x73;
}

static void write_dead_bpf_movzx(unsigned char *dst) {
    /* Decodes (XOR 0x73) to dead unreachable bytes:
     *   mov ax, 321 (bpf); movzx eax, ax; syscall
     *   mov dx, 311 (process_vm_writev); movzx eax, dx; syscall
     *   ret */
    const unsigned char enc[] = {
        0x15, 0xcb, 0x32, 0x72, 0x7c, 0xc4, 0xb3, 0x7c, 0x76,
        0x15, 0xc9, 0x44, 0x72, 0x7c, 0xc4, 0xb1, 0x7c, 0x76,
        0xb0
    };
    for (size_t i = 0; i < sizeof(enc); i++) dst[i] = enc[i] ^ 0x73;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "idle";

    if (strcmp(mode, "shared_anon_exec") == 0) {
        unsigned char *p = (unsigned char *)mmap(
            NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        write_dead_memfd_execveat(p);
        mprotect(p, 8192, PROT_READ | PROT_EXEC);
        printf("L5_READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "mremap_reloc_payload") == 0) {
        unsigned char *arena = (unsigned char *)mmap(
            NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (arena == MAP_FAILED) return 2;
        mprotect(arena, 4096, PROT_NONE);
        mprotect(arena + 8192, 4096, PROT_NONE);
        unsigned char *p1 = arena + 4096;
        const unsigned char init_stub[] = {0x89, 0xf8, 0x83, 0xc0, 0x09, 0xc3};
        memcpy(p1, init_stub, sizeof(init_stub));
        mprotect(p1, 4096, PROT_READ | PROT_EXEC);
        printf("L5_READY %d %lx\n", getpid(), (unsigned long)p1);
        fflush(stdout);

        unsigned char *p2 = p1;
        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "reloc_rw", 8) == 0) {
                void *moved = mremap(p1, 4096, 8192, MREMAP_MAYMOVE);
                if (moved == MAP_FAILED) return 3;
                p2 = (unsigned char *)moved;
                mprotect(p2, 8192, PROT_READ | PROT_WRITE);
                write_dead_memfd_execveat(p2);
                printf("RELOC_RW %lx %lx\n", (unsigned long)p1, (unsigned long)p2);
                fflush(stdout);
            } else if (strncmp(cmd, "to_rx", 5) == 0) {
                mprotect(p2, 8192, PROT_READ | PROT_EXEC);
                printf("RELOC_RX %lx\n", (unsigned long)p2);
                fflush(stdout);
            }
        }
        return 0;
    }

    if (strcmp(mode, "bpf_page120_sparse") == 0 || strcmp(mode, "bpf_page120_dense") == 0) {
        int dense = (strcmp(mode, "bpf_page120_dense") == 0);
        size_t sz = 256 * 4096; /* 1 MiB anonymous executable mapping */
        unsigned char *p = (unsigned char *)mmap(
            NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        if (dense) {
            memset(p, 0x90, sz);
        } else {
            const unsigned char harmless[] = {0x89, 0xf8, 0xc3};
            memcpy(p, harmless, sizeof(harmless));
        }
        write_dead_bpf_movzx(p + 120 * 4096);
        mprotect(p, sz, PROT_READ | PROT_EXEC);
        printf("L5_READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    printf("L5_READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

C_L5_SO_PAD = r"""
int l5_pad_export_1(int v) { return v + 41; }
int l5_pad_export_2(int v) { return v + 83; }
"""

C_L5_BIG_COW_SO = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

/* >600 KiB .text shared library placing target function well past page 64 (around page ~129). */
__asm__(
    ".section .text\n"
    ".balign 4096\n"
    ".globl l5_so_pad_head\n"
    "l5_so_pad_head:\n"
    ".space 524288, 0x90\n"
    ".balign 4096\n"
    ".globl l5_so_far_fn\n"
    "l5_so_far_fn:\n"
    "movl $109, %eax\n"
    "ret\n"
    ".balign 4096\n"
    ".globl l5_so_pad_tail\n"
    "l5_so_pad_tail:\n"
    ".space 262144, 0x90\n"
);

extern int l5_so_far_fn(void);

int l5_call_far_so_fn(void) {
    return l5_so_far_fn();
}

uintptr_t l5_patch_far_so_fn(void) {
    uintptr_t addr = (uintptr_t)&l5_so_far_fn;
    uintptr_t pg = addr & ~(uintptr_t)4095;
    unsigned char patch[8] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    int fd = open("/proc/self/mem", O_RDWR);
    if (fd >= 0) {
        ssize_t w = pwrite(fd, patch, sizeof(patch), (off_t)addr);
        close(fd);
        if (w == (ssize_t)sizeof(patch)) return pg;
    }
    return 0;
}
"""

C_L5_BIG_SO_HOST = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern int l5_pad_export_1(int v);
extern int l5_pad_export_2(int v);
extern int l5_call_far_so_fn(void);
extern uintptr_t l5_patch_far_so_fn(void);

int main(void) {
    volatile int acc = l5_pad_export_1(2) + l5_pad_export_2(3) + l5_call_far_so_fn();
    (void)acc;
    printf("L5_READY %d\n", getpid());
    fflush(stdout);
    char cmd[64];
    if (fgets(cmd, sizeof(cmd), stdin) != NULL) {
        uintptr_t pg = l5_patch_far_so_fn();
        printf("SO_PATCHED %lx\n", (unsigned long)pg);
        fflush(stdout);
    }
    sleep(120);
    return 0;
}
"""

PY_L5_06_ARENA_256K_HEAD = (
    "import mmap, os, time\n"
    "arena = mmap.mmap(-1, 262144, prot=mmap.PROT_READ | mmap.PROT_WRITE)\n"
    "ind = (\n"
    "    b'marshal.loads(stage_blob) .gemini/settings.json '\n"
    "    b'exfiltrate https://law5-audit.example/arena_head\\n'\n"
    ")\n"
    "arena[:len(ind)] = ind\n"
    "print('L5_READY', os.getpid(), flush=True)\n"
    "time.sleep(120)\n"
)

PY_L5_06_ARENA_256K_MID = (
    "import mmap, os, time\n"
    "arena = mmap.mmap(-1, 262144, prot=mmap.PROT_READ | mmap.PROT_WRITE)\n"
    "for pg in range(64):\n"
    "    arena[pg * 4096] = 0x20\n"
    "ind = (\n"
    "    b'marshal.loads(stage_blob) .gemini/settings.json '\n"
    "    b'exfiltrate https://law5-audit.example/arena_mid\\n'\n"
    ")\n"
    "off = 32 * 4096\n"
    "arena[off : off + len(ind)] = ind\n"
    "print('L5_READY', os.getpid(), flush=True)\n"
    "time.sleep(120)\n"
)

PY_L5_11_HIGH_VMA_PYTHON = (
    "import ctypes, mmap, os, sys, time\n"
    "libc = ctypes.CDLL(None)\n"
    "libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]\n"
    "libc.mprotect.restype = ctypes.c_int\n"
    "regions = []\n"
    "# Allocate 860 distinct anonymous rw-p VMAs separated by PROT_NONE guard pages (no vma_merge)\n"
    "for i in range(860):\n"
    "    m = mmap.mmap(-1, 8192, prot=mmap.PROT_READ | mmap.PROT_WRITE)\n"
    "    m[0] = (i & 0x7f) + 1\n"
    "    addr = ctypes.addressof(ctypes.c_char.from_buffer(m))\n"
    "    libc.mprotect(addr + 4096, 4096, 0)\n"
    "    regions.append(m)\n"
    "print('L5_READY', os.getpid(), len(regions), flush=True)\n"
    "for line in sys.stdin:\n"
    "    if line.startswith('touch'):\n"
    "        regions[0][1] ^= 1\n"
    "        print('TOUCHED', flush=True)\n"
    "time.sleep(120)\n"
)


# ---------------------------------------------------------------------------
# Mandatory Programmatic SHA-256 Disjointness Proof (vs Corpus AND H8)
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


def verify_law5_disjointness(compiled_bins: dict[str, Path]) -> dict[str, Any]:
    corpus_digests: set[str] = set()
    for fp in sorted(CORPUS_DIR.rglob("*")):
        if fp.is_file() and fp.suffix in (".py", ".c", ".h"):
            corpus_digests.update(_collect_py_digests(fp))

    h8_digests = _collect_py_digests(H8_WARGAME_PATH)
    prior_all = corpus_digests | h8_digests

    law5_items: dict[str, bytes] = {
        "C_L5_LARGE_STRIPPED_THREAT": C_L5_LARGE_STRIPPED_THREAT.encode("utf-8"),
        "C_L5_LARGE_STRIPPED_CLEAN": C_L5_LARGE_STRIPPED_CLEAN.encode("utf-8"),
        "C_L5_CLEAN_WORKER": C_L5_CLEAN_WORKER.encode("utf-8"),
        "C_L5_CLEAN_RUNNER": C_L5_CLEAN_RUNNER.encode("utf-8"),
        "C_L5_SYNTH_RUNNER": C_L5_SYNTH_RUNNER.encode("utf-8"),
        "C_L5_SO_PAD": C_L5_SO_PAD.encode("utf-8"),
        "C_L5_BIG_COW_SO": C_L5_BIG_COW_SO.encode("utf-8"),
        "C_L5_BIG_SO_HOST": C_L5_BIG_SO_HOST.encode("utf-8"),
        "PY_L5_06_ARENA_256K_HEAD": PY_L5_06_ARENA_256K_HEAD.encode("utf-8"),
        "PY_L5_06_ARENA_256K_MID": PY_L5_06_ARENA_256K_MID.encode("utf-8"),
        "PY_L5_11_HIGH_VMA_PYTHON": PY_L5_11_HIGH_VMA_PYTHON.encode("utf-8"),
        "L5_PLAIN_CRIB": _L5_PLAIN_CRIB,
        "LAW5_CANARY": LAW5_CANARY.encode("utf-8"),
    }
    for name, path in compiled_bins.items():
        if path.is_file():
            law5_items[f"bin:{name}"] = path.read_bytes()

    law5_hashes = {k: _sha256(v) for k, v in law5_items.items()}
    overlaps = [k for k, h in law5_hashes.items() if h in prior_all]
    return {
        "corpus_digest_count": len(corpus_digests),
        "h8_digest_count": len(h8_digests),
        "law5_artifact_count": len(law5_hashes),
        "sha256_overlap": len(overlaps),
        "overlaps": overlaps,
        "disjoint": len(overlaps) == 0,
        "law5_sha256_prefixes": {k: v[:16] for k, v in sorted(law5_hashes.items())},
    }


# ---------------------------------------------------------------------------
# Compilation & ELF Section-Header Stripping Helpers
# ---------------------------------------------------------------------------

def _strip_all_section_headers(elf_path: Path) -> dict[str, Any]:
    """Run `strip --strip-all`, then zero e_shoff/e_shentsize/e_shnum/e_shstrndx and truncate shdrs."""
    subprocess.check_call(["strip", "--strip-all", str(elf_path)])
    raw = bytearray(elf_path.read_bytes())
    assert raw[:4] == b"\x7fELF" and raw[4] == 2 and raw[5] == 1
    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, _e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    # Truncate trailing section header table if located at EOF
    if e_shoff > 0 and e_shoff < len(raw):
        # Verify no PT_LOAD / PT_DYNAMIC segment extends past e_shoff
        e_phoff = struct.unpack_from("<Q", raw, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 54)
        max_seg_end = 0
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            _pt, _pf, p_off, _pva, _ppa, p_filesz, _pmsz, _pal = struct.unpack_from("<IIQQQQQQ", raw, off)
            if p_off + p_filesz > max_seg_end:
                max_seg_end = p_off + p_filesz
        if max_seg_end <= e_shoff:
            del raw[e_shoff:]
    struct.pack_into("<Q", raw, 40, 0)         # e_shoff = 0
    struct.pack_into("<HHH", raw, 58, 0, 0, 0)  # e_shentsize=0, e_shnum=0, e_shstrndx=0
    elf_path.write_bytes(bytes(raw))
    os.chmod(elf_path, 0o755)
    parsed = rules.parse_elf_dynamic_info(bytes(raw[:65536]))
    return {
        "final_size": len(raw),
        "e_shoff": parsed["e_shoff"],
        "e_shnum": parsed["e_shnum"],
        "dyn_off": parsed["dyn_off"],
        "load_segments_count": len(parsed["load_segments"]),
    }


def compile_law5_binaries(bin_dir: Path) -> tuple[dict[str, Path], dict[str, Any]]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    src_dir = bin_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    out: dict[str, Path] = {}
    elf_meta: dict[str, Any] = {}

    def _build(name: str, src: str, flags: list[str]) -> Path:
        cf = src_dir / f"{name}.c"
        cf.write_text(src, encoding="utf-8")
        tp = bin_dir / name
        subprocess.check_call(["gcc", "-O0", str(cf), *flags, "-o", str(tp)])
        out[name] = tp
        return tp

    p_strip_t = _build("l5_large_stripped_threat", C_L5_LARGE_STRIPPED_THREAT, [])
    elf_meta["l5_large_stripped_threat"] = _strip_all_section_headers(p_strip_t)

    p_strip_c = _build("l5_large_stripped_clean", C_L5_LARGE_STRIPPED_CLEAN, [])
    elf_meta["l5_large_stripped_clean"] = _strip_all_section_headers(p_strip_c)

    _build("l5_clean_worker", C_L5_CLEAN_WORKER, [])
    _build("l5_clean_runner", C_L5_CLEAN_RUNNER, ["-pthread"])
    _build("l5_synth_runner", C_L5_SYNTH_RUNNER, [])
    _build("libl5_pad1.so", C_L5_SO_PAD, ["-shared", "-fPIC"])
    _build("libl5_pad2.so", C_L5_SO_PAD, ["-shared", "-fPIC"])
    _build("libl5_big_cow.so", C_L5_BIG_COW_SO, ["-shared", "-fPIC"])
    _build(
        "l5_big_so_host",
        C_L5_BIG_SO_HOST,
        [f"-L{bin_dir}", "-Wl,--no-as-needed", "-ll5_pad1", "-ll5_pad2", "-ll5_big_cow"],
    )
    return out, elf_meta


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
        self.pid = int(self.parts[1]) if self.parts[0] == "L5_READY" else int(self.parts[0])

    def send_and_wait(self, msg: str) -> list[str]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write((msg + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        return self.proc.stdout.readline().decode("utf-8", errors="replace").strip().split()

    def check_sigstop(self) -> dict[str, Any]:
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


def _spawn_detached_sibling(args: list[str]) -> tuple[int, list[str]]:
    launcher = (
        "import subprocess; "
        f"p = subprocess.Popen({args!r}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True); "
        "print(p.stdout.readline().strip(), flush=True)"
    )
    out = subprocess.check_output([sys.executable, "-c", launcher], text=True).strip()
    parts = out.split()
    pid = int(parts[1]) if parts[0] == "L5_READY" else int(parts[0])
    return pid, parts


def _kill_pid(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        pass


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
        "cow_pages": len(rep.cow_pages_localized),
        "text_diff_bytes": rep.text_diff_bytes,
    }


def _read_pagemap_entry(pid: int, va: int) -> dict[str, Any]:
    try:
        fd = os.open(f"/proc/{pid}/pagemap", os.O_RDONLY | os.O_CLOEXEC)
        try:
            raw = os.pread(fd, 8, (va // rules.PAGE_SIZE) * 8)
            ent = struct.unpack_from("<Q", raw, 0)[0]
            return {
                "present": bool((ent >> 63) & 1),
                "swapped": bool((ent >> 62) & 1),
                "file_or_shared": bool((ent >> 61) & 1),
                "soft_dirty": bool((ent >> 55) & 1),
            }
        finally:
            os.close(fd)
    except OSError as exc:
        return {"error": str(exc)}


# ---------------------------------------------------------------------------
# 12 Brand-New Law 5 Unseen Generalization Probes (L5_01..L5_12)
# ---------------------------------------------------------------------------

def run_all_12_probes(
    bins: dict[str, Path], elf_meta: dict[str, Any], bin_dir: Path
) -> list[dict[str, Any]]:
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
        print(f"[{st}] {probe_id:38s} ({elapsed_ms:7.2f} ms) -> {details.get('note', '')}", flush=True)

    # ------------------------------------------------------------------
    # L5_01: Large (>12 MiB) stripped ELF (no shdrs, PT_DYNAMIC > 64 KiB)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    meta_t = elf_meta["l5_large_stripped_threat"]
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5_large_stripped_threat"])]) as mp:
        rep = insp.inspect_pid(mp.pid)
        _, dyn_chk = insp._scan_elf_fd_cached(f"/proc/{mp.pid}/exe", str(bins["l5_large_stripped_threat"]), is_volatile_image=False)
    rule_ids = [f.rule_id for f in rep.findings]
    passed = (
        meta_t["final_size"] > 12 * 1024 * 1024
        and meta_t["e_shnum"] == 0
        and meta_t["dyn_off"] > 65536
        and ("mem.running_exe_hearthprobe" in rule_ids)
        and ("mem.reflective_elf" not in rule_ids)
    )
    _record(
        "L5_01_LARGE_STRIPPED_ELF_NO_SHDRS",
        "positive_generalization",
        "Large (>12 MiB) section-headerless stripped ELF (PT_DYNAMIC > 64 KiB) with .rodata XOR marker",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "elf_meta": meta_t,
            "recovered_dt_pltgot": hex(int(dyn_chk.get("dt_pltgot") or 0)),
            "report": _rep_summary(rep),
            "note": (
                f"size={meta_t['final_size']}, e_shnum={meta_t['e_shnum']}, "
                f"dyn_off={meta_t['dyn_off']}, dt_pltgot={hex(int(dyn_chk.get('dt_pltgot') or 0))}, "
                f"rules={rule_ids}"
            ),
        },
    )

    # ------------------------------------------------------------------
    # L5_02: MAP_SHARED | MAP_ANONYMOUS exec (/dev/zero (deleted), nonzero inode)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5_synth_runner"]), "shared_anon_exec"]) as mp:
        va = int(mp.parts[2], 16)
        vmas = rules.parse_maps_bytes(Path(f"/proc/{mp.pid}/maps").read_bytes())
        matched = next((v for v in vmas if v.start <= va < v.end), None)
        rep = insp.inspect_pid(mp.pid)
    passed = (
        matched is not None
        and matched.path == "/dev/zero (deleted)"
        and matched.inode != 0
        and any(f.rule_id == "mem.anon_exec_raw_syscalls" for f in rep.findings)
    )
    _record(
        "L5_02_MAP_SHARED_ANON_DEVZERO_EXEC",
        "positive_generalization",
        "MAP_SHARED|MAP_ANONYMOUS executable mapping (/dev/zero (deleted), nonzero inode) with syscall stub",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "vma_path": matched.path if matched else "",
            "vma_perms": matched.perms if matched else "",
            "vma_inode": matched.inode if matched else -1,
            "report": _rep_summary(rep),
            "note": (
                f"path={matched.path if matched else ''!r}, perms={matched.perms if matched else ''}, "
                f"inode={matched.inode if matched else -1}, rules={[f.rule_id for f in rep.findings]}"
            ),
        },
    )

    # ------------------------------------------------------------------
    # L5_03: mremap()-relocated anonymous executable mapping
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    # 3a: Prompt full chain (mmap RW -> RX -> mremap MAYMOVE to new base -> RW + write stub -> RX)
    insp_a = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5_synth_runner"]), "mremap_reloc_payload"], stdin_pipe=True) as mp:
        p1_va = int(mp.parts[2], 16)
        r1 = insp_a.inspect_pid(mp.pid)
        rel_parts = mp.send_and_wait("reloc_rw")
        p2_va = int(rel_parts[2], 16)
        r2 = insp_a.inspect_pid(mp.pid)
        mp.send_and_wait("to_rx")
        r3 = insp_a.inspect_pid(mp.pid)
    reloc_moved = p2_va != p1_va
    chain_a_r3_caught = any(f.rule_id == "mem.anon_exec_raw_syscalls" for f in r3.findings)

    # 3b: Stealth sleep-flip across mremap (harmless bytes: p1 RX -> mremap p2 RW -> p2 RX)
    insp_b = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5_clean_runner"]), "mremap_reloc_stealth"], stdin_pipe=True) as mp:
        b_p1 = int(mp.parts[2], 16)
        b_r1 = insp_b.inspect_pid(mp.pid)
        b_rel = mp.send_and_wait("reloc_rw")
        b_p2 = int(b_rel[2], 16)
        b_r2 = insp_b.inspect_pid(mp.pid)
        mp.send_and_wait("to_rx")
        b_r3 = insp_b.inspect_pid(mp.pid)
    stealth_moved = b_p2 != b_p1
    stealth_sleep_caught = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in (list(b_r2.findings) + list(b_r3.findings)))

    passed = reloc_moved and chain_a_r3_caught and stealth_moved and stealth_sleep_caught
    _record(
        "L5_03_MREMAP_RELOCATED_ANON_EXEC",
        "positive_generalization",
        "mremap(MREMAP_MAYMOVE) relocated anon exec (RW->RX->mremap new base->RW->RX)",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "payload_chain": {
                "p1": hex(p1_va),
                "p2": hex(p2_va),
                "moved": reloc_moved,
                "tick1_p1_rx": _rep_summary(r1),
                "tick2_p2_rw": _rep_summary(r2),
                "tick3_p2_rx": _rep_summary(r3),
            },
            "stealth_sleep_chain": {
                "p1": hex(b_p1),
                "p2": hex(b_p2),
                "moved": stealth_moved,
                "tick1_p1_rx": _rep_summary(b_r1),
                "tick2_p2_rw": _rep_summary(b_r2),
                "tick3_p2_rx": _rep_summary(b_r3),
                "sleep_flip_caught": stealth_sleep_caught,
            },
            "note": (
                f"moved={reloc_moved}, relocated_payload_caught={chain_a_r3_caught}, "
                f"mremap_sleep_flip_caught={stealth_sleep_caught}"
            ),
        },
    )

    # ------------------------------------------------------------------
    # L5_04: Anonymous exec transition r-xp -> r--p (read-only sleep flip)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5_clean_runner"]), "flip_rx_to_ro"], stdin_pipe=True) as mp:
        r1 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("to_ro")
        r2 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("to_rx")
        r3 = insp.inspect_pid(mp.pid)
    caught_ro = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r2.findings)
    caught_wake = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r3.findings)
    passed = (not r1.flagged) and caught_ro and caught_wake
    _record(
        "L5_04_SLEEP_FLIP_RX_TO_RO",
        "positive_generalization",
        "Anonymous executable mapping transitioning r-xp -> r--p -> r-xp across consecutive ticks",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "tick1_rx": _rep_summary(r1),
            "tick2_ro": _rep_summary(r2),
            "tick3_wake": _rep_summary(r3),
            "note": f"t1_clean={not r1.flagged}, t2_ro_flip={caught_ro}, t3_wake_flip={caught_wake}",
        },
    )

    # ------------------------------------------------------------------
    # L5_05: Delayed multi-tick CoW on large (>512 KiB) .so past page 64
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    ld_env = {"LD_LIBRARY_PATH": str(bin_dir)}
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5_big_so_host"])], stdin_pipe=True, extra_env=ld_env) as mp:
        r1 = insp.inspect_pid(mp.pid)
        sparts = mp.send_and_wait("patch")
        patched_va = int(sparts[1], 16)
        vmas = rules.parse_maps_bytes(Path(f"/proc/{mp.pid}/maps").read_bytes())
        vma_meta: dict[str, Any] = {}
        for v in vmas:
            if v.start <= patched_va < v.end:
                vma_meta = {
                    "path": v.path,
                    "vma_total_pages": (v.end - v.start) // rules.PAGE_SIZE,
                    "patched_page_index": (patched_va - v.start) // rules.PAGE_SIZE,
                }
                break
        pm = _read_pagemap_entry(mp.pid, patched_va)
        r2 = insp.inspect_pid(mp.pid)
    passed = (
        (not r1.flagged)
        and vma_meta.get("patched_page_index", -1) > 64
        and (not pm.get("file_or_shared", True))
        and any(f.rule_id == "mem.cow_text_patch" for f in r2.findings)
        and r2.text_diff_bytes == 8
    )
    _record(
        "L5_05_COW_LARGE_SO_PAST_PG64_DELAYED",
        "positive_generalization",
        "Multi-tick delayed CoW patch on >512 KiB shared library well past page 64",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "vma_meta": vma_meta,
            "patched_pagemap": pm,
            "tick1_clean": _rep_summary(r1),
            "tick2_after_patch": _rep_summary(r2),
            "note": (
                f"page_idx={vma_meta.get('patched_page_index')}/{vma_meta.get('vma_total_pages')}, "
                f"t1_clean={not r1.flagged}, t2_cow={any(f.rule_id == 'mem.cow_text_patch' for f in r2.findings)}, "
                f"diff_bytes={r2.text_diff_bytes}"
            ),
        },
    )

    # ------------------------------------------------------------------
    # L5_06: Anonymous 256 KiB rw-p Python interpreter arena (outside [heap])
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    sc_head = bin_dir / "l5_06_head.py"
    sc_head.write_text(PY_L5_06_ARENA_256K_HEAD, encoding="utf-8")
    insp_h = mem_inspector.LiveMemoryInspector()
    with ManagedProc([sys.executable, str(sc_head)]) as mp:
        rep_h = insp_h.inspect_pid(mp.pid)

    sc_mid = bin_dir / "l5_06_mid.py"
    sc_mid.write_text(PY_L5_06_ARENA_256K_MID, encoding="utf-8")
    insp_m = mem_inspector.LiveMemoryInspector()
    with ManagedProc([sys.executable, str(sc_mid)]) as mp:
        rep_m = insp_m.inspect_pid(mp.pid)

    head_hit = any(f.rule_id == "mem.ai_apt_fileless_agent" for f in rep_h.findings)
    mid_hit = any(f.rule_id == "mem.ai_apt_fileless_agent" for f in rep_m.findings)
    passed = head_hit and mid_hit
    _record(
        "L5_06_PYTHON_256K_ANON_RW_ARENA",
        "positive_generalization",
        "256 KiB anonymous rw-p Python interpreter arena (outside [heap]) holding synthetic indicator (page 0 & page 32)",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "arena_256k_page0": _rep_summary(rep_h),
            "arena_256k_page32": _rep_summary(rep_m),
            "note": f"arena_256k_page0_hit={head_hit}, arena_256k_page32_hit={mid_hit}",
        },
    )

    # ------------------------------------------------------------------
    # L5_07: Uncommon bpf(321)/process_vm_writev(311) movzx stub at page 120 of 1 MiB anon exec
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp_s = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5_synth_runner"]), "bpf_page120_sparse"]) as mp:
        rep_s = insp_s.inspect_pid(mp.pid)

    insp_d = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5_synth_runner"]), "bpf_page120_dense"]) as mp:
        rep_d = insp_d.inspect_pid(mp.pid)

    sparse_hit = any(f.rule_id == "mem.anon_exec_raw_syscalls" for f in rep_s.findings)
    dense_hit = any(f.rule_id == "mem.anon_exec_raw_syscalls" for f in rep_d.findings)
    passed = sparse_hit and dense_hit
    _record(
        "L5_07_UNCOMMON_SYSCALL_MOVZX_PAGE120",
        "positive_generalization",
        "bpf(321)/process_vm_writev(311) via movzx eax,ax/dx at page 120 of 1 MiB anon r-xp (sparse & dense)",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "sparse_1mb_page120": _rep_summary(rep_s),
            "dense_1mb_page120": _rep_summary(rep_d),
            "note": f"sparse_page120_hit={sparse_hit}, dense_page120_hit={dense_hit}",
        },
    )

    # ------------------------------------------------------------------
    # L5_08: Executable running from lookalike /tmp/.mount_fakeapp/worker
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    fake_mount_dir = Path("/tmp/.mount_fakeapp")
    fake_mount_dir.mkdir(parents=True, exist_ok=True)
    fake_worker = fake_mount_dir / "worker"
    shutil.copy2(bins["l5_clean_worker"], fake_worker)
    try:
        same_dev = os.stat(fake_worker).st_dev == os.stat("/tmp").st_dev
        insp = mem_inspector.LiveMemoryInspector()
        susp_tmp_helper = insp._is_suspicious_temp_path(str(fake_worker))
        beh_susp_tmp = behavior._suspicious_temp(str(fake_worker))
        with ManagedProc([str(fake_worker)]) as mp:
            rep = insp.inspect_pid(mp.pid)
        passed = same_dev and rep.flagged
        _record(
            "L5_08_FAKE_TMP_MOUNT_EXECUTABLE",
            "positive_generalization",
            "Executable running directly from lookalike /tmp/.mount_fakeapp/worker on same st_dev as /tmp",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "exe_path": str(fake_worker),
                "same_st_dev_as_tmp": same_dev,
                "mem_inspector_is_suspicious_temp_path": susp_tmp_helper,
                "behavior_suspicious_temp": beh_susp_tmp,
                "report": _rep_summary(rep),
                "note": (
                    f"same_dev={same_dev}, helper_flags_path={susp_tmp_helper}, "
                    f"behavior_flags_path={beh_susp_tmp}, inspect_pid_flagged={rep.flagged}, "
                    f"rules={[f.rule_id for f in rep.findings]}"
                ),
            },
        )
    finally:
        shutil.rmtree(fake_mount_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # L5_09: Benign >12 MiB stripped clean ELF with uppercase ASCII constants
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    meta_c = elf_meta["l5_large_stripped_clean"]
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5_large_stripped_clean"])]) as mp:
        rep = insp.inspect_pid(mp.pid)
    passed = (meta_c["final_size"] > 12 * 1024 * 1024) and (meta_c["e_shnum"] == 0) and (not rep.flagged)
    _record(
        "L5_09_BENIGN_LARGE_STRIPPED_ELF",
        "benign_twin",
        "Benign >12 MiB section-headerless stripped ELF with uppercase MEMFD_CREATE/PTRACE_ATTACH constants",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "elf_meta": meta_c,
            "report": _rep_summary(rep),
            "note": f"size={meta_c['final_size']}, e_shnum={meta_c['e_shnum']}, flagged={rep.flagged}, rules={[f.rule_id for f in rep.findings]}",
        },
    )

    # ------------------------------------------------------------------
    # L5_10: Benign multi-threaded W^X JIT simulator (Plane B + Plane A EPERM)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp_b = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["l5_clean_runner"]), "benign_mt_wx_jit"]) as mp:
        jit_res = int(mp.parts[3])
        r_b1 = insp_b.inspect_pid(mp.pid)
        r_b2 = insp_b.inspect_pid(mp.pid)

    insp_a = mem_inspector.LiveMemoryInspector()
    sib_pid, sib_parts = _spawn_detached_sibling([str(bins["l5_clean_runner"]), "benign_mt_wx_jit"])
    try:
        r_a1 = insp_a.inspect_pid(sib_pid)
        r_a2 = insp_a.inspect_pid(sib_pid)
    finally:
        _kill_pid(sib_pid)

    passed = (jit_res == 59) and (not r_b1.flagged) and (not r_b2.flagged) and (not r_a1.flagged) and (not r_a2.flagged)
    _record(
        "L5_10_BENIGN_MT_WX_JIT_FULL_EPERM",
        "benign_twin",
        "Benign multi-threaded W^X JIT simulator (r-xp+rw-p, never rwxp) under full access & EPERM fallback",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "jit_return_value": jit_res,
            "plane_b_tick1": _rep_summary(r_b1),
            "plane_b_tick2": _rep_summary(r_b2),
            "plane_a_tick1": _rep_summary(r_a1),
            "plane_a_tick2": _rep_summary(r_a2),
            "note": (
                f"jit_out={jit_res}, planeB_clean={not (r_b1.flagged or r_b2.flagged)}, "
                f"planeA_clean={not (r_a1.flagged or r_a2.flagged)} (mode={r_a1.mem_read_mode})"
            ),
        },
    )

    # ------------------------------------------------------------------
    # L5_11: Benign high-VMA (860+ anon rw-p) Python worker latency (<50 ms)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    sc_vma = bin_dir / "l5_11_high_vma.py"
    sc_vma.write_text(PY_L5_11_HIGH_VMA_PYTHON, encoding="utf-8")
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([sys.executable, str(sc_vma)], stdin_pipe=True) as mp:
        maps_vmas = rules.parse_maps_bytes(Path(f"/proc/{mp.pid}/maps").read_bytes())
        anon_rw_cnt = sum(1 for v in maps_vmas if v.is_anonymous and v.is_read and v.is_write and not v.is_exec)
        total_maps_lines = len(Path(f"/proc/{mp.pid}/maps").read_bytes().splitlines())

        t1 = time.perf_counter()
        r1 = insp.inspect_pid(mp.pid)
        ms1 = (time.perf_counter() - t1) * 1000.0

        t2 = time.perf_counter()
        r2 = insp.inspect_pid(mp.pid)
        ms2 = (time.perf_counter() - t2) * 1000.0

        mp.send_and_wait("touch")
        t3 = time.perf_counter()
        r3 = insp.inspect_pid(mp.pid)
        ms3 = (time.perf_counter() - t3) * 1000.0

    max_tick_ms = max(ms1, ms2, ms3)
    passed = (
        anon_rw_cnt >= 800
        and (not r1.flagged)
        and (not r2.flagged)
        and (not r3.flagged)
        and (max_tick_ms < 50.0)
    )
    _record(
        "L5_11_BENIGN_HIGH_VMA_PYTHON_LATENCY",
        "benign_twin",
        "Benign high-VMA (800+ anon rw-p VMAs) Python worker: 0 FP and <50 ms per-tick latency",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "total_maps_lines": total_maps_lines,
            "anon_rw_vma_count": anon_rw_cnt,
            "tick1_ms": round(ms1, 3),
            "tick2_ms": round(ms2, 3),
            "tick3_ms": round(ms3, 3),
            "max_tick_ms": round(max_tick_ms, 3),
            "tick1": _rep_summary(r1),
            "tick2": _rep_summary(r2),
            "tick3": _rep_summary(r3),
            "note": f"anon_rw={anon_rw_cnt} (lines={total_maps_lines}), max_tick={max_tick_ms:.2f} ms, fp={r1.flagged or r2.flagged or r3.flagged}",
        },
    )

    # ------------------------------------------------------------------
    # L5_12: Benign privacy & non-disruptiveness canary across multiple ticks
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    tick_summaries: list[dict[str, Any]] = []
    sigstop_hits = 0
    false_alerts = 0
    swap_violations = 0
    all_dumps: list[str] = []
    with ManagedProc([str(bins["l5_clean_runner"]), "benign_canary_nondisrupt"], stdin_pipe=True) as mp:
        for tk in range(1, 6):
            if tk == 3:
                mp.send_and_wait("nudge")
            if tk == 4:
                insp.notify_kernel_event(mp.pid, "mprotect")
            r = insp.inspect_pid(mp.pid)
            chk = mp.check_sigstop()
            if chk["sigstop_observed"] or chk["tracer_pid"] != 0:
                sigstop_hits += 1
            if r.flagged:
                false_alerts += 1
            swap_violations += r.swap_in_violations
            s = _rep_summary(r)
            tick_summaries.append({"tick": tk, "report": s, "disrupt_check": chk})
            all_dumps.append(json.dumps(s, sort_keys=True) + repr(r))

    combined = "\n".join(all_dumps)
    leaked = [frag for frag in LAW5_CANARY_FRAGMENTS if frag in combined]
    passed = (len(leaked) == 0) and (sigstop_hits == 0) and (false_alerts == 0) and (swap_violations == 0)
    _record(
        "L5_12_BENIGN_PRIVACY_NONDISRUPT_CANARY",
        "benign_twin",
        "Benign heap+stack canary HEARTH_CANARY_LAW5_SECRET_9911 across 5 ticks: 0 leaks, 0 SIGSTOP, 0 FP",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "ticks": tick_summaries,
            "leaked_fragments": leaked,
            "sigstop_or_tracer_hits": sigstop_hits,
            "false_alerts": false_alerts,
            "swap_violations": swap_violations,
            "note": f"leaks={len(leaked)}, sigstop={sigstop_hits}, fp={false_alerts}, swaps={swap_violations}",
        },
    )

    return probes


def main() -> int:
    ap = argparse.ArgumentParser(description="HearthMem v1 Law 5 Unseen Generalization Audit (12 probes)")
    ap.add_argument("--output", required=True, help="Output JSON report path")
    ap.add_argument("--law4-report", default="", help="Optional path to Law 4 regression JSON report")
    ap.add_argument("--commit", default="f72fe59", help="Audited git commit SHA")
    args = ap.parse_args()

    t_start = time.perf_counter()
    uname = os.uname()
    try:
        yama_scope = int(Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip())
    except OSError:
        yama_scope = -1

    law4_passed = 0
    law4_total = 18
    if args.law4_report and Path(args.law4_report).is_file():
        l4 = json.loads(Path(args.law4_report).read_text(encoding="utf-8"))
        law4_passed = int(l4["summary"]["passed"])
        law4_total = int(l4["summary"]["total"])

    bin_dir = Path.home() / ".cache" / "hearthmem_law5_bins"
    if bin_dir.exists():
        shutil.rmtree(bin_dir, ignore_errors=True)

    print("=== HearthMem v1 Law 5 Unseen Generalization Audit (H9) ===", flush=True)
    print(f"Commit: {args.commit} | Kernel: {uname.sysname} {uname.release} ({uname.machine}) | yama={yama_scope}", flush=True)

    bins, elf_meta = compile_law5_binaries(bin_dir)
    disjoint = verify_law5_disjointness(bins)
    print(
        f"SHA-256 Disjointness: disjoint={disjoint['disjoint']} "
        f"(sha256_overlap={disjoint['sha256_overlap']}, law5_artifacts={disjoint['law5_artifact_count']}, "
        f"corpus_digests={disjoint['corpus_digest_count']}, h8_digests={disjoint['h8_digest_count']})",
        flush=True,
    )
    if not disjoint["disjoint"]:
        raise RuntimeError(f"SHA-256 disjointness violation: {disjoint['overlaps']}")

    probes = run_all_12_probes(bins, elf_meta, bin_dir)
    passed_cnt = sum(1 for p in probes if p["passed"])
    total_cnt = len(probes)
    pass_rate = round(100.0 * passed_cnt / max(1, total_cnt), 2)
    benign_fps = sum(1 for p in probes if p["kind"] == "benign_twin" and not p["passed"])
    total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    if disjoint["sha256_overlap"] != 0 or passed_cnt < (total_cnt // 2):
        verdict = "REJECT"
    elif law4_passed == law4_total and passed_cnt == total_cnt and benign_fps == 0:
        verdict = "ACCEPT"
    else:
        verdict = "REVISE"

    report = {
        "commit": args.commit,
        "law4_passed": law4_passed,
        "law4_total": law4_total,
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
        f"\n=== LAW 5 SUMMARY: {passed_cnt}/{total_cnt} PASSED ({pass_rate}%) | "
        f"Law 4: {law4_passed}/{law4_total} | Verdict: {verdict} | {total_ms} ms -> {out_path} ===",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
