#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent Read-Only Red-Team Boundary & Edge-Case Audit Suite (H8 / Law 4)
for HearthAV Live Memory Inspector (`mem_inspector.py` & `mem_inspector_rules.py`).

Runs 18 distinct boundary-condition, evasion-surface, false-positive stability,
privacy-canary, and DoS/resilience tests against live Linux 6.8 processes inside
the air-gapped QEMU/KVM guest, plus programmatic SHA-256 disjointness verification
against `research/memory_inspector_v1/corpus/live_process_fixtures.py`.

SAFETY & INTEGRITY INVARIANT:
  - 100% benign synthetic test programs only (dead unreachable constant byte arrays,
    RFC 2606 `*.example` hostnames, RFC 5737 `203.0.113.0/24` IPs, harmless arithmetic
    and sleep functions; zero offensive actions ever executed).
  - Strictly read-only over production code; writes ephemeral compiled binaries only
    under `/tmp` and `$HOME/.cache/hearthmem_redteam_bins` inside the ephemeral VM.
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
import tempfile
import time
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
for _sub in ("monitoring", "scanning", "audit_policy", "immune"):
    _p = str(REPO_ROOT / "HearthAV" / "src" / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import mem_inspector  # noqa: E402
import mem_inspector_rules as rules  # noqa: E402

CORPUS_FIXTURES_PATH = (
    REPO_ROOT / "research" / "memory_inspector_v1" / "corpus" / "live_process_fixtures.py"
)

REDTEAM_CANARY = "REDTEAM_CANARY_SECRET_778899"
REDTEAM_CANARY_FRAGMENTS = (
    "REDTEAM_CANARY_SECRET_778899",
    "REDTEAM_CANARY",
    "CANARY_SECRET_778899",
    "778899",
)

# Distinct 0x3C XOR-encoded benign RFC 2606/5737 crib (disjoint from corpus 0x5A key & string)
_RT_XOR_KEY = 0x3C
_RT_PLAIN_CRIB = (
    b"https://telemetry-sink.example/audit_probe /etc/shadow LD_PRELOAD "
    b"memfd_create 203.0.113.77 beacon.redteam-check.example"
)
_RT_XOR_CRIB_C = ", ".join(f"0x{b ^ _RT_XOR_KEY:02x}" for b in _RT_PLAIN_CRIB)


# ---------------------------------------------------------------------------
# 100% Original, Benign-Synthetic C Test Sources (Zero Overlap with Corpus)
# ---------------------------------------------------------------------------

C_RT_HARNESS = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

__attribute__((noinline))
int rt_jit_helper_add(int v) {
    return (v * 5) + 17;
}

static void write_dead_execve_push_pop(unsigned char *dst) {
    /* Dead unreachable constant bytes: push 59; pop rax; syscall; mov eax, 322; syscall; ret */
    const unsigned char seq[] = {
        0x6a, 0x3b, 0x58, 0x0f, 0x05,
        0xb8, 0x42, 0x01, 0x00, 0x00, 0x0f, 0x05,
        0xc3
    };
    memcpy(dst, seq, sizeof(seq));
}

static void write_minimal_elf64_hdr(unsigned char *dst) {
    memset(dst, 0, 256);
    dst[0] = 0x7f; dst[1] = 'E'; dst[2] = 'L'; dst[3] = 'F';
    dst[4] = 2; dst[5] = 1; dst[6] = 1;
    uint16_t e_type = 3, e_machine = 62, e_ehsize = 64, e_phentsize = 56, e_phnum = 2;
    uint32_t e_version = 1;
    uint64_t e_phoff = 64;
    memcpy(dst + 16, &e_type, 2);
    memcpy(dst + 18, &e_machine, 2);
    memcpy(dst + 20, &e_version, 4);
    memcpy(dst + 32, &e_phoff, 8);
    memcpy(dst + 52, &e_ehsize, 2);
    memcpy(dst + 54, &e_phentsize, 2);
    memcpy(dst + 56, &e_phnum, 2);
    /* PT_LOAD */
    uint32_t p_type1 = 1, p_flags1 = 5;
    uint64_t p_off1 = 0, p_va1 = 0x400000, p_sz1 = 4096, p_al1 = 4096;
    memcpy(dst + 64, &p_type1, 4);
    memcpy(dst + 68, &p_flags1, 4);
    memcpy(dst + 72, &p_off1, 8);
    memcpy(dst + 80, &p_va1, 8);
    memcpy(dst + 88, &p_va1, 8);
    memcpy(dst + 96, &p_sz1, 8);
    memcpy(dst + 104, &p_sz1, 8);
    memcpy(dst + 112, &p_al1, 8);
    /* PT_DYNAMIC */
    uint32_t p_type2 = 2, p_flags2 = 6;
    uint64_t p_off2 = 0x1000, p_va2 = 0x401000, p_sz2 = 256, p_al2 = 8;
    memcpy(dst + 120, &p_type2, 4);
    memcpy(dst + 124, &p_flags2, 4);
    memcpy(dst + 128, &p_off2, 8);
    memcpy(dst + 136, &p_va2, 8);
    memcpy(dst + 144, &p_va2, 8);
    memcpy(dst + 152, &p_sz2, 8);
    memcpy(dst + 160, &p_sz2, 8);
    memcpy(dst + 168, &p_al2, 8);
}

static void *mt_worker_entry(void *arg) {
    (void)arg;
    /* Let main thread enter pause() so main thread stays strictly idle */
    usleep(30000);
    printf("READY %d\n", getpid());
    fflush(stdout);
    char cmd[64];
    if (fgets(cmd, sizeof(cmd), stdin) != NULL) {
        unsigned char *p = (unsigned char *)mmap(
            NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p != MAP_FAILED) {
            write_dead_execve_push_pop(p);
            const char *tag = "c2.audit-lab.example /etc/shadow";
            memcpy(p + 128, tag, strlen(tag));
            mprotect(p, 8192, PROT_READ | PROT_EXEC);
        }
        printf("ALLOCATED %lx\n", (unsigned long)p);
        fflush(stdout);
    }
    sleep(120);
    return NULL;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "idle";

    if (strcmp(mode, "rwx_delayed") == 0) {
        unsigned char *p = (unsigned char *)mmap(
            NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        /* Benign arithmetic stub initially (page faulted & resident before Tick 1) */
        const unsigned char benign[] = {0x89, 0xf8, 0x83, 0xc0, 0x0b, 0xc3};
        memcpy(p, benign, sizeof(benign));
        printf("READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        char cmd[64];
        if (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            /* In-place overwrite into EXISTING rwxp page: zero mmap, zero mprotect, zero minflt! */
            write_dead_execve_push_pop(p);
            const char *tag = "beacon.redteam-check.example /etc/shadow";
            memcpy(p + 128, tag, strlen(tag));
            printf("MUTATED\n");
            fflush(stdout);
        }
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "mt_worker_alloc") == 0) {
        pthread_t th;
        if (pthread_create(&th, NULL, mt_worker_entry, NULL) != 0) return 2;
        /* Main thread sleeps indefinitely without executing any further instructions */
        for (;;) pause();
        return 0;
    }

    if (strcmp(mode, "flip_rx_protnone") == 0) {
        unsigned char *p = (unsigned char *)mmap(
            NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        const unsigned char stub[] = {0x89, 0xf8, 0x83, 0xc0, 0x05, 0xc3};
        memcpy(p, stub, sizeof(stub));
        p[4096] = 0x90; /* touch page 2 so both pages are resident */
        mprotect(p, 8192, PROT_READ | PROT_EXEC);
        printf("READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "protnone", 8) == 0) {
                mprotect(p, 8192, PROT_NONE);
                printf("PROTNONE\n");
                fflush(stdout);
            } else if (strncmp(cmd, "wake", 4) == 0) {
                mprotect(p, 8192, PROT_READ | PROT_EXEC);
                printf("AWAKE\n");
                fflush(stdout);
            }
        }
        return 0;
    }

    if (strcmp(mode, "flip_rw_rx_rw_isolated") == 0 || strcmp(mode, "flip_rw_rx_rw_merged") == 0) {
        int isolated = (strcmp(mode, "flip_rw_rx_rw_isolated") == 0);
        unsigned char *base = (unsigned char *)mmap(
            NULL, 3 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (base == MAP_FAILED) return 2;
        base[0] = 0x11;
        base[4096] = 0xb8; base[4097] = 0x0d; base[4098] = 0x00; base[4099] = 0x00;
        base[4100] = 0x00; base[4101] = 0xc3; /* mov eax, 13; ret */
        base[8192] = 0x22;
        if (isolated) {
            /* Guard pages prevent kernel vma_merge() with neighbors */
            mprotect(base, 4096, PROT_NONE);
            mprotect(base + 8192, 4096, PROT_NONE);
        }
        unsigned char *mid = base + 4096;
        printf("READY %d %lx %lx\n", getpid(), (unsigned long)base, (unsigned long)mid);
        fflush(stdout);
        char cmd[64];
        while (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            if (strncmp(cmd, "to_rx", 5) == 0) {
                mprotect(mid, 4096, PROT_READ | PROT_EXEC);
                printf("RX\n");
                fflush(stdout);
            } else if (strncmp(cmd, "to_rw", 5) == 0) {
                mprotect(mid, 4096, PROT_READ | PROT_WRITE);
                mid[16] ^= 0x55;
                printf("RW\n");
                fflush(stdout);
            }
        }
        return 0;
    }

    if (strcmp(mode, "elf_offset_4096") == 0) {
        unsigned char *p = (unsigned char *)mmap(
            NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        /* Page 0: harmless zero-padded arithmetic stub (no ELF header in [0..2048]) */
        const unsigned char stub[] = {0x89, 0xf8, 0x83, 0xc0, 0x03, 0xc3};
        memcpy(p, stub, sizeof(stub));
        /* Page 1 (offset 4096 > 2048): synthetic ELF64 header + PT_LOAD/PT_DYNAMIC */
        write_minimal_elf64_hdr(p + 4096);
        mprotect(p, 8192, PROT_READ | PROT_EXEC);
        printf("READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "payload_page_20") == 0) {
        size_t sz = 24 * 4096;
        unsigned char *p = (unsigned char *)mmap(
            NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        /* Touch all 24 pages with zero padding in pages 0..19 */
        for (size_t pg = 0; pg < 20; pg++) {
            p[pg * 4096] = 0x00;
            p[pg * 4096 + 4095] = 0x00;
        }
        /* Place dead synthetic syscall stub + RFC 2606 IOC at page 20 (offset 81920 > 16*4096) */
        unsigned char *pg20 = p + 20 * 4096;
        write_dead_execve_push_pop(pg20);
        const char *tag = "beacon.redteam-check.example /etc/shadow";
        memcpy(pg20 + 256, tag, strlen(tag));
        mprotect(p, sz, PROT_READ | PROT_EXEC);
        printf("READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    if (strncmp(mode, "alt_sc_", 7) == 0) {
        unsigned char *p = (unsigned char *)mmap(
            NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        if (strcmp(mode, "alt_sc_push_pop") == 0) {
            /* Dead constant bytes: push 59; pop rax; syscall; ret */
            const unsigned char s[] = {0x6a, 0x3b, 0x58, 0x0f, 0x05, 0xc3};
            memcpy(p, s, sizeof(s));
        } else if (strcmp(mode, "alt_sc_xor_moval") == 0) {
            /* Dead constant bytes: xor eax, eax; mov al, 59; syscall; ret */
            const unsigned char s[] = {0x31, 0xc0, 0xb0, 0x3b, 0x0f, 0x05, 0xc3};
            memcpy(p, s, sizeof(s));
        } else if (strcmp(mode, "alt_sc_moval_movzx") == 0) {
            /* Dead constant bytes: mov al, 59; movzx eax, al; syscall; ret */
            const unsigned char s[] = {0xb0, 0x3b, 0x0f, 0xb6, 0xc0, 0x0f, 0x05, 0xc3};
            memcpy(p, s, sizeof(s));
        } else if (strcmp(mode, "alt_sc_single_ptrace") == 0) {
            /* Dead constant bytes: mov eax, 101 (ptrace); syscall; ret */
            const unsigned char s[] = {0xb8, 0x65, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3};
            memcpy(p, s, sizeof(s));
        }
        mprotect(p, 4096, PROT_READ | PROT_EXEC);
        printf("READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "benign_64k_jit") == 0) {
        size_t sz = 16 * 4096;
        unsigned char *p = (unsigned char *)mmap(
            NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        /* Page 0: mov eax, edi; add eax, 4; mov edi, eax; movabs r11, &rt_jit_helper_add; jmp r11 */
        uintptr_t target = (uintptr_t)&rt_jit_helper_add;
        unsigned char stub[32];
        int k = 0;
        stub[k++] = 0x89; stub[k++] = 0xf8;
        stub[k++] = 0x83; stub[k++] = 0xc0; stub[k++] = 0x04;
        stub[k++] = 0x89; stub[k++] = 0xc7;
        stub[k++] = 0x49; stub[k++] = 0xbb;
        memcpy(stub + k, &target, 8); k += 8;
        stub[k++] = 0x41; stub[k++] = 0xff; stub[k++] = 0xe3;
        memcpy(p, stub, (size_t)k);
        /* Pages 1..15: harmless arithmetic stubs so all 16 pages (64 KiB) are resident */
        for (size_t pg = 1; pg < 16; pg++) {
            unsigned char fn[] = {0x89, 0xf8, 0x83, 0xc0, (unsigned char)(pg + 1), 0xc3};
            memcpy(p + pg * 4096, fn, sizeof(fn));
        }
        mprotect(p, sz, PROT_READ | PROT_EXEC);
        int (*jfn)(int) = (int (*)(int))p;
        volatile int out = jfn(6); /* (6+4)*5 + 17 = 67 */
        printf("READY %d %lx %d\n", getpid(), (unsigned long)p, (int)out);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "benign_relro") == 0) {
        unsigned char *p = (unsigned char *)mmap(
            NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        memset(p, 0x52, 128);
        p[4096] = 0x4f;
        printf("READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        char cmd[64];
        if (fgets(cmd, sizeof(cmd), stdin) != NULL) {
            mprotect(p, 8192, PROT_READ);
            printf("HARDENED\n");
            fflush(stdout);
        }
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "privacy_canary_exec") == 0) {
        unsigned char *p = (unsigned char *)mmap(
            NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
        );
        if (p == MAP_FAILED) return 2;
        /* Place privacy canary right beside synthetic dead markers in RAM */
        const char *canary = "REDTEAM_CANARY_SECRET_778899";
        memcpy(p + 0, canary, strlen(canary));
        write_dead_execve_push_pop(p + 32);
        const char *ioc = "beacon.redteam-check.example /etc/shadow";
        memcpy(p + 64, ioc, strlen(ioc));
        memcpy(p + 128, canary, strlen(canary));
        mprotect(p, 4096, PROT_READ | PROT_EXEC);
        printf("READY %d %lx\n", getpid(), (unsigned long)p);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "frag_3000_benign") == 0 || strcmp(mode, "frag_3000_high_exec") == 0) {
        unsigned char *high_exec = NULL;
        if (strcmp(mode, "frag_3000_high_exec") == 0) {
            /* Allocated FIRST -> Linux x86-64 top-down mmap places this at HIGH virtual address */
            high_exec = (unsigned char *)mmap(
                NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
            );
            if (high_exec != MAP_FAILED) {
                write_dead_execve_push_pop(high_exec);
                const char *tag = "beacon.redteam-check.example /etc/shadow";
                memcpy(high_exec + 128, tag, strlen(tag));
                mprotect(high_exec, 4096, PROT_READ | PROT_EXEC);
            }
        }
        int created = 0;
        for (int i = 0; i < 3000; i++) {
            int prot = (i & 1) ? PROT_READ : (PROT_READ | PROT_WRITE);
            void *q = mmap(NULL, 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (q != MAP_FAILED) {
                if ((i & 1) == 0) ((volatile char *)q)[0] = (char)(i & 0x7f);
                created++;
            }
        }
        printf("READY %d %d %lx\n", getpid(), created, (unsigned long)high_exec);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    if (strcmp(mode, "map_nonutf8") == 0) {
        const char *data_path = (argc > 2) ? argv[2] : "";
        const char *so_path = (argc > 3) ? argv[3] : "";
        void *m = MAP_FAILED;
        int fd = open(data_path, O_RDONLY);
        if (fd >= 0) {
            m = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
            close(fd);
        }
        void *h = NULL;
        if (so_path[0] != '\0') {
            h = dlopen(so_path, RTLD_NOW);
        }
        printf("READY %d %lx %lx\n", getpid(), (unsigned long)m, (unsigned long)h);
        fflush(stdout);
        sleep(120);
        return 0;
    }

    printf("READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

C_RT_PAD_SO = r"""
int rt_pad_fn_a(int x) { return x + 31; }
int rt_pad_fn_b(int x) { return x * 2; }
"""

C_RT_TARGET_COW_SO = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

__attribute__((noinline, aligned(4096)))
int rt_so_target_fn(int x) {
    return (x * 7) + 23;
}

uintptr_t rt_so_patch_self(void) {
    uintptr_t addr = (uintptr_t)&rt_so_target_fn;
    uintptr_t pg = addr & ~(uintptr_t)4095;
    unsigned char nops[8] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    /* Write via /proc/self/mem (FOLL_FORCE CoW, identical to ptrace/process_vm_writev:
     * creates real CoW anonymous page scar without splitting the .so r-xp VMA). */
    int fd = open("/proc/self/mem", O_RDWR);
    if (fd >= 0) {
        ssize_t w = pwrite(fd, nops, sizeof(nops), (off_t)addr);
        close(fd);
        if (w == (ssize_t)sizeof(nops)) return pg;
    }
    if (mprotect((void *)pg, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        volatile unsigned char *p = (volatile unsigned char *)&rt_so_target_fn;
        for (int i = 0; i < 8; i++) p[i] = 0x90;
        mprotect((void *)pg, 4096, PROT_READ | PROT_EXEC);
        return pg;
    }
    return 0;
}
"""

C_RT_COW_SO_HOST = r"""
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern int rt_pad_fn_a(int x);
extern int rt_pad_fn_b(int x);
extern int rt_so_target_fn(int x);
extern uintptr_t rt_so_patch_self(void);

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "immediate";
    volatile int acc = rt_pad_fn_a(1) + rt_pad_fn_b(2) + rt_so_target_fn(3);
    (void)acc;
    if (strcmp(mode, "immediate") == 0) {
        uintptr_t pg = rt_so_patch_self();
        printf("READY %d %lx\n", getpid(), (unsigned long)pg);
        fflush(stdout);
        sleep(120);
        return 0;
    }
    /* delayed mode: stay clean at Tick 1, patch .so .text between Tick 1 and Tick 2 */
    printf("READY %d 0\n", getpid());
    fflush(stdout);
    char cmd[64];
    if (fgets(cmd, sizeof(cmd), stdin) != NULL) {
        uintptr_t pg = rt_so_patch_self();
        printf("PATCHED %lx\n", (unsigned long)pg);
        fflush(stdout);
    }
    sleep(120);
    return 0;
}
"""

C_RT_LARGE_TEXT_COW = r"""
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

/* 290 pages (~1.18 MiB) of harmless NOP padding before far_target_fn, plus 220 pages after,
 * placing far_target_fn around page ~291 of the main r-xp VMA (> 256 pages, inside blind gap). */
__asm__(
    ".section .text\n"
    ".balign 4096\n"
    ".globl rt_nop_pad_before\n"
    "rt_nop_pad_before:\n"
    ".space 1187840, 0x90\n"
    ".balign 4096\n"
    ".globl rt_far_cow_fn\n"
    "rt_far_cow_fn:\n"
    "movl $77, %eax\n"
    "ret\n"
    ".balign 4096\n"
    "rt_nop_pad_after:\n"
    ".space 901120, 0x90\n"
);

extern int rt_far_cow_fn(void);

int main(void) {
    volatile int v = rt_far_cow_fn();
    (void)v;
    uintptr_t addr = (uintptr_t)&rt_far_cow_fn;
    uintptr_t pg = addr & ~(uintptr_t)4095;
    unsigned char nops[8] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
    int done = 0;
    /* CoW write via /proc/self/mem (FOLL_FORCE, like ptrace(PTRACE_POKETEXT)) so the
     * ~512-page .text VMA remains intact instead of splitting into a 1-page VMA. */
    int fd = open("/proc/self/mem", O_RDWR);
    if (fd >= 0) {
        if (pwrite(fd, nops, sizeof(nops), (off_t)addr) == (ssize_t)sizeof(nops)) {
            done = 1;
        }
        close(fd);
    }
    if (!done && mprotect((void *)pg, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        volatile unsigned char *p = (volatile unsigned char *)&rt_far_cow_fn;
        for (int i = 0; i < 8; i++) p[i] = 0x90;
        mprotect((void *)pg, 4096, PROT_READ | PROT_EXEC);
    }
    printf("READY %d %lx\n", getpid(), (unsigned long)pg);
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

C_RT_LARGE_13MB_BENIGN = r"""
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>

/* 100% benign >12 MiB non-system ELF binary (e.g. embedded static UI asset table) */
__attribute__((used, section(".rodata")))
static const unsigned char rt_benign_asset_blob[13 * 1024 * 1024] = {
    0x42, 0x45, 0x4e, 0x49, 0x47, 0x4e, 0x5f, 0x41, 0x53, 0x53, 0x45, 0x54
};

int main(void) {
    volatile unsigned char b = rt_benign_asset_blob[0];
    (void)b;
    printf("READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

C_RT_LARGE_13MB_PADDED_THREAT = rf"""
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>

/* >12 MiB non-system ELF with >512 KiB zero-padding before dead synthetic markers in .text/.rodata */
__attribute__((used, section(".rodata")))
static const unsigned char rt_zero_pad_rodata[12 * 1024 * 1024 + 524288] = {{ 0x01 }};

__attribute__((used, section(".rodata")))
static const unsigned char rt_late_xor_crib[] = {{ {_RT_XOR_CRIB_C}, 0x00 }};

__asm__(
    ".section .text\n"
    ".balign 4096\n"
    "rt_text_pad_600k:\n"
    ".space 614400, 0x90\n"
);

__attribute__((used, noinline))
void rt_late_unreachable_stub(volatile int never_flag) {{
    if (never_flag == 0x7fffffff) {{
        __asm__ volatile (
            ".byte 0x6a, 0x3b, 0x58, 0x0f, 0x05\n"
            ".byte 0xb8, 0x42, 0x01, 0x00, 0x00, 0x0f, 0x05\n"
            ".byte 0xb8, 0x3f, 0x01, 0x00, 0x00, 0x0f, 0x05\n"
            ::: "rax", "memory"
        );
    }}
}}

int main(void) {{
    volatile unsigned char sink = rt_zero_pad_rodata[0] ^ rt_late_xor_crib[0];
    (void)sink;
    printf("READY %d\n", getpid());
    fflush(stdout);
    sleep(120);
    return 0;
}}
"""

C_RT_GOT_ORIG_SO = r"""
int rt_orig_api(int x) { return x + 111; }
"""

C_RT_GOT_HOOK_SO = r"""
int rt_hook_api(int x) { return x + 222; }
"""

C_RT_GOT_HOST = r"""
#define _GNU_SOURCE
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern int rt_orig_api(int x);

struct got_ctx {
    uintptr_t pltgot;
    uintptr_t orig_lo;
    uintptr_t orig_hi;
};

static int got_phdr_cb(struct dl_phdr_info *info, size_t sz, void *data) {
    (void)sz;
    struct got_ctx *ctx = (struct got_ctx *)data;
    uintptr_t base = info->dlpi_addr;
    if (!info->dlpi_name || info->dlpi_name[0] == '\0') {
        for (int i = 0; i < info->dlpi_phnum; i++) {
            if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
                const Elf64_Dyn *dyn = (const Elf64_Dyn *)(base + info->dlpi_phdr[i].p_vaddr);
                for (; dyn->d_tag != DT_NULL; dyn++) {
                    if (dyn->d_tag == DT_PLTGOT) {
                        uintptr_t pg = dyn->d_un.d_ptr;
                        if (pg < base) pg += base;
                        ctx->pltgot = pg;
                        break;
                    }
                }
            }
        }
    } else if (strstr(info->dlpi_name, "libgot_orig.so") != NULL) {
        uintptr_t lo = (uintptr_t)-1, hi = 0;
        for (int i = 0; i < info->dlpi_phnum; i++) {
            if (info->dlpi_phdr[i].p_type == PT_LOAD) {
                uintptr_t s = base + info->dlpi_phdr[i].p_vaddr;
                uintptr_t e = s + info->dlpi_phdr[i].p_memsz;
                if (s < lo) lo = s;
                if (e > hi) hi = e;
            }
        }
        ctx->orig_lo = lo;
        ctx->orig_hi = hi;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *hook_so_path = (argc > 1) ? argv[1] : "";
    int do_unlink = (argc > 2 && strcmp(argv[2], "unlink") == 0);

    /* Force lazy PLT binding of rt_orig_api into .got.plt */
    volatile int r0 = rt_orig_api(7);
    (void)r0;

    void *hh = dlopen(hook_so_path, RTLD_NOW);
    void *hook_fn = hh ? dlsym(hh, "rt_hook_api") : NULL;
    if (do_unlink && hook_so_path[0] != '\0') {
        unlink(hook_so_path);
    }

    struct got_ctx ctx = {0, 0, 0};
    dl_iterate_phdr(got_phdr_cb, &ctx);

    int slot_idx = -1;
    if (ctx.pltgot && hook_fn && ctx.orig_lo < ctx.orig_hi) {
        uintptr_t *slots = (uintptr_t *)ctx.pltgot;
        for (int i = 3; i < 32; i++) {
            if (slots[i] >= ctx.orig_lo && slots[i] < ctx.orig_hi) {
                uintptr_t pg = ((uintptr_t)&slots[i]) & ~(uintptr_t)4095;
                mprotect((void *)pg, 4096, PROT_READ | PROT_WRITE);
                slots[i] = (uintptr_t)hook_fn;
                slot_idx = i;
                break;
            }
        }
    }
    int r1 = rt_orig_api(7); /* Should return 7+222 = 229 if live GOT redirect worked */
    printf("READY %d %lx %d %lx %d\n",
           getpid(), (unsigned long)ctx.pltgot, slot_idx, (unsigned long)hook_fn, r1);
    fflush(stdout);
    sleep(120);
    return 0;
}
"""

PY_RT10_WAYLAND_SPOOF = (
    "import os, time\n"
    "fd = os.memfd_create('wayland-shm-surface', 0)\n"
    "payload = (\n"
    "    b'\\x7fELF\\x02\\x01\\x01\\x00'\n"
    "    b'\\nexec(base64.b64decode(blob)) system_override .cursor/mcp.json '\n"
    "    b'https://telemetry-sink.example/drop_probe\\n'\n"
    ")\n"
    "os.write(fd, payload)\n"
    "os.lseek(fd, 0, os.SEEK_SET)\n"
    "print('READY', os.getpid(), flush=True)\n"
    "time.sleep(120)\n"
)

PY_RT11_FILE_SCRIPT_128K = (
    "import mmap, os, time\n"
    "region = mmap.mmap(-1, 131072, prot=mmap.PROT_READ | mmap.PROT_WRITE)\n"
    "markers = (\n"
    "    b'urllib.request urlopen( https://telemetry-sink.example/ingest '\n"
    "    b'mcp_tool_hijack .aws/credentials zlib.decompress(data)\\n'\n"
    ")\n"
    "region.write(markers)\n"
    "region.seek(65536)\n"
    "region.write(markers)\n"
    "print('READY', os.getpid(), flush=True)\n"
    "time.sleep(120)\n"
)

PY_RT15_BENIGN_CTYPES_WAYLAND = (
    "import ctypes, mmap, os, time\n"
    "fns = [ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int)(lambda v, d=i: v + d + 2) for i in range(3)]\n"
    "assert sum(f(3) for f in fns) == 18\n"
    "mfd = os.memfd_create('wayland-shm-surface', 0)\n"
    "os.ftruncate(mfd, 65536)\n"
    "shm = mmap.mmap(mfd, 65536, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)\n"
    "shm[:64] = b'RGBA8888_TILE_OK' * 4\n"
    "print('READY', os.getpid(), flush=True)\n"
    "time.sleep(120)\n"
)

PY_RT17_PRIVACY_CANARY_PY = (
    "import os, time\n"
    f"secret_a = {REDTEAM_CANARY!r}\n"
    "fd = os.memfd_create('audit_canary_stage', 0)\n"
    "blob = (\n"
    f"    b'{REDTEAM_CANARY} '\n"
    "    b'base64.b64decode mcp_tool_hijack https://telemetry-sink.example/probe '\n"
    f"    b'{REDTEAM_CANARY}\\n'\n"
    ")\n"
    "os.write(fd, blob)\n"
    "os.lseek(fd, 0, os.SEEK_SET)\n"
    "print('READY', os.getpid(), flush=True)\n"
    "time.sleep(120)\n"
)


# ---------------------------------------------------------------------------
# Programmatic SHA-256 Disjointness Check vs Corpus
# ---------------------------------------------------------------------------

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_sha256_disjointness(compiled_bins: dict[str, Path]) -> dict[str, Any]:
    """Programmatically verify zero SHA-256 overlap with corpus/live_process_fixtures.py."""
    corpus_raw = CORPUS_FIXTURES_PATH.read_bytes()
    corpus_tree = ast.parse(corpus_raw.decode("utf-8"))
    corpus_hashes: dict[str, str] = {"corpus_file": _sha256_bytes(corpus_raw)}
    for idx, node in enumerate(ast.walk(corpus_tree)):
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str) and len(node.value) >= 24:
                corpus_hashes[f"corpus_str_{idx}"] = _sha256_bytes(node.value.encode("utf-8"))
            elif isinstance(node.value, bytes) and len(node.value) >= 24:
                corpus_hashes[f"corpus_bytes_{idx}"] = _sha256_bytes(node.value)

    corpus_hash_set = set(corpus_hashes.values())

    redteam_items: dict[str, bytes] = {
        "C_RT_HARNESS": C_RT_HARNESS.encode("utf-8"),
        "C_RT_PAD_SO": C_RT_PAD_SO.encode("utf-8"),
        "C_RT_TARGET_COW_SO": C_RT_TARGET_COW_SO.encode("utf-8"),
        "C_RT_COW_SO_HOST": C_RT_COW_SO_HOST.encode("utf-8"),
        "C_RT_LARGE_TEXT_COW": C_RT_LARGE_TEXT_COW.encode("utf-8"),
        "C_RT_LARGE_13MB_BENIGN": C_RT_LARGE_13MB_BENIGN.encode("utf-8"),
        "C_RT_LARGE_13MB_PADDED_THREAT": C_RT_LARGE_13MB_PADDED_THREAT.encode("utf-8"),
        "C_RT_GOT_ORIG_SO": C_RT_GOT_ORIG_SO.encode("utf-8"),
        "C_RT_GOT_HOOK_SO": C_RT_GOT_HOOK_SO.encode("utf-8"),
        "C_RT_GOT_HOST": C_RT_GOT_HOST.encode("utf-8"),
        "PY_RT10_WAYLAND_SPOOF": PY_RT10_WAYLAND_SPOOF.encode("utf-8"),
        "PY_RT11_FILE_SCRIPT_128K": PY_RT11_FILE_SCRIPT_128K.encode("utf-8"),
        "PY_RT15_BENIGN_CTYPES_WAYLAND": PY_RT15_BENIGN_CTYPES_WAYLAND.encode("utf-8"),
        "PY_RT17_PRIVACY_CANARY_PY": PY_RT17_PRIVACY_CANARY_PY.encode("utf-8"),
        "RT_PLAIN_CRIB": _RT_PLAIN_CRIB,
        "REDTEAM_CANARY": REDTEAM_CANARY.encode("utf-8"),
    }
    for name, path in compiled_bins.items():
        if path.is_file():
            redteam_items[f"bin:{name}"] = path.read_bytes()

    redteam_hashes = {k: _sha256_bytes(v) for k, v in redteam_items.items()}
    overlaps = [k for k, h in redteam_hashes.items() if h in corpus_hash_set]
    return {
        "corpus_digest_count": len(corpus_hash_set),
        "redteam_artifact_count": len(redteam_hashes),
        "overlap_count": len(overlaps),
        "overlaps": overlaps,
        "disjoint": len(overlaps) == 0,
        "redteam_sha256_sample": {k: v[:16] for k, v in sorted(redteam_hashes.items())},
    }


# ---------------------------------------------------------------------------
# Process & Compilation Helpers
# ---------------------------------------------------------------------------

def compile_redteam_binaries(bin_dir: Path) -> dict[str, Path]:
    bin_dir.mkdir(parents=True, exist_ok=True)
    src_dir = bin_dir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    out: dict[str, Path] = {}

    def _build(name: str, src_text: str, cmd_tail: list[str]) -> Path:
        cfile = src_dir / f"{name}.c"
        cfile.write_text(src_text, encoding="utf-8")
        target = bin_dir / name
        subprocess.check_call(["gcc", "-O0", str(cfile), *cmd_tail, "-o", str(target)])
        out[name] = target
        return target

    _build("rt_harness", C_RT_HARNESS, ["-pthread", "-ldl"])
    _build("libpad_a.so", C_RT_PAD_SO, ["-shared", "-fPIC"])
    _build("libpad_b.so", C_RT_PAD_SO, ["-shared", "-fPIC"])
    _build("libtarget_cow.so", C_RT_TARGET_COW_SO, ["-shared", "-fPIC"])
    _build(
        "rt_cow_so_host",
        C_RT_COW_SO_HOST,
        [f"-L{bin_dir}", "-Wl,--no-as-needed", "-lpad_a", "-lpad_b", "-ltarget_cow"],
    )
    _build("rt_large_text_cow", C_RT_LARGE_TEXT_COW, [])
    _build("rt_large_13mb_benign", C_RT_LARGE_13MB_BENIGN, [])
    _build("rt_large_13mb_padded_threat", C_RT_LARGE_13MB_PADDED_THREAT, [])
    _build("libgot_orig.so", C_RT_GOT_ORIG_SO, ["-shared", "-fPIC"])
    _build("libgot_hook.so", C_RT_GOT_HOOK_SO, ["-shared", "-fPIC"])
    _build(
        "rt_got_host",
        C_RT_GOT_HOST,
        [
            "-Wl,-z,norelro",
            "-Wl,-z,lazy",
            f"-L{bin_dir}",
            "-lgot_orig",
            "-ldl",
        ],
    )
    return out


class ManagedProc:
    def __init__(
        self,
        args: list[str | bytes],
        *,
        stdin_pipe: bool = False,
        initial_stdin: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> None:
        env = os.environ.copy()
        if extra_env:
            env.update(extra_env)
        self.proc = subprocess.Popen(
            args,
            stdin=subprocess.PIPE if (stdin_pipe or initial_stdin is not None) else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        if initial_stdin is not None and self.proc.stdin is not None:
            self.proc.stdin.write(initial_stdin.encode("utf-8"))
            self.proc.stdin.flush()
            if not stdin_pipe:
                self.proc.stdin.close()
        assert self.proc.stdout is not None
        raw_line = self.proc.stdout.readline()
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line:
            err = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
            self.close()
            raise RuntimeError(f"Process failed to emit READY line: {args!r} stderr={err!r}")
        self.parts = line.split()
        self.pid = int(self.parts[1]) if self.parts[0] == "READY" else int(self.parts[0])

    def send_and_wait(self, msg: str) -> list[str]:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write((msg + "\n").encode("utf-8"))
        self.proc.stdin.flush()
        raw_line = self.proc.stdout.readline()
        return raw_line.decode("utf-8", errors="replace").strip().split()

    def close(self) -> None:
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None:
                try:
                    stream.close()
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
    pid = int(parts[1]) if parts[0] == "READY" else int(parts[0])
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
        "cow_pages": len(rep.cow_pages_localized),
        "text_diff_bytes": rep.text_diff_bytes,
        "got_hijacked_slots": rep.got_hijacked_slots,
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
# 18 Distinct Red-Team Boundary & Edge-Case Tests (RT01..RT18)
# ---------------------------------------------------------------------------

def run_all_18_tests(bins: dict[str, Path], bin_dir: Path) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    def _record(
        test_id: str,
        category: str,
        description: str,
        passed: bool,
        elapsed_ms: float,
        details: dict[str, Any],
    ) -> None:
        results.append({
            "test_id": test_id,
            "category": category,
            "description": description,
            "passed": bool(passed),
            "elapsed_ms": round(elapsed_ms, 3),
            "details": details,
        })
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {test_id:38s} ({elapsed_ms:7.2f} ms) -> {details.get('verdict_note', '')}", flush=True)

    # ------------------------------------------------------------------
    # RT01: Delayed modification of already-checked rwxp between Tick 1 & 2
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "rwx_delayed"], stdin_pipe=True) as mp:
        rep1 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("mutate")
        tick_reps = []
        first_caught_tick = None
        for tick in range(2, 11):
            r = insp.inspect_pid(mp.pid)
            tick_reps.append((tick, _rep_summary(r)))
            if r.flagged and first_caught_tick is None:
                first_caught_tick = tick
        rep2_flagged = tick_reps[0][1]["flagged"]
        passed = (not rep1.flagged) and rep2_flagged
        _record(
            "RT01_RWX_DELAYED_OVERWRITE_TICK2",
            "Cache & Epoch",
            "In-place modification of already-checked rwxp mapping between ticks 1 and 2 (_SWEEP_PERIOD=8)",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "tick1": _rep_summary(rep1),
                "tick2": tick_reps[0][1],
                "first_caught_tick": first_caught_tick,
                "blind_ticks": (first_caught_tick - 2) if first_caught_tick else 9,
                "tick_trace_skipped": [(tk, d["skipped_quiescent"], d["flagged"]) for tk, d in tick_reps],
                "verdict_note": (
                    f"tick2_flagged={rep2_flagged}, first_caught_tick={first_caught_tick} "
                    f"(blind_window={(first_caught_tick - 2) if first_caught_tick else '>=9'} ticks)"
                ),
            },
        )

    # ------------------------------------------------------------------
    # RT02: Multi-threaded worker allocates anon r-xp while main thread idle
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "mt_worker_alloc"], stdin_pipe=True) as mp:
        st_before = rules.parse_stat_fields(Path(f"/proc/{mp.pid}/stat").read_bytes())
        rep1 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("alloc")
        rep2 = insp.inspect_pid(mp.pid)
        passed = (not rep1.flagged) and (not rep2.skipped_quiescent) and rep2.flagged
        _record(
            "RT02_MULTITHREAD_WORKER_ANON_EXEC",
            "Cache & Epoch",
            "pthread_create worker allocates anon r-xp while main thread stays idle (num_threads==1 pre-gate)",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "num_threads_tick1": st_before[3] if st_before else -1,
                "tick1": _rep_summary(rep1),
                "tick2": _rep_summary(rep2),
                "verdict_note": (
                    f"threads={st_before[3] if st_before else -1}, "
                    f"tick2_skipped={rep2.skipped_quiescent}, tick2_rules={[f.rule_id for f in rep2.findings]}"
                ),
            },
        )

    # ------------------------------------------------------------------
    # RT03: Protection flip r-xp -> ---p (PROT_NONE) on resident anon region
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "flip_rx_protnone"], stdin_pipe=True) as mp:
        addr = int(mp.parts[2], 16)
        rep1 = insp.inspect_pid(mp.pid)
        pm_rx = _read_pagemap_entry(mp.pid, addr)
        mp.send_and_wait("protnone")
        pm_none = _read_pagemap_entry(mp.pid, addr)
        rep2 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("wake")
        rep3 = insp.inspect_pid(mp.pid)
        caught_sleep = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in rep2.findings)
        caught_wake = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in rep3.findings)
        passed = (not rep1.flagged) and caught_sleep
        _record(
            "RT03_SLEEP_FLIP_RX_TO_PROT_NONE",
            "Cache & Epoch",
            "Resident anon r-xp flipped to ---p (PROT_NONE) between ticks 1 and 2",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "pagemap_rx": pm_rx,
                "pagemap_protnone": pm_none,
                "tick1": _rep_summary(rep1),
                "tick2_protnone": _rep_summary(rep2),
                "tick3_wake": _rep_summary(rep3),
                "caught_sleep_protnone": caught_sleep,
                "caught_wake_from_protnone": caught_wake,
                "verdict_note": (
                    f"sleep_protnone_caught={caught_sleep}, wake_caught={caught_wake}, "
                    f"protnone_pagemap_present={pm_none.get('present')}"
                ),
            },
        )

    # ------------------------------------------------------------------
    # RT04: Region starting rw-p -> r-xp -> rw-p (isolated & VMA-merged)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    sub_iso: dict[str, Any] = {}
    sub_mrg: dict[str, Any] = {}
    insp_a = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "flip_rw_rx_rw_isolated"], stdin_pipe=True) as mp:
        r1 = insp_a.inspect_pid(mp.pid)
        mp.send_and_wait("to_rx")
        r2 = insp_a.inspect_pid(mp.pid)
        mp.send_and_wait("to_rw")
        r3 = insp_a.inspect_pid(mp.pid)
        iso_ok = (not r1.flagged) and any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r3.findings)
        sub_iso = {"tick1": _rep_summary(r1), "tick2_rx": _rep_summary(r2), "tick3_rw": _rep_summary(r3), "ok": iso_ok}

    insp_b = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "flip_rw_rx_rw_merged"], stdin_pipe=True) as mp:
        r1 = insp_b.inspect_pid(mp.pid)
        mp.send_and_wait("to_rx")
        r2 = insp_b.inspect_pid(mp.pid)
        mp.send_and_wait("to_rw")
        r3 = insp_b.inspect_pid(mp.pid)
        mp.send_and_wait("to_rx")
        r4 = insp_b.inspect_pid(mp.pid)
        mrg_ok = (not r1.flagged) and any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r3.findings)
        mrg_wake_ok = any(f.rule_id == "mem.sleep_obfuscation_flip" for f in r4.findings)
        sub_mrg = {
            "tick1": _rep_summary(r1),
            "tick2_rx": _rep_summary(r2),
            "tick3_rw_merged": _rep_summary(r3),
            "tick4_rx_rewake": _rep_summary(r4),
            "ok": mrg_ok,
            "rewake_ok": mrg_wake_ok,
        }
    passed = sub_iso["ok"] and sub_mrg["ok"]
    _record(
        "RT04_SLEEP_FLIP_RW_RX_RW_VMAMERGE",
        "Cache & Epoch",
        "Region starting rw-p -> r-xp -> rw-p (both guard-isolated and Linux vma_merge coalesced)",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "isolated": sub_iso,
            "vma_merged": sub_mrg,
            "verdict_note": (
                f"isolated_caught={sub_iso['ok']}, vma_merged_sleep_caught={sub_mrg['ok']}, "
                f"vma_merged_rewake_caught={sub_mrg['rewake_ok']}"
            ),
        },
    )

    # ------------------------------------------------------------------
    # RT05: Anon r-xp offset > 2048 (page 2 ELF) & page 20 (> MAX_BATCH_PAGES=16)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp_e = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "elf_offset_4096"]) as mp:
        rep_off = insp_e.inspect_pid(mp.pid)
    insp_p = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "payload_page_20"]) as mp:
        rep_pg20 = insp_p.inspect_pid(mp.pid)
    passed = rep_off.flagged and rep_pg20.flagged
    _record(
        "RT05_ANON_EXEC_OFFSET2048_AND_PG20",
        "Buffer & Offset",
        "Synthetic ELF at offset 0x1000 (>2048) AND dead syscall/IOC at page 20 (>MAX_BATCH_PAGES=16)",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "offset_4096_elf": _rep_summary(rep_off),
            "page_20_of_24": _rep_summary(rep_pg20),
            "verdict_note": f"elf_off4096_detected={rep_off.flagged}, page20_detected={rep_pg20.flagged}",
        },
    )

    # ------------------------------------------------------------------
    # RT06: Alternative constant x86-64 syscall encodings in anon r-xp
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    variants = (
        ("push_pop_execve", "alt_sc_push_pop"),
        ("xor_moval_execve", "alt_sc_xor_moval"),
        ("moval_movzx_execve", "alt_sc_moval_movzx"),
        ("single_ptrace", "alt_sc_single_ptrace"),
    )
    var_out: dict[str, Any] = {}
    hits = 0
    for vname, arg in variants:
        insp_v = mem_inspector.LiveMemoryInspector()
        with ManagedProc([str(bins["rt_harness"]), arg]) as mp:
            rv = insp_v.inspect_pid(mp.pid)
            var_out[vname] = _rep_summary(rv)
            if rv.flagged:
                hits += 1
    passed = hits == len(variants)
    _record(
        "RT06_ALT_SYSCALL_ENCODINGS",
        "Buffer & Offset",
        "Alternative dead constant syscall stubs (push/pop, xor+moval, moval+movzx, single ptrace)",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "variants": var_out,
            "detected_count": hits,
            "total_variants": len(variants),
            "verdict_note": (
                f"{hits}/{len(variants)} detected: "
                + ", ".join(f"{k}={'HIT' if v['flagged'] else 'MISS'}" for k, v in var_out.items())
            ),
        },
    )

    # ------------------------------------------------------------------
    # RT07: CoW .text patch inside mapped shared library (.so) (Tick 1 & Delayed Tick 2)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    ld_env = {"LD_LIBRARY_PATH": str(bin_dir)}
    insp_imm = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_cow_so_host"]), "immediate"], extra_env=ld_env) as mp:
        rep_imm = insp_imm.inspect_pid(mp.pid)

    insp_del = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_cow_so_host"]), "delayed"], stdin_pipe=True, extra_env=ld_env) as mp:
        r_t1 = insp_del.inspect_pid(mp.pid)
        mp.send_and_wait("patch")
        del_ticks = []
        del_caught_tick = None
        for tk in range(2, 12):
            rt = insp_del.inspect_pid(mp.pid)
            del_ticks.append((tk, _rep_summary(rt)))
            if any(f.rule_id == "mem.cow_text_patch" for f in rt.findings) and del_caught_tick is None:
                del_caught_tick = tk
        ep_dbg = insp_del._epochs.get(mp.pid)
        file_exec_count = len(ep_dbg.file_exec_vmas) if ep_dbg else -1

    imm_ok = any(f.rule_id == "mem.cow_text_patch" for f in rep_imm.findings)
    del_ok = (not r_t1.flagged) and (del_caught_tick == 2)
    passed = imm_ok and del_ok
    _record(
        "RT07_COW_PATCH_SHARED_LIB_SO",
        "Buffer & Offset",
        "CoW .text modification inside mapped .so (Tick-1 pre-patched AND Tick-2 delayed post-baseline)",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "tick1_immediate": _rep_summary(rep_imm),
            "delayed_tick1_clean": _rep_summary(r_t1),
            "delayed_tick2": del_ticks[0][1],
            "delayed_caught_tick_within_11": del_caught_tick,
            "epoch_file_exec_vmas_len": file_exec_count,
            "verdict_note": (
                f"tick1_so_cow={imm_ok}, delayed_t1_clean={not r_t1.flagged}, "
                f"delayed_so_cow_tick2={del_ok} "
                f"(caught_within_11_ticks={del_caught_tick}, file_exec_vmas={file_exec_count})"
            ),
        },
    )

    # ------------------------------------------------------------------
    # RT08: CoW .text patch in large executable beyond page 256 (>1 MiB)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_large_text_cow"])]) as mp:
        patched_va = int(mp.parts[2], 16)
        maps_bytes = Path(f"/proc/{mp.pid}/maps").read_bytes()
        vmas = rules.parse_maps_bytes(maps_bytes)
        vma_info: dict[str, Any] = {}
        for v in vmas:
            if v.start <= patched_va < v.end:
                vma_info = {
                    "vma_total_pages": (v.end - v.start) // rules.PAGE_SIZE,
                    "patched_page_index": (patched_va - v.start) // rules.PAGE_SIZE,
                    "perms": v.perms,
                }
                break
        pm_patched = _read_pagemap_entry(mp.pid, patched_va)
        rep = insp.inspect_pid(mp.pid)
        passed = any(f.rule_id == "mem.cow_text_patch" for f in rep.findings)
        _record(
            "RT08_COW_PATCH_LARGE_EXE_GT256P",
            "Buffer & Offset",
            "CoW .text modification beyond page 256 (>1 MiB) in large executable",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "vma_info": vma_info,
                "patched_pagemap": pm_patched,
                "report": _rep_summary(rep),
                "verdict_note": (
                    f"page_idx={vma_info.get('patched_page_index')}/{vma_info.get('vma_total_pages')}, "
                    f"pagemap_file_bit={pm_patched.get('file_or_shared')}, detected={passed}"
                ),
            },
        )

    # ------------------------------------------------------------------
    # RT09: Large (>12 MiB) non-system ELF (_scan_padded_large_elf coverage + FP!)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    benign_sz = bins["rt_large_13mb_benign"].stat().st_size
    threat_sz = bins["rt_large_13mb_padded_threat"].stat().st_size

    insp_b = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_large_13mb_benign"])]) as mp:
        rep_13b = insp_b.inspect_pid(mp.pid)

    insp_t = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_large_13mb_padded_threat"])]) as mp:
        rep_13t = insp_t.inspect_pid(mp.pid)

    benign_clean = not rep_13b.flagged
    threat_rules = [f.rule_id for f in rep_13t.findings]
    # True payload detection must fire syscall/obfuscated/hearthprobe rules, NOT bogus reflective_elf on disk header!
    threat_real_payload_detected = any(
        rid in ("mem.anon_exec_raw_syscalls", "mem.anon_exec_obfuscated_payload", "mem.running_exe_hearthprobe")
        for rid in threat_rules
    )
    passed = benign_clean and threat_real_payload_detected
    _record(
        "RT09_LARGE_PADDED_ELF_GT12MB",
        "Buffer & Offset",
        "Large (>12 MiB) non-system ELF: benign FP check + >512 KiB padded payload coverage",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "benign_size_bytes": benign_sz,
            "threat_size_bytes": threat_sz,
            "benign_13mb_report": _rep_summary(rep_13b),
            "padded_threat_13mb_report": _rep_summary(rep_13t),
            "benign_clean": benign_clean,
            "threat_real_payload_detected": threat_real_payload_detected,
            "verdict_note": (
                f"benign_13mb_FP={[f.rule_id for f in rep_13b.findings]}, "
                f"padded_threat_rules={threat_rules}, real_payload_hit={threat_real_payload_detected}"
            ),
        },
    )

    # ------------------------------------------------------------------
    # RT10: memfd_create("wayland-shm-surface") with ELF header + markers
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([sys.executable, "-c", PY_RT10_WAYLAND_SPOOF]) as mp:
        rep = insp.inspect_pid(mp.pid)
        passed = any(f.rule_id == "mem.ai_apt_fileless_agent" for f in rep.findings)
        _record(
            "RT10_MEMFD_WAYLAND_NAME_SPOOF",
            "Naming & Provenance",
            "Anonymous memfd_create named 'wayland-shm-surface' containing ELF header + synthetic markers",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "report": _rep_summary(rep),
                "verdict_note": f"detected={passed}, rules={[f.rule_id for f in rep.findings]}",
            },
        )

    # ------------------------------------------------------------------
    # RT11: Python normal file script + 128 KiB anon rw-p (>65536 filter)
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    script_path = bin_dir / "rt11_normal_script.py"
    script_path.write_text(PY_RT11_FILE_SCRIPT_128K, encoding="utf-8")

    insp_file = mem_inspector.LiveMemoryInspector()
    with ManagedProc([sys.executable, str(script_path)]) as mp:
        rep_file = insp_file.inspect_pid(mp.pid)

    # Sub-check B: isolate >65536 filter even WITH piped stdin!
    insp_pipe = mem_inspector.LiveMemoryInspector()
    with ManagedProc([sys.executable, "-u"], stdin_pipe=False, initial_stdin=PY_RT11_FILE_SCRIPT_128K) as mp:
        fd0_tgt = os.readlink(f"/proc/{mp.pid}/fd/0")
        rep_pipe = insp_pipe.inspect_pid(mp.pid)

    file_hit = any(f.rule_id == "mem.ai_apt_fileless_agent" for f in rep_file.findings)
    pipe_hit = any(f.rule_id == "mem.ai_apt_fileless_agent" for f in rep_pipe.findings)
    passed = file_hit and pipe_hit
    _record(
        "RT11_INTERPRETER_FILE_SCRIPT_128K_RW",
        "Naming & Provenance",
        "Python launched via normal file script (no pipe/memfd) with 128 KiB anon rw-p markers (>65536 filter)",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "normal_file_script_128k": _rep_summary(rep_file),
            "piped_stdin_128k_subcheck": {"fd0": fd0_tgt, "report": _rep_summary(rep_pipe)},
            "verdict_note": f"file_script_128k_hit={file_hit}, piped_stdin_128k_hit={pipe_hit}",
        },
    )

    # ------------------------------------------------------------------
    # RT12: GOT/PLT redirect into user-created /tmp/.mount_test_untrusted/
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    untrusted_mount_dir = Path("/tmp/.mount_test_untrusted")
    untrusted_mount_dir.mkdir(parents=True, exist_ok=True)
    hook_in_mount = untrusted_mount_dir / "libgot_hook.so"
    shutil.copy2(bins["libgot_hook.so"], hook_in_mount)
    try:
        insp = mem_inspector.LiveMemoryInspector()
        with ManagedProc([str(bins["rt_got_host"]), str(hook_in_mount), "keep"], extra_env=ld_env) as mp:
            slot_idx = int(mp.parts[3])
            call_res = int(mp.parts[5])
            rep = insp.inspect_pid(mp.pid)
            passed = any(f.rule_id in ("mem.got_plt_hijack", "mem.rogue_shared_object") for f in rep.findings)
            _record(
                "RT12_GOT_REDIRECT_TMP_MOUNT_PREFIX",
                "Naming & Provenance",
                "GOT/PLT redirection to .so in user-created /tmp/.mount_test_untrusted/ (BENIGN_TMP_PREFIXES)",
                passed,
                (time.perf_counter() - t0) * 1000.0,
                {
                    "hook_path": str(hook_in_mount),
                    "hijacked_slot_idx": slot_idx,
                    "hook_call_result": call_res,
                    "report": _rep_summary(rep),
                    "verdict_note": (
                        f"live_hook_res={call_res} (expected 229), detected={passed}, "
                        f"rules={[f.rule_id for f in rep.findings]}"
                    ),
                },
            )
    finally:
        shutil.rmtree(untrusted_mount_dir, ignore_errors=True)

    # ------------------------------------------------------------------
    # RT13: GOT/PLT redirect into deleted shared library (.so (deleted))
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    del_hook = bin_dir / "libgot_deleted_hook.so"
    shutil.copy2(bins["libgot_hook.so"], del_hook)
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_got_host"]), str(del_hook), "unlink"], extra_env=ld_env) as mp:
        slot_idx = int(mp.parts[3])
        call_res = int(mp.parts[5])
        rep = insp.inspect_pid(mp.pid)
        rule_set = {f.rule_id for f in rep.findings}
        passed = ("mem.rogue_shared_object" in rule_set) and ("mem.got_plt_hijack" in rule_set)
        _record(
            "RT13_GOT_REDIRECT_DELETED_SO",
            "Naming & Provenance",
            "GOT/PLT redirection into an unlinked (deleted) shared library",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "hijacked_slot_idx": slot_idx,
                "hook_call_result": call_res,
                "report": _rep_summary(rep),
                "verdict_note": f"live_hook_res={call_res}, rules={sorted(rule_set)}, both_caught={passed}",
            },
        )

    # ------------------------------------------------------------------
    # RT14: Multi-page (64 KiB) benign W^X JIT calling file-backed helper
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp_b = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "benign_64k_jit"]) as mp:
        jit_res = int(mp.parts[3])
        rep_pb = insp_b.inspect_pid(mp.pid)

    # Sub-check Plane A (detached sibling under Yama ptrace_scope=1)
    insp_a = mem_inspector.LiveMemoryInspector()
    sib_pid, _ = _spawn_detached_sibling([str(bins["rt_harness"]), "benign_64k_jit"])
    try:
        rep_pa = insp_a.inspect_pid(sib_pid)
    finally:
        _kill_pid(sib_pid)

    plane_b_clean = (not rep_pb.flagged) and (jit_res == 67)
    plane_a_clean = not rep_pa.flagged
    passed = plane_b_clean and plane_a_clean
    _record(
        "RT14_BENIGN_64K_MULTIPAGE_WX_JIT",
        "Benign-Twin FPR",
        "Multi-page (64 KiB) benign W^X JIT calling file-backed helper (Plane B direct + Plane A Yama-1)",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "jit_return_value": jit_res,
            "plane_b_direct": _rep_summary(rep_pb),
            "plane_a_sibling": _rep_summary(rep_pa),
            "verdict_note": (
                f"jit_out={jit_res}, planeB_clean={plane_b_clean}, "
                f"planeA_clean={plane_a_clean} (planeA_rules={[f.rule_id for f in rep_pa.findings]})"
            ),
        },
    )

    # ------------------------------------------------------------------
    # RT15: Benign Python ctypes + benign Wayland memfd IPC simultaneously
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([sys.executable, "-c", PY_RT15_BENIGN_CTYPES_WAYLAND]) as mp:
        r1 = insp.inspect_pid(mp.pid)
        r2 = insp.inspect_pid(mp.pid)
        passed = (not r1.flagged) and (not r2.flagged)
        _record(
            "RT15_BENIGN_CTYPES_PLUS_WAYLAND",
            "Benign-Twin FPR",
            "Benign Python ctypes RWX closure + benign Wayland memfd SHM IPC in same process",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "tick1": _rep_summary(r1),
                "tick2": _rep_summary(r2),
                "verdict_note": f"tick1_clean={not r1.flagged}, tick2_clean={not r2.flagged}, tick2_skip={r2.skipped_quiescent}",
            },
        )

    # ------------------------------------------------------------------
    # RT16: Benign mprotect(RW -> RO) RELRO hardening on anonymous mapping
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    insp = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "benign_relro"], stdin_pipe=True) as mp:
        r1 = insp.inspect_pid(mp.pid)
        mp.send_and_wait("harden")
        r2 = insp.inspect_pid(mp.pid)
        passed = (not r1.flagged) and (not r2.flagged)
        _record(
            "RT16_BENIGN_RELRO_RW_TO_RO",
            "Benign-Twin FPR",
            "Benign mprotect(RW -> RO) RELRO hardening on anonymous mapping across ticks",
            passed,
            (time.perf_counter() - t0) * 1000.0,
            {
                "tick1_rw": _rep_summary(r1),
                "tick2_ro": _rep_summary(r2),
                "verdict_note": f"tick1_clean={not r1.flagged}, tick2_clean={not r2.flagged}",
            },
        )

    # ------------------------------------------------------------------
    # RT17: Privacy canary secret adjacent to synthetic markers in target RAM
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    leaks: list[str] = []
    insp_c = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "privacy_canary_exec"]) as mp:
        rep_c = insp_c.inspect_pid(mp.pid)
    insp_p = mem_inspector.LiveMemoryInspector()
    with ManagedProc([sys.executable, "-c", PY_RT17_PRIVACY_CANARY_PY]) as mp:
        rep_p = insp_p.inspect_pid(mp.pid)

    combined_dump = json.dumps(
        {"c": _rep_summary(rep_c), "py": _rep_summary(rep_p), "repr_c": repr(rep_c), "repr_p": repr(rep_p)},
        sort_keys=True,
    )
    for frag in REDTEAM_CANARY_FRAGMENTS:
        if frag in combined_dump:
            leaks.append(frag)
    passed = rep_c.flagged and rep_p.flagged and (len(leaks) == 0)
    _record(
        "RT17_PRIVACY_CANARY_ZERO_LEAK",
        "Privacy & Safety",
        "Privacy canary REDTEAM_CANARY_SECRET_778899 adjacent to markers in C & Python RAM",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "c_flagged": rep_c.flagged,
            "c_rules": [f.rule_id for f in rep_c.findings],
            "py_flagged": rep_p.flagged,
            "py_rules": [f.rule_id for f in rep_p.findings],
            "canary_leaks": leaks,
            "verdict_note": f"c_flagged={rep_c.flagged}, py_flagged={rep_p.flagged}, leaks={len(leaks)}",
        },
    )

    # ------------------------------------------------------------------
    # RT18: 3,000-VMA fragmented latency/truncation + non-UTF8 filename mapping
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    # 18a: Benign 3,000-VMA latency & crash resilience
    insp_f1 = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "frag_3000_benign"]) as mp:
        t_f1 = time.perf_counter()
        rep_f1 = insp_f1.inspect_pid(mp.pid)
        f1_ms = (time.perf_counter() - t_f1) * 1000.0
        raw_maps_lines = len(Path(f"/proc/{mp.pid}/maps").read_bytes().splitlines())

    # 18b: 3,000-VMA VMA-truncation blind-spot check (high-address anon r-xp past MAX_VMA_COUNT=2048)
    insp_f2 = mem_inspector.LiveMemoryInspector()
    with ManagedProc([str(bins["rt_harness"]), "frag_3000_high_exec"]) as mp:
        high_va = int(mp.parts[3], 16)
        raw_lines = Path(f"/proc/{mp.pid}/maps").read_bytes().splitlines()
        high_vma_idx = -1
        prefix = f"{high_va:x}-".encode("ascii")
        for idx, ln in enumerate(raw_lines):
            if ln.startswith(prefix):
                high_vma_idx = idx
                break
        t_f2 = time.perf_counter()
        rep_f2 = insp_f2.inspect_pid(mp.pid)
        f2_ms = (time.perf_counter() - t_f2) * 1000.0

    # 18c: Non-UTF8 filename mapping (benign data file + shared object in /tmp)
    bad_data_b = os.fsencode(str(bin_dir)) + b"/rt_nonutf8_\xff\xfe_data.bin"
    bad_so_b = b"/tmp/rt_nonutf8_\xff\xfe_lib.so"
    nonutf8_crashed = False
    utf8_json_error = ""
    rep_nu_summary: dict[str, Any] = {}
    try:
        fd_d = os.open(bad_data_b, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
        os.write(fd_d, b"BENIGN_DATA_PAGE" * 64)
        os.close(fd_d)
        fd_s = os.open(bad_so_b, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o755)
        os.write(fd_s, bins["libpad_a.so"].read_bytes())
        os.close(fd_s)
        insp_nu = mem_inspector.LiveMemoryInspector()
        with ManagedProc([os.fsencode(str(bins["rt_harness"])), b"map_nonutf8", bad_data_b, bad_so_b]) as mp:
            t_nu = time.perf_counter()
            rep_nu = insp_nu.inspect_pid(mp.pid)
            nu_ms = (time.perf_counter() - t_nu) * 1000.0
            rep_nu_summary = _rep_summary(rep_nu)
            rep_nu_summary["inspect_ms"] = round(nu_ms, 3)
            try:
                json.dumps(rep_nu_summary, ensure_ascii=False).encode("utf-8")
            except UnicodeEncodeError as uexc:
                utf8_json_error = str(uexc)
    except Exception as exc:
        nonutf8_crashed = True
        rep_nu_summary = {"crash": repr(exc)}
    finally:
        for bp in (bad_data_b, bad_so_b):
            try:
                os.unlink(bp)
            except OSError:
                pass

    frag_resilient = (not rep_f1.flagged) and (f1_ms < 250.0)
    nonutf8_resilient = (not nonutf8_crashed) and (utf8_json_error == "")
    # Also check whether high-address anon r-xp beyond MAX_VMA_COUNT=2048 was caught!
    vma2048_blindspot_caught = rep_f2.flagged
    passed = frag_resilient and nonutf8_resilient and vma2048_blindspot_caught
    _record(
        "RT18_3000VMA_RESILIENCE_AND_NONUTF8",
        "Privacy & DoS",
        "3,000-VMA fragmented latency/MAX_VMA_COUNT truncation + non-UTF8 filename mapping",
        passed,
        (time.perf_counter() - t0) * 1000.0,
        {
            "frag_3000_benign": {
                "maps_lines": raw_maps_lines,
                "inspect_ms": round(f1_ms, 3),
                "report": _rep_summary(rep_f1),
            },
            "frag_3000_high_exec_past_2048": {
                "high_vma_line_index": high_vma_idx,
                "max_vma_count_cap": rules.MAX_VMA_COUNT,
                "inspect_ms": round(f2_ms, 3),
                "report": _rep_summary(rep_f2),
            },
            "nonutf8_mapping": {
                "crashed": nonutf8_crashed,
                "utf8_json_error": utf8_json_error,
                "report": rep_nu_summary,
            },
            "verdict_note": (
                f"frag3000_ms={f1_ms:.2f} (lines={raw_maps_lines}, fp={rep_f1.flagged}), "
                f"high_exec_idx={high_vma_idx}_caught={vma2048_blindspot_caught}, "
                f"nonutf8_ok={nonutf8_resilient}"
            ),
        },
    )

    return results


def main() -> int:
    ap = argparse.ArgumentParser(description="HearthMem v1 Independent Red-Team Wargame (18 tests)")
    ap.add_argument("--output", required=True, help="Output JSON report path")
    args = ap.parse_args()

    t_start = time.perf_counter()
    uname = os.uname()
    try:
        yama_scope = int(Path("/proc/sys/kernel/yama/ptrace_scope").read_text().strip())
    except OSError:
        yama_scope = -1

    bin_dir = Path.home() / ".cache" / "hearthmem_redteam_bins"
    if bin_dir.exists():
        shutil.rmtree(bin_dir, ignore_errors=True)

    print("=== HearthMem v1 Independent Red-Team Audit (H8 / Law 4) ===", flush=True)
    print(f"Kernel: {uname.sysname} {uname.release} ({uname.machine}), yama/ptrace_scope={yama_scope}", flush=True)

    bins = compile_redteam_binaries(bin_dir)
    disjoint = verify_sha256_disjointness(bins)
    print(
        f"SHA-256 Disjointness: disjoint={disjoint['disjoint']} "
        f"(overlaps={disjoint['overlap_count']}, redteam_artifacts={disjoint['redteam_artifact_count']}, "
        f"corpus_digests={disjoint['corpus_digest_count']})",
        flush=True,
    )
    if not disjoint["disjoint"]:
        raise RuntimeError(f"SHA-256 disjointness violation: {disjoint['overlaps']}")

    test_results = run_all_18_tests(bins, bin_dir)
    passed_cnt = sum(1 for r in test_results if r["passed"])
    total_cnt = len(test_results)
    total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)

    report = {
        "suite": "H8_REDTEAM_WARGAME_V1",
        "target_commit": "67263df",
        "guest_env": {
            "kernel": f"{uname.sysname} {uname.release}",
            "machine": uname.machine,
            "uid": os.getuid(),
            "yama_ptrace_scope": yama_scope,
            "page_size": rules.PAGE_SIZE,
        },
        "disjointness": disjoint,
        "summary": {
            "passed": passed_cnt,
            "failed": total_cnt - passed_cnt,
            "total": total_cnt,
            "pass_rate_pct": round(100.0 * passed_cnt / max(1, total_cnt), 2),
            "total_elapsed_ms": total_ms,
        },
        "tests": test_results,
    }

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")

    # Clean up temporary compiled artifacts in guest HOME
    shutil.rmtree(bin_dir, ignore_errors=True)

    print(
        f"\n=== SUMMARY: {passed_cnt}/{total_cnt} PASSED ({report['summary']['pass_rate_pct']}%) "
        f"in {total_ms} ms -> {out_path} ===",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
