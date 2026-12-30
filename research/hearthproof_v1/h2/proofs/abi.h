// SPDX-License-Identifier: GPL-2.0-only
// Pure model types. Include the pinned unified policy layout before either arm.
#ifndef HEARTHPROOF_H2_ABI_H
#define HEARTHPROOF_H2_ABI_H
#ifndef __CPROVER__
#error "This translation unit is for CBMC only."
#endif
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
#define __always_inline inline
#define HEARTH_UNIFIED_GATE
#include "gate.h"
#include <limits.h>
#include <string.h>
_Static_assert(CHAR_BIT == 8 && sizeof(long) == 8 && sizeof(void *) == 8, "LP64");
_Static_assert(sizeof(__u16) == 2 && sizeof(__u32) == 4 && sizeof(__u64) == 8, "Linux widths");
#define PATH_BYTES 4096u

// CBMC 6.11 has a checked library body for memcpy, not the GCC spelling.
#define __builtin_memcpy memcpy
extern __u32 nondet_u32(void);
extern __u64 nondet_u64(void);
extern _Bool nondet_bool(void);
#endif
