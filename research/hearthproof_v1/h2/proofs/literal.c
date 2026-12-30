// SPDX-License-Identifier: GPL-2.0-only
#include "dual.h"
#include "spec.h"

// Direct whole-body check, including every constant width in policy.h.
int main(void) {
    char a[64], b[64];
    __CPROVER_havoc_object(a);
    __CPROVER_havoc_object(b);
    __u32 n = nondet_u32();
    __CPROVER_assume(n <= sizeof(a));
    int h = host_hearth_streq(a, b, n);
    int k = bpf_hearth_streq(a, b, n);
    int e = spec_compare(a, b, n);
    __CPROVER_assert(h == e && k == e, "H2.literal");
}
