// SPDX-License-Identifier: GPL-2.0-only
#include "dual.h"
#include "spec.h"

// One real word-loop step or the complete residual code at an arbitrary cut.
// Fragments come from the pinned BPF arm, including all memory operations.
static int transition(const char *s, const char *lit, __u32 n, __u32 i, __u64 diff) {
    __u32 start = i;
#include "transition.inc"
}

int main(void) {
    char a[PATH_BYTES], b[PATH_BYTES];
    __CPROVER_havoc_object(a);
    __CPROVER_havoc_object(b);
    __u32 n = nondet_u32(), i = nondet_u32();
    __u64 prior = nondet_u64();
    __CPROVER_assume(i <= n && n <= PATH_BYTES && i % 8 == 0 && (i != 0 || prior == 0));

    __u32 width = i + 8 <= n ? 8 : n - i;
    __CPROVER_assert(width <= 8 && i + width <= n &&
                     (width == 8 ? (n - i - width) / 8 < (n - i) / 8 : i + width == n),
                     "H2.progress");
    // A previously mismatched prefix has already returned on the host arm.
    int h = !prior && host_hearth_streq(a + i, b + i, width);
    int k = transition(a, b, n, i, prior);
    int e = !prior && spec_compare(a + i, b + i, width);
    __CPROVER_assert(h == e && k == e, "H2.step_equivalence");
}
