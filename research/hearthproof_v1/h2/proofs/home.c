// SPDX-License-Identifier: GPL-2.0-only
#include "dual.h"
#include "spec.h"

int main(void) {
    struct policy rule;
    char path[PATH_BYTES];
    __CPROVER_havoc_object(&rule);
    __CPROVER_havoc_object(path);
    __u32 n = nondet_u32();
    int h = host_home_prefix_match(&rule, path, n);
    int k = bpf_home_prefix_match(&rule, path, n);
    int e = spec_home(&rule, path, n);
    __CPROVER_assert(h == e && k == e, "H2.home");
}
