// SPDX-License-Identifier: GPL-2.0-only
#include "dual.h"
#include "spec.h"

int main(void) {
    __u32 uid = nondet_u32(), mode = nondet_u32();
    _Bool writing = nondet_bool();
    int h = host_unsafe_managed_image(uid, mode, writing);
    int k = bpf_unsafe_managed_image(uid, mode, writing);
    int e = spec_unsafe(uid, mode, writing);
    __CPROVER_assert(h == e && k == e, "H2.image");
}
