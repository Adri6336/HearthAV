// SPDX-License-Identifier: GPL-2.0-only
#include "abi.h"

static const char *base, *leaf_out;
static _Bool answer;
static int observe_leaf(const char *leaf) {
    __CPROVER_assert(leaf >= base + 15 && leaf <= base + 22 && __CPROVER_r_ok(leaf, 256),
                     "H2.owned_leaf");
    leaf_out = leaf;
    return answer;
}

#include "dual.h"
#include "spec.h"

int main(void) {
    char path[PATH_BYTES];
    __CPROVER_havoc_object(path);
    base = path;
    answer = nondet_bool();
    int h = host_is_python_site_persist(path);
    const char *hl = leaf_out;
    leaf_out = 0;
    int k = bpf_is_python_site_persist(path);
    const char *kl = leaf_out;
    leaf_out = 0;
    int e = spec_python(path);
    __CPROVER_assert(h == e && k == e && hl == leaf_out && kl == leaf_out,
                     "H2.version");
}
