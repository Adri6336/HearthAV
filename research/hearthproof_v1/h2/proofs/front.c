// SPDX-License-Identifier: GPL-2.0-only
#include "abi.h"

static const char *base;
// Terminal outcomes OTHER=0 and DOWNLOADS=1 are outside the tag range.
// All five flag bits and the suffix offset are recovered from this tag.
static int route(const char *rel, int core, int managed, int x, int w, int r) {
    __CPROVER_assert(rel >= base + 1 && rel <= base + 127 && __CPROVER_r_ok(rel, 295),
                     "H2.owned_relative");
    return 32 * (int)(rel - base) + 16 * !!core + 8 * !!managed + 4 * x + 2 * w + r;
}

#include "dual.h"
#include "spec.h"

int main(void) {
    char path[PATH_BYTES];
    struct policy rule;
    __CPROVER_havoc_object(&rule);
    __CPROVER_havoc_object(path);
    base = path;
    _Bool x = nondet_bool(), w = nondet_bool(), r = nondet_bool();
    int h = host_classify_access(&rule, path, x, w, r);
    int k = bpf_classify_access(&rule, path, x, w, r);
    int e = spec_classify(&rule, path, x, w, r);
    __CPROVER_assert(h == e && k == e, "H2.front");
}
