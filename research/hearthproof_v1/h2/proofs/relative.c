// SPDX-License-Identifier: GPL-2.0-only
#include "abi.h"

static const char *base;
static _Bool answer;
static int observe_python(const char *path) {
    __CPROVER_assert(path == base + 17 && __CPROVER_r_ok(path, 278), "H2.python_call");
    return answer;
}

#include "spec.h"
#define hearth_streq spec_compare
#define is_python_site_persist observe_python
#include "names.inc"
#include "helpers.inc"

static int candidate_relative(const struct policy *rule, const char *rel,
                              int exec, int writing, int reading) {
#include "relative.inc"
}

int main(void) {
    // Longest route is .local/lib/python + version + /site-packages/ + leaf.
    char path[17 + 7 + 15 + 256];
    struct policy rule;
    __CPROVER_havoc_object(&rule);
    __CPROVER_havoc_object(path);
    base = path;
    answer = nondet_bool();
    _Bool x = nondet_bool(), w = nondet_bool(), r = nondet_bool();
    int actual = candidate_relative(&rule, path, x, w, r);
    int expected = spec_relative(path, rule.core != 0, rule.core && rule.readers[0].ino,
                                 x, w, r);
    __CPROVER_assert(actual == expected, "H2.relative");
}
