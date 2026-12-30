// SPDX-License-Identifier: GPL-2.0-only
#include "abi.h"
#include "spec.h"
#define hearth_streq spec_compare
#include "names.inc"

// Both arms have this identical body apart from loop pragmas.
static int candidate_leaf(const char *leaf) {
#include "leaf.inc"
}

int main(void) {
    char leaf[256];
    __CPROVER_havoc_object(leaf);
    int actual = candidate_leaf(leaf);
    int expected = spec_python_leaf(leaf);
    __CPROVER_assert(actual == expected, "H2.leaf");
}
