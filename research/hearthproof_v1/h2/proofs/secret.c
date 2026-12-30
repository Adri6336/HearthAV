// SPDX-License-Identifier: GPL-2.0-only
#include "dual.h"
#include "spec.h"

// Extra support for the private-state subroutine called by classify_access.
int main(void) {
    char name[32];
    __CPROVER_havoc_object(name);
    int h = host_is_hearth_state_secret(name);
    int k = bpf_is_hearth_state_secret(name);
    int e = spec_private_state(name);
    __CPROVER_assert(h == e && k == e, "H2.secret");
}
