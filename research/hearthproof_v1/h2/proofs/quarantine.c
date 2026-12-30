// SPDX-License-Identifier: GPL-2.0-only
#include "dual.h"
#include "spec.h"

int main(void) {
    // Model only the maximum readable prefix. Any access into the omitted
    // tail is a failed bounds check, even if still inside a 4096-byte path.
    char path[HOME_SIZE - 1 + sizeof(".local/state/hearthav/quarantine/") - 1];
    _Static_assert(sizeof(path) == 160 && sizeof(path) <= PATH_BYTES, "quarantine footprint");
    struct policy rule;
    __CPROVER_havoc_object(&rule);
    __CPROVER_havoc_object(path);
    int h = host_is_quarantine_path(&rule, path);
    int k = bpf_is_quarantine_path(&rule, path);
    int e = spec_quarantine(&rule, path);
    __CPROVER_assert(h == e && k == e, "H2.quarantine");
}
