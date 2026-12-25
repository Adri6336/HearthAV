// SPDX-License-Identifier: GPL-2.0-only
#include <linux/types.h>
#include "gate.h"

struct report {
    const struct totals *live;
    struct totals previous;
    __u64 generation;
    __u32 uid;
    int dir, failed;
};

int start_report(struct report *out, __u32 uid);
void update_report(struct report *out);
