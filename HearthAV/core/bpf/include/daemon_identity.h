// SPDX-License-Identifier: GPL-2.0-only
#pragma once
// Process IDs can be reused while PID 1 is retaining the old generation.
// A zero start value means that the initial socket probe has not completed.
static __always_inline int matches_daemon(__u32 expected, __u64 birth,
                                          __u32 tgid, __u64 start) {
    return birth && birth == start && expected == tgid;
}
