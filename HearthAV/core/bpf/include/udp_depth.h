// SPDX-License-Identifier: GPL-2.0-only
#pragma once

// One outstanding named send per thread. Only the outermost matched hook
// may supply its verdict. A missing return must never wrap the nesting count.
#define UDP_MAX_DEPTH 16
static inline unsigned udp_enter(unsigned depth) {
    return depth < UDP_MAX_DEPTH ? depth + 1 : 0;
}
static inline int udp_outer_return(unsigned *depth) {
    if (!*depth) return 0;
    return --*depth == 0;
}
