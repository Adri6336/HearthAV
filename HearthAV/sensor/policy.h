// SPDX-License-Identifier: GPL-2.0-only
#ifndef HEARTH_SENSOR_POLICY_H
#define HEARTH_SENSOR_POLICY_H
#include "event.h"

struct anchor {
    __u64 ino;
    __u32 dev, reserved;
};

struct settings {
    struct anchor home, etc, spool, usr;
    __u32 uid, reserved;
};

// A component by itself is never a file category. Its position below an
// anchored directory, plus the leaf for profile data, determines the label.
enum label {
    UNKNOWN, SECRET, DOCS, INBOX, STARTUP, CONFIG, MOZILLA, FIREFOX, CHROMIUM,
    DATABASE, EDITOR, MCP, AUTOSTART, SYSTEMD, FISH, FISH_INIT, PYTHON_SITE,
    CRON, PRELOAD, CONFIGURED_TOOL, SOURCE, CACHE
};

// Internal marker. Never publish this category. Ordinary browser state and
// caches should not fill the origin map just because a browser wrote them.
#define CACHE_DATA NUM_CLASSES

static inline __u32 home_class(__u32 top, __u32 second, __u32 leaf, int immediate) {
    switch (top) {
    case DOCS: return DOCUMENT;
    case INBOX: return DOWNLOAD;
    case SECRET: return CREDENTIAL;
    case STARTUP:
    case MCP: return immediate ? PERSISTENCE : OTHER;
    case EDITOR: return leaf == MCP ? PERSISTENCE : OTHER;
    case CACHE: return CACHE_DATA;
    case MOZILLA:
        if (second == FIREFOX) return leaf == DATABASE ? CREDENTIAL : CACHE_DATA;
        break;
    case CONFIG:
        if (second == CHROMIUM) return leaf == DATABASE ? CREDENTIAL : CACHE_DATA;
        if (second == AUTOSTART || second == SYSTEMD ||
            (second == FISH && leaf == FISH_INIT) ||
            (second == CONFIGURED_TOOL && leaf == MCP)) return PERSISTENCE;
        break;
    }
    return OTHER;
}

static inline __u32 etc_class(__u32 top, int immediate) {
    return top == CRON || top == SYSTEMD || (immediate && top == PRELOAD) ? PERSISTENCE : OTHER;
}

static inline __u32 image_class(__u32 category, __u32 owner, __u32 mode) {
    return category != DOWNLOAD && (owner || (mode & 0022)) ? USER_EXEC : category;
}

static inline int memfd_name(const char *prefix) {
    return prefix[0] == 'm' && prefix[1] == 'e' && prefix[2] == 'm' &&
           prefix[3] == 'f' && prefix[4] == 'd' && prefix[5] == ':';
}
#endif
