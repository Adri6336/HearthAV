// SPDX-License-Identifier: GPL-2.0-only
#ifndef HEARTH_SENSOR_POLICY_H
#define HEARTH_SENSOR_POLICY_H
#include "event.h"

struct anchor {
    __u64 ino;
    __u32 dev, reserved;
};

#ifndef HEARTH_BTRFS_LAYOUT_DEFINED
#define HEARTH_BTRFS_LAYOUT_DEFINED
struct btrfs_layout {
    __u32 vfs_inode_off;
    __u32 root_off;
    __u32 anon_dev_off;
    __u32 valid;
};
_Static_assert(sizeof(struct btrfs_layout) == 16, "btrfs layout ABI");
#endif

struct settings {
    struct anchor home, etc, spool, usr;
    struct anchor documents, downloads, dedicated;
    __u32 uid, reserved;
};

// A component by itself is never a file category. Its position below an
// anchored directory, plus the leaf for profile data, determines the label.
enum label {
    UNKNOWN, SECRET, DOCS, INBOX, STARTUP, CONFIG, MOZILLA, FIREFOX, CHROMIUM,
    DATABASE, EDITOR, MCP, AUTOSTART, SYSTEMD, FISH, FISH_INIT, PYTHON_SITE,
    CRON, PRELOAD, CONFIGURED_TOOL, SOURCE, CACHE, SSH_DIR, AUTHORIZED,
    CREDENTIAL_FILE, DOCKER_DIR, DOCKER_CONFIG, CLOUD_DIR, CLAUDE_DIR,
    CLAUDE_SETTINGS, LOCAL_DIR, SHARE_DIR, USER_DIR, DBUS_DIR, SERVICES_DIR,
    INTERPRETER_NAME, MIMEAPPS, APPLICATIONS, USER_GENERATORS, FISH_DIR,
    NMH_DIR, LIBREWOLF, CONTAINERS_DIR, GNOME_SHELL, EXTENSIONS_DIR,
    DCONF_DIR, CARGO_DIR, CARGO_CRED, TOOL_CONFIG, PIP_DIR, PIP_CONFIG,
    UV_DIR, UV_CONFIG, TASKS_JSON, PYTHON_HOOK, ENV_DIR, LOCAL_BIN, AGENT_DIR
};

// Internal marker. Never publish this category. Ordinary browser state and
// caches should not fill the origin map just because a browser wrote them.
#define CACHE_DATA NUM_CLASSES
#define AUTHORIZED_KEY (NUM_CLASSES + 1)

static inline __u32 read_class(__u32 location) {
    if (location == AUTHORIZED_KEY) return CREDENTIAL;
    return location == SENSITIVE_PERSISTENCE ? PERSISTENCE : location;
}

static inline __u32 change_class(__u32 location) {
    return location == AUTHORIZED_KEY ? SENSITIVE_PERSISTENCE : location;
}

static inline __u32 local_class(__u32 third, __u32 fourth) {
    return ((third == SYSTEMD && (fourth == USER_DIR || fourth == USER_GENERATORS)) ||
            (third == DBUS_DIR && fourth == SERVICES_DIR) ||
            third == APPLICATIONS ||
            (third == GNOME_SHELL && fourth == EXTENSIONS_DIR)) ? SENSITIVE_PERSISTENCE : OTHER;
}

static __attribute__((always_inline)) inline __u32 home_class_ex(__u32 top, __u32 second, __u32 third,
                                                                 __u32 fourth, __u32 leaf, int depth) {
    switch (top) {
    case DOCS: return DOCUMENT;
    case INBOX: return DOWNLOAD;
    case SECRET: return CREDENTIAL;
    case CREDENTIAL_FILE: return depth == 1 ? CREDENTIAL : OTHER;
    case SSH_DIR:
        return depth == 2 && leaf == AUTHORIZED ? AUTHORIZED_KEY : CREDENTIAL;
    case DOCKER_DIR: return depth == 2 && leaf == DOCKER_CONFIG ? CREDENTIAL : OTHER;
    case CARGO_DIR:
        if (depth == 2 && leaf == CARGO_CRED) return CREDENTIAL;
        return depth == 2 && leaf == TOOL_CONFIG ? PERSISTENCE : OTHER;
    case PIP_DIR: return depth == 2 && leaf == PIP_CONFIG ? PERSISTENCE : OTHER;
    case CLAUDE_DIR:
        if (depth == 2 && leaf == CREDENTIAL_FILE) return CREDENTIAL;
        return depth == 2 && leaf == CLAUDE_SETTINGS ? SENSITIVE_PERSISTENCE : OTHER;
    case AGENT_DIR: return SENSITIVE_PERSISTENCE;
    case LOCAL_DIR:
        if (second == LOCAL_BIN) return SENSITIVE_PERSISTENCE;
        return second == SHARE_DIR && third == SECRET ? CREDENTIAL : OTHER;
    case STARTUP:
    case MCP: return depth == 1 ? PERSISTENCE : OTHER;
    case EDITOR: return leaf == MCP ? PERSISTENCE : OTHER;
    case CACHE: return CACHE_DATA;
    case MOZILLA:
        if (second == NMH_DIR) return SENSITIVE_PERSISTENCE;
        if (second == FIREFOX) return leaf == DATABASE ? CREDENTIAL : CACHE_DATA;
        break;
    case LIBREWOLF:
        if (second == NMH_DIR) return SENSITIVE_PERSISTENCE;
        return leaf == DATABASE ? CREDENTIAL : CACHE_DATA;
    case CONFIG:
        if (second == CHROMIUM) {
            if (third == NMH_DIR || fourth == NMH_DIR) return SENSITIVE_PERSISTENCE;
            return leaf == DATABASE ? CREDENTIAL : CACHE_DATA;
        }
        if (second == CLOUD_DIR) return CREDENTIAL;
        if (second == AUTOSTART || second == SYSTEMD || second == DCONF_DIR ||
            second == ENV_DIR || (depth == 2 && second == MIMEAPPS))
            return SENSITIVE_PERSISTENCE;
        if (second == CONTAINERS_DIR && third == SYSTEMD) return SENSITIVE_PERSISTENCE;
        if ((second == FISH && (leaf == FISH_INIT || third == FISH_DIR)) ||
            (second == CONFIGURED_TOOL && (leaf == MCP || leaf == TASKS_JSON || leaf == CLAUDE_SETTINGS)) ||
            (second == PIP_DIR && leaf == PIP_CONFIG) ||
            (second == UV_DIR && leaf == UV_CONFIG) ||
            (second == SOURCE && depth == 3 && leaf == TOOL_CONFIG))
            return PERSISTENCE;
        break;
    }
    return OTHER;
}

static inline __u32 home_class(__u32 top, __u32 second, __u32 leaf, int depth) {
    return home_class_ex(top, second, UNKNOWN, UNKNOWN, leaf, depth);
}

static inline __u32 etc_class(__u32 top, int immediate) {
    return top == CRON || top == SYSTEMD || (immediate && top == PRELOAD) ? PERSISTENCE : OTHER;
}

static inline __u32 image_class(__u32 category, __u32 owner, __u32 mode) {
    return category != DOWNLOAD && (owner || (mode & 0022)) ? USER_EXEC : category;
}

// Input is a full zero-padded component, never argv or a command line.
static inline int version_suffix(const char *v) {
    if (!*v) return 1;
    if (v[0] < '0' || v[0] > '9') return 0;
    if (!v[1]) return 1;
    if (v[1] != '.' || v[2] < '0' || v[2] > '9') return 0;
    if (!v[3] || (v[3] == 't' && !v[4])) return 1;
    return v[3] >= '0' && v[3] <= '9' && (!v[4] || (v[4] == 't' && !v[5]));
}

static inline int versioned_interpreter(const struct component *name) {
    const char *p = name->bytes;
    if (p[0] == 'p' && p[1] == 'y' && p[2] == 't' && p[3] == 'h' &&
        p[4] == 'o' && p[5] == 'n') return version_suffix(p + 6);
    if ((p[0] == 'r' && p[1] == 'u' && p[2] == 'b' && p[3] == 'y') ||
        (p[0] == 'p' && p[1] == 'e' && p[2] == 'r' && p[3] == 'l'))
        return version_suffix(p + 4);
    return 0;
}

static inline int memfd_name(const char *prefix) {
    return prefix[0] == 'm' && prefix[1] == 'e' && prefix[2] == 'm' &&
           prefix[3] == 'f' && prefix[4] == 'd' && prefix[5] == ':';
}
#endif
