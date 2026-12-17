// SPDX-License-Identifier: GPL-2.0-only
// Shared by the CO-RE program and the offline policy tests.
#include "gate.h"

#define STARTS(s, prefix) (bpf_strncmp((s), sizeof(prefix) - 1, (prefix)) == 0)
#define EXACT(s, root) (bpf_strncmp((s), sizeof(root), (root)) == 0)
#define TREE(s, root) (STARTS(s, root) && ((s)[sizeof(root) - 1] == '/' || !(s)[sizeof(root) - 1]))

static __always_inline int classify(const struct policy *rule, const char *path,
                                    int exec, int writing) {
    __u32 len = rule->home_len;
    if (!len || len >= HOME_SIZE) return OTHER;
    for (__u32 i = 0; i < HOME_SIZE; i++) {
        if (i >= len) break;
        if (path[i] != rule->home[i]) return OTHER;
    }
    const char *rel = path + len;
    if (exec || !rule->core)
        return STARTS(rel, "Downloads/") ? DOWNLOADS : OTHER;
    if (writing && TREE(rel, "Documents")) return DOCUMENTS;
    if (TREE(rel, ".ssh")) return SSH;
    if (TREE(rel, ".gnupg")) return GNUPG;
    if (TREE(rel, ".aws") || TREE(rel, ".kube")) return CLOUD;
    if (TREE(rel, ".mozilla/firefox") || TREE(rel, ".config/chromium") ||
        TREE(rel, ".config/google-chrome") || TREE(rel, ".config/BraveSoftware/Brave-Browser"))
        return BROWSER;
    // Protect moves of the parent directory itself without covering its
    // unrelated children. Only regular files and mutation hooks get here.
    if (writing && (EXACT(rel, ".mozilla") || EXACT(rel, ".config") ||
                    EXACT(rel, ".config/BraveSoftware"))) return BROWSER;
    return OTHER;
}

static __always_inline int granted(const struct policy *rule, int scope, __u32 dev, __u64 ino) {
    if (!ino || (scope && (scope <= DOWNLOADS || scope > DOCUMENTS))) return 0;
    for (int i = 0; i < MAX_GRANTS; i++) {
        const struct grant *grant = &rule->grants[i];
        if ((!scope || grant->scope == (__u32)scope) && grant->ino == ino && grant->dev == dev) return 1;
    }
    return 0;
}
