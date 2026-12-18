// SPDX-License-Identifier: GPL-2.0-only
// Shared by the CO-RE program and the offline policy tests.
#include "gate.h"

#define STARTS(s, prefix) (bpf_strncmp((s), sizeof(prefix) - 1, (prefix)) == 0)
#define EXACT(s, root) (bpf_strncmp((s), sizeof(root), (root)) == 0)
#define TREE(s, root) (STARTS(s, root) && ((s)[sizeof(root) - 1] == '/' || !(s)[sizeof(root) - 1]))

static __always_inline int classify_access(const struct policy *rule, const char *path,
                                           int exec, int writing, int reading) {
    __u32 len = rule->home_len;
    if (!len || len >= HOME_SIZE) return OTHER;
    for (__u32 i = 0; i < HOME_SIZE; i++) {
        if (i >= len) break;
        if (path[i] != rule->home[i]) return OTHER;
    }
    const char *rel = path + len;
    if (exec || !rule->core || (reading && rule->readers[0].ino)) {
        if (STARTS(rel, "Downloads/")) return DOWNLOADS;
        if (rule->core && rule->readers[0].ino &&
            STARTS(rel, ".local/state/hearthav/quarantine/")) return DOWNLOADS;
        if (exec || !rule->core) return OTHER;
    }
    if (writing && TREE(rel, "Documents")) return DOCUMENTS;
    if (TREE(rel, ".ssh")) return SSH;
    if (TREE(rel, ".gnupg")) return GNUPG;
    if (TREE(rel, ".aws") || TREE(rel, ".kube") || TREE(rel, ".azure") ||
        TREE(rel, ".config/gcloud")) return CLOUD;
    if (EXACT(rel, ".git-credentials") || EXACT(rel, ".netrc") || EXACT(rel, ".npmrc") ||
        EXACT(rel, ".pypirc") || EXACT(rel, ".docker/config.json") || TREE(rel, ".config/gh"))
        return DEVELOPER;
    if (writing && (TREE(rel, ".local/share/systemd/user") ||
                    TREE(rel, ".local/share/dbus-1/services") ||
                    EXACT(rel, ".claude/settings.json"))) return STARTUP;
    if (TREE(rel, ".mozilla/firefox") || TREE(rel, ".config/chromium") ||
        TREE(rel, ".config/google-chrome") || TREE(rel, ".config/BraveSoftware/Brave-Browser"))
        return BROWSER;
    // Protect moves of the parent directory itself without covering its
    // unrelated children. Only regular files and mutation hooks get here.
    if (writing) {
        if (EXACT(rel, ".mozilla") || EXACT(rel, ".config/BraveSoftware")) return BROWSER;
        if (EXACT(rel, ".docker")) return DEVELOPER;
        if (EXACT(rel, ".local") || EXACT(rel, ".local/share") ||
            EXACT(rel, ".local/share/systemd") || EXACT(rel, ".local/share/dbus-1") ||
            EXACT(rel, ".claude")) return STARTUP;
        if (EXACT(rel, ".config")) return CONFIG_PARENT;
    }
    return OTHER;
}

// Mutations and the separate legacy loader do not request shell read checks.
static __always_inline int classify(const struct policy *rule, const char *path,
                                    int exec, int writing) {
    return classify_access(rule, path, exec, writing, 0);
}

static __always_inline __u32 rights_for(const struct policy *rule, __u32 dev, __u64 ino) {
    if (!ino) return 0;
    for (int i = 0; i < MAX_GRANTS; i++) {
        const struct grant *grant = &rule->grants[i];
        if (grant->ino == ino && grant->dev == dev) return grant->rights;
    }
    return 0;
}

// A move of .config affects all three nested policy scopes. Report the
// first missing permission once and never index the counters by the parent.
static __always_inline int missing_scope(int scope, __u32 rights) {
    if (scope == CONFIG_PARENT) {
        if (!(rights & SCOPE_BIT(BROWSER))) return BROWSER;
        if (!(rights & SCOPE_BIT(DEVELOPER))) return DEVELOPER;
        if (!(rights & SCOPE_BIT(CLOUD))) return CLOUD;
        return OTHER;
    }
    return (rights & SCOPE_BIT(scope)) ? OTHER : scope;
}
