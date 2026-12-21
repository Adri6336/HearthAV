// SPDX-License-Identifier: GPL-2.0-only
// Shared by the CO-RE program and the offline policy tests.
#include "gate.h"

// Bounded inline comparator compatible with Linux 5.10+ (avoids Linux 5.17+ bpf_strncmp).
static __always_inline int hearth_streq(const char *s, const char *lit, __u32 n) {
#ifdef __bpf__
#pragma clang loop unroll(full)
#endif
    for (__u32 i = 0; i < n; i++) {
        if (s[i] != lit[i]) return 0;
    }
    return 1;
}

#define STARTS(s, prefix) hearth_streq((s), (prefix), sizeof(prefix) - 1)
#define EXACT(s, root) hearth_streq((s), (root), sizeof(root))
#define TREE(s, root) (STARTS(s, root) && ((s)[sizeof(root) - 1] == '/' || !(s)[sizeof(root) - 1]))

static __always_inline int managed_readers(const struct policy *rule) {
    return rule->core && rule->readers[0].ino;
}

static __always_inline int reader_identity(const struct policy *rule, __u32 dev, __u64 ino) {
    if (!ino) return 0;
#ifdef __bpf__
#pragma unroll
#endif
    for (int i = 0; i < INTERPRETERS; i++)
        if (rule->readers[i].ino == ino && rule->readers[i].dev == dev) return 1;
    return 0;
}

// Enrolled accounts can only launch or map root-owned regular images
// without group or other write access. Anonymous JIT policy is separate.
static __always_inline int unsafe_managed_image(__u32 uid, __u32 mode, int writing) {
    return writing || uid || (mode & 0170022) != 0100000;
}

static __always_inline int is_quarantine_path(const struct policy *rule, const char *path) {
    __u32 len = rule->home_len;
    if (!len || len >= HOME_SIZE) return 0;
    for (__u32 i = 0; i < HOME_SIZE; i++) {
        if (i >= len) break;
        if (path[i] != rule->home[i]) return 0;
    }
#ifdef HEARTH_UNIFIED_GATE
    len = ((const volatile struct policy *)rule)->home_len;
    if (!len || len >= HOME_SIZE) return 0;
#endif
    return STARTS(path + len, ".local/state/hearthav/quarantine/");
}

static __always_inline int classify_access(const struct policy *rule, const char *path,
                                           int exec, int writing, int reading) {
    if (managed_readers(rule)) {
        if ((exec || reading) && (STARTS(path, "/media/") || STARTS(path, "/run/media/")))
            return DOWNLOADS;
        // Shared temporary directories also hold ordinary data and IPC.
        // Only intercept execution and executable mappings here.
        if (exec && (STARTS(path, "/tmp/") || STARTS(path, "/var/tmp/") ||
                     STARTS(path, "/dev/shm/") || STARTS(path, "/memfd:")))
            return DOWNLOADS;
    }
    __u32 len = rule->home_len;
    if (!len || len >= HOME_SIZE) return OTHER;
    for (__u32 i = 0; i < HOME_SIZE; i++) {
        if (i >= len) break;
        if (path[i] != rule->home[i]) return OTHER;
    }
#ifdef HEARTH_UNIFIED_GATE
    // The policy map is immutable. Reload its bounded offset separately
    // so the verifier can merge the byte-walk states before classifying.
    len = ((const volatile struct policy *)rule)->home_len;
    if (!len || len >= HOME_SIZE) return OTHER;
#endif
    const char *rel = path + len;
    if (exec || !rule->core || (reading && rule->readers[0].ino)) {
        if (STARTS(rel, "Downloads/")) return DOWNLOADS;
        if (managed_readers(rule) && (STARTS(rel, "Desktop/") ||
            STARTS(rel, ".local/state/hearthav/quarantine/"))) return DOWNLOADS;
        if (exec || !rule->core) return OTHER;
    }
    if (writing && TREE(rel, "Documents")) return DOCUMENTS;
    if (TREE(rel, ".ssh")) return SSH;
    if (TREE(rel, ".gnupg")) return GNUPG;
    if (TREE(rel, ".aws") || TREE(rel, ".kube") || TREE(rel, ".azure")) return CLOUD;
    if (EXACT(rel, ".git-credentials") || EXACT(rel, ".netrc") || EXACT(rel, ".npmrc") ||
        EXACT(rel, ".pypirc") || EXACT(rel, ".docker/config.json"))
        return DEVELOPER;
    if (TREE(rel, ".mozilla/firefox") || TREE(rel, ".librewolf")) return BROWSER;
    // Group mutually exclusive subtree prefixes so the BPF verifier prunes
    // unrelated branches and keeps instruction complexity bounded.
    if (STARTS(rel, ".config/")) {
        const char *sub = rel + 8;
        if (TREE(sub, "gcloud")) return CLOUD;
        if (TREE(sub, "gh")) return DEVELOPER;
        if (TREE(sub, "chromium") || TREE(sub, "google-chrome") ||
            TREE(sub, "BraveSoftware/Brave-Browser") ||
            TREE(sub, "vivaldi") || TREE(sub, "microsoft-edge"))
            return BROWSER;
        if (writing) {
            if (TREE(sub, "autostart") || TREE(sub, "systemd/user") ||
                TREE(sub, "environment.d") ||
                EXACT(sub, "fish/config.fish") ||
                EXACT(sub, "Code/User/mcp.json"))
                return STARTUP;
            if (EXACT(sub, "BraveSoftware")) return BROWSER;
            if (EXACT(sub, "systemd") || EXACT(sub, "fish") ||
                EXACT(sub, "Code") || EXACT(sub, "Code/User"))
                return STARTUP;
        }
        return OTHER;
    }
    if (STARTS(rel, "snap/")) {
        const char *sub = rel + 5;
        if (TREE(sub, "firefox/common/.mozilla/firefox") ||
            TREE(sub, "chromium/common/chromium"))
            return BROWSER;
        if (writing && (EXACT(sub, "firefox") || EXACT(sub, "firefox/common") ||
                        EXACT(sub, "firefox/common/.mozilla") ||
                        EXACT(sub, "chromium") || EXACT(sub, "chromium/common")))
            return BROWSER;
        return OTHER;
    }
    if (STARTS(rel, ".var/")) {
        const char *sub = rel + 5;
        if (TREE(sub, "app/org.mozilla.firefox") ||
            TREE(sub, "app/com.google.Chrome") ||
            TREE(sub, "app/com.brave.Browser"))
            return BROWSER;
        if (writing && EXACT(sub, "app")) return BROWSER;
        return OTHER;
    }
    if (STARTS(rel, ".local/")) {
        if (writing) {
            const char *sub = rel + 7;
            if (TREE(sub, "bin") || TREE(sub, "share/systemd/user") ||
                TREE(sub, "share/dbus-1/services"))
                return STARTUP;
            if (STARTS(sub, "state/hearthav/")) {
                const char *h = sub + 15;
                if (TREE(h, "quarantine") ||
                    EXACT(h, "decoy-inodes.json") || EXACT(h, "decoy-inodes.key") ||
                    EXACT(h, "deception.json") || EXACT(h, "deception.key") ||
                    EXACT(h, "baseline-v1.key"))
                    return STARTUP;
            }
            if (EXACT(sub, "share") || EXACT(sub, "share/systemd") ||
                EXACT(sub, "share/dbus-1") || EXACT(sub, "state") ||
                EXACT(sub, "state/hearthav"))
                return STARTUP;
        }
        return OTHER;
    }
    // Protect shell startup, AI coding-agent configs, and moves of parent
    // directories without covering their unrelated children.
    if (writing) {
        if (EXACT(rel, ".bashrc") || EXACT(rel, ".profile") ||
            EXACT(rel, ".bash_profile") || EXACT(rel, ".bash_login") ||
            EXACT(rel, ".zshrc") || EXACT(rel, ".zprofile") || EXACT(rel, ".zshenv") ||
            EXACT(rel, ".mcp.json") || EXACT(rel, ".claude/settings.json") ||
            EXACT(rel, ".cursor/mcp.json") || TREE(rel, ".codex") || TREE(rel, ".gemini"))
            return STARTUP;
        if (EXACT(rel, ".mozilla") || EXACT(rel, "snap") || EXACT(rel, ".var")) return BROWSER;
        if (EXACT(rel, ".docker")) return DEVELOPER;
        if (EXACT(rel, ".local") || EXACT(rel, ".claude") || EXACT(rel, ".cursor"))
            return STARTUP;
        if (EXACT(rel, ".config")) return CONFIG_PARENT;
    }
    return OTHER;
}

// Mutations and the separate legacy loader do not request interpreter read checks.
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

// A move of .config affects all four nested policy scopes. Report the
// first missing permission once and never index the counters by the parent.
static __always_inline int missing_scope(int scope, __u32 rights) {
    if (scope == CONFIG_PARENT) {
        if (!(rights & SCOPE_BIT(BROWSER))) return BROWSER;
        if (!(rights & SCOPE_BIT(DEVELOPER))) return DEVELOPER;
        if (!(rights & SCOPE_BIT(CLOUD))) return CLOUD;
        if (!(rights & SCOPE_BIT(STARTUP))) return STARTUP;
        return OTHER;
    }
    return (rights & SCOPE_BIT(scope)) ? OTHER : scope;
}
