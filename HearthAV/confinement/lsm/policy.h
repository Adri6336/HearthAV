// SPDX-License-Identifier: GPL-2.0-only
// Shared by the CO-RE program and the offline policy tests.
#include "gate.h"

// Bounded inline comparator compatible with Linux 5.10+ (avoids Linux 5.17+ bpf_strncmp).
// In BPF builds, compare branchlessly in fixed-width chunks so each literal check
// contributes a single branch instead of one branch per character.
static __always_inline int hearth_streq(const char *s, const char *lit, __u32 n) {
#ifdef __bpf__
    __u64 diff = 0;
    __u32 i = 0;
#pragma clang loop unroll(full)
    for (; i + 8 <= n; i += 8) {
        __u64 a, b;
        __builtin_memcpy(&a, s + i, 8);
        __builtin_memcpy(&b, lit + i, 8);
        diff |= a ^ b;
    }
    if (i + 4 <= n) {
        __u32 a, b;
        __builtin_memcpy(&a, s + i, 4);
        __builtin_memcpy(&b, lit + i, 4);
        diff |= a ^ b;
        i += 4;
    }
    if (i + 2 <= n) {
        __u16 a, b;
        __builtin_memcpy(&a, s + i, 2);
        __builtin_memcpy(&b, lit + i, 2);
        diff |= a ^ b;
        i += 2;
    }
    if (i < n)
        diff |= (__u8)s[i] ^ (__u8)lit[i];
    return !diff;
#else
    for (__u32 i = 0; i < n; i++) {
        if (s[i] != lit[i]) return 0;
    }
    return 1;
#endif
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

static __always_inline int home_prefix_match(const struct policy *rule, const char *path, __u32 len) {
#ifdef __bpf__
    __u64 diff = 0;
    __u32 i = 0;
#pragma clang loop unroll(disable)
    for (; i < HOME_SIZE; i += 8) {
        if (i + 8 > len) break;
        __u64 a, b;
        __builtin_memcpy(&a, path + i, 8);
        __builtin_memcpy(&b, rule->home + i, 8);
        diff |= a ^ b;
    }
#pragma clang loop unroll(disable)
    for (__u32 k = 0; k < 8; k++) {
        __u32 j = i + k;
        if (j >= len || j >= HOME_SIZE) break;
        diff |= (__u8)path[j] ^ (__u8)rule->home[j];
    }
    return !diff;
#else
    for (__u32 i = 0; i < HOME_SIZE; i++) {
        if (i >= len) break;
        if (path[i] != rule->home[i]) return 0;
    }
    return 1;
#endif
}

static __always_inline int is_quarantine_path(const struct policy *rule, const char *path) {
    __u32 len = rule->home_len;
    if (!len || len >= HOME_SIZE) return 0;
    if (!home_prefix_match(rule, path, len)) return 0;
#ifdef __bpf__
    len = ((const volatile struct policy *)rule)->home_len;
    if (!len || len >= HOME_SIZE) return 0;
#endif
    return STARTS(path + len, ".local/state/hearthav/quarantine/");
}

static __always_inline int is_hearth_state_secret(const char *h) {
    switch (h[0]) {
    case 'q':
        return TREE(h, "quarantine");
    case 'i':
        return TREE(h, "immune") || EXACT(h, "immune.key");
    case 'd':
        return EXACT(h, "decoy-inodes.json") || EXACT(h, "decoy-inodes.key") ||
            EXACT(h, "decoy-pred.sock") || EXACT(h, "deception.json") ||
            EXACT(h, "deception.key") || EXACT(h, "deception.ack");
    case 's':
        return EXACT(h, "status.json") || EXACT(h, "startup.json");
    case 'h':
        return EXACT(h, "history.sqlite") || EXACT(h, "history.sqlite-wal") ||
            EXACT(h, "history.sqlite-shm") || EXACT(h, "history.sqlite-journal");
    case 'b':
        return EXACT(h, "baseline-v1.key") || EXACT(h, "baseline-v1.json") ||
            EXACT(h, "baseline-v1.mac");
    case 'p':
        return EXACT(h, "preferences.json");
    case 'r':
        return EXACT(h, "relay.json") || EXACT(h, "responder.json");
    case 'm':
        return EXACT(h, "monitor.lock");
    case 'l':
        return EXACT(h, "ledger.db");
    case 't':
        return EXACT(h, "thaw.gen");
    default:
        return 0;
    }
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
    if (!home_prefix_match(rule, path, len)) return OTHER;
#ifdef __bpf__
    // The policy map is immutable. Reload its bounded offset separately
    // so the verifier can merge the prefix-walk states before classifying.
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
        const char *sub = rel + 7;
        // Read+write gate private HearthAV state artifacts before write-only checks
        // to eliminate local decoy/oracle/history/immune state reconnaissance.
        if (STARTS(sub, "state/hearthav/")) {
            if (is_hearth_state_secret(sub + 15))
                return STARTUP;
        } else if (STARTS(sub, "state/hearthav-desktop/")) {
            if (is_hearth_state_secret(sub + 23))
                return STARTUP;
        }
        if (writing) {
            if (TREE(sub, "bin") || TREE(sub, "share/systemd/user") ||
                TREE(sub, "share/dbus-1/services"))
                return STARTUP;
            if (EXACT(sub, "share") || EXACT(sub, "share/systemd") ||
                EXACT(sub, "share/dbus-1") || EXACT(sub, "state") ||
                EXACT(sub, "state/hearthav") || EXACT(sub, "state/hearthav-desktop"))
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
