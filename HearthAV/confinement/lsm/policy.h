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
    case 'a':
        return EXACT(h, "authority.json") || EXACT(h, "authority-state.json") ||
            EXACT(h, "authority.lock") || STARTS(h, "authority.json.") ||
            STARTS(h, "authority-state.json.");
    case '.':
        return STARTS(h, ".auth-");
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

// Surgical write-protection for `.local/lib/python*/site-packages/{*.pth,sitecustomize.py,usercustomize.py}`.
// Input `p` starts immediately after `.local/lib/python`. Never blocks ordinary `.py`/`.so`
// packages installed via `pip install --user`.
static __always_inline int is_python_site_persist(const char *p) {
    __u32 slash = 0;
    int found = 0;
#ifdef __bpf__
#pragma clang loop unroll(disable)
#endif
    for (__u32 i = 0; i < 8; i++) {
        char c = p[i];
        if (c == '/') {
            slash = i;
            found = 1;
            break;
        }
        if (!c) return 0;
        if (!((c >= '0' && c <= '9') || c == '.' || c == 't')) return 0;
    }
    if (!found) return 0;
    const char *sp = p + slash + 1;
    if (!STARTS(sp, "site-packages/")) return 0;
    const char *leaf = sp + 14;
    if (!leaf[0]) return 0;
    if (EXACT(leaf, "sitecustomize.py") || EXACT(leaf, "usercustomize.py"))
        return 1;
    char w0 = 0, w1 = 0, w2 = 0, w3 = 0;
    __u32 len = 0;
#ifdef __bpf__
#pragma clang loop unroll(disable)
#endif
    for (__u32 i = 0; i < 256; i++) {
        char c = leaf[i];
        if (c == '/') return 0;
        if (!c)
            return len >= 4 && w0 == '.' && w1 == 'p' && w2 == 't' && w3 == 'h';
        w0 = w1;
        w1 = w2;
        w2 = w3;
        w3 = c;
        len++;
    }
    return 1;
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
        EXACT(rel, ".pypirc") || EXACT(rel, ".docker/config.json") ||
        EXACT(rel, ".cargo/credentials.toml") || EXACT(rel, ".cargo/credentials"))
        return DEVELOPER;
    // Native Messaging Hosts MUST be checked BEFORE BROWSER scope so --browser grants
    // cannot write browser-launched persistence manifests.
    if (writing && (TREE(rel, ".mozilla/native-messaging-hosts") ||
                    TREE(rel, ".librewolf/native-messaging-hosts")))
        return STARTUP;
    if (TREE(rel, ".mozilla/firefox") || TREE(rel, ".librewolf")) return BROWSER;
    // O(1) first-char dispatch under `.config/` keeps BPF verifier states & stack tiny.
    if (STARTS(rel, ".config/")) {
        const char *sub = rel + 8;
        switch (sub[0]) {
        case 'g':
            if (TREE(sub, "gcloud")) return CLOUD;
            if (TREE(sub, "gh")) return DEVELOPER;
            if (STARTS(sub, "google-chrome")) {
                if (writing && TREE(sub, "google-chrome/NativeMessagingHosts")) return STARTUP;
                if (TREE(sub, "google-chrome")) return BROWSER;
            }
            if (writing && (EXACT(sub, "git/config") || EXACT(sub, "git"))) return STARTUP;
            return OTHER;
        case 'c':
            if (STARTS(sub, "chromium")) {
                if (writing && TREE(sub, "chromium/NativeMessagingHosts")) return STARTUP;
                if (TREE(sub, "chromium")) return BROWSER;
            }
            if (writing && (TREE(sub, "containers/systemd") || EXACT(sub, "containers")))
                return STARTUP;
            return OTHER;
        case 'B':
            if (STARTS(sub, "BraveSoftware")) {
                if (writing && TREE(sub, "BraveSoftware/Brave-Browser/NativeMessagingHosts"))
                    return STARTUP;
                if (TREE(sub, "BraveSoftware/Brave-Browser")) return BROWSER;
                if (writing && EXACT(sub, "BraveSoftware")) return BROWSER;
            }
            return OTHER;
        case 'v':
            if (STARTS(sub, "vivaldi")) {
                if (writing && TREE(sub, "vivaldi/NativeMessagingHosts")) return STARTUP;
                if (TREE(sub, "vivaldi")) return BROWSER;
            }
            return OTHER;
        case 'm':
            if (STARTS(sub, "microsoft-edge")) {
                if (writing && TREE(sub, "microsoft-edge/NativeMessagingHosts")) return STARTUP;
                if (TREE(sub, "microsoft-edge")) return BROWSER;
            }
            if (writing && EXACT(sub, "mimeapps.list")) return STARTUP;
            return OTHER;
        case 'a':
            return (writing && TREE(sub, "autostart")) ? STARTUP : OTHER;
        case 's':
            return (writing && (TREE(sub, "systemd/user") ||
                                TREE(sub, "systemd/user-generators") ||
                                EXACT(sub, "systemd"))) ? STARTUP : OTHER;
        case 'e':
            return (writing && TREE(sub, "environment.d")) ? STARTUP : OTHER;
        case 'f':
            return (writing && (EXACT(sub, "fish/config.fish") ||
                                TREE(sub, "fish/conf.d") ||
                                TREE(sub, "fish/functions") ||
                                EXACT(sub, "fish"))) ? STARTUP : OTHER;
        case 'C':
            return (writing && (EXACT(sub, "Code/User/mcp.json") ||
                                EXACT(sub, "Code/User/tasks.json") ||
                                EXACT(sub, "Code/User/settings.json") ||
                                EXACT(sub, "Code") || EXACT(sub, "Code/User"))) ? STARTUP : OTHER;
        case 'd':
            // Write-protect user dconf DB as STARTUP (reads allowed; benign dconf-service
            // writes are handled via explicit grant/enrollment posture).
            return (writing && TREE(sub, "dconf")) ? STARTUP : OTHER;
        case 'p':
            return (writing && (EXACT(sub, "pip/pip.conf") || EXACT(sub, "pip")))
                ? STARTUP : OTHER;
        case 'u':
            return (writing && (EXACT(sub, "uv/uv.toml") || EXACT(sub, "uv")))
                ? STARTUP : OTHER;
        default:
            return OTHER;
        }
    }
    if (STARTS(rel, "snap/")) {
        const char *sub = rel + 5;
        if (writing && (TREE(sub, "firefox/common/.mozilla/native-messaging-hosts") ||
                        TREE(sub, "chromium/common/chromium/NativeMessagingHosts")))
            return STARTUP;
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
        switch (sub[0]) {
        case 's':
            // Read+write gate private HearthAV state artifacts before write-only checks
            // to eliminate local decoy/oracle/history/immune state reconnaissance.
            if (STARTS(sub, "state/hearthav/")) {
                if (is_hearth_state_secret(sub + 15))
                    return STARTUP;
                return OTHER;
            }
            if (STARTS(sub, "state/hearthav-desktop/")) {
                if (is_hearth_state_secret(sub + 23))
                    return STARTUP;
                return OTHER;
            }
            if (!writing) return OTHER;
            if (EXACT(sub, "state") || EXACT(sub, "state/hearthav") ||
                EXACT(sub, "state/hearthav-desktop") || EXACT(sub, "share"))
                return STARTUP;
            if (STARTS(sub, "share/")) {
                const char *sh = sub + 6;
                switch (sh[0]) {
                case 'a':
                    return TREE(sh, "applications") ? STARTUP : OTHER;
                case 's':
                    return (TREE(sh, "systemd/user") ||
                            TREE(sh, "systemd/user-generators") ||
                            EXACT(sh, "systemd")) ? STARTUP : OTHER;
                case 'd':
                    return (TREE(sh, "dbus-1/services") || EXACT(sh, "dbus-1"))
                        ? STARTUP : OTHER;
                case 'g':
                    return (TREE(sh, "gnome-shell/extensions") || EXACT(sh, "gnome-shell"))
                        ? STARTUP : OTHER;
                default:
                    return OTHER;
                }
            }
            return OTHER;
        case 'b':
            return (writing && TREE(sub, "bin")) ? STARTUP : OTHER;
        case 'l':
            return (writing && STARTS(sub, "lib/python") && is_python_site_persist(sub + 10))
                ? STARTUP : OTHER;
        default:
            return OTHER;
        }
    }
    // Protect shell startup, toolchain RCs, AI coding-agent configs, and moves of parent
    // directories without covering their unrelated children.
    if (writing) {
        if (EXACT(rel, ".bashrc") || EXACT(rel, ".profile") ||
            EXACT(rel, ".bash_profile") || EXACT(rel, ".bash_login") ||
            EXACT(rel, ".zshrc") || EXACT(rel, ".zprofile") || EXACT(rel, ".zshenv") ||
            EXACT(rel, ".gitconfig") || EXACT(rel, ".yarnrc.yml") ||
            EXACT(rel, ".cargo/config.toml") || EXACT(rel, ".cargo/config") ||
            EXACT(rel, ".cargo") || EXACT(rel, ".pip/pip.conf") || EXACT(rel, ".pip") ||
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
