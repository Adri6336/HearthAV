// SPDX-License-Identifier: GPL-2.0-only
// H2 v1 independent functional specification. Include the pinned unified
// gate.h layout first. No policy.h operations or filesystem lookups.
#ifndef HEARTH_REVIEW_H2_SPEC_H
#define HEARTH_REVIEW_H2_SPEC_H

_Static_assert(HOME_SIZE == 128 && INTERPRETERS == 8, "unified policy domain");
_Static_assert(sizeof(__u32) == 4 && sizeof(__u64) == 8, "policy ABI");
_Static_assert(OTHER == 0 && DOWNLOADS == 1 && SSH == 2 && GNUPG == 3 &&
               CLOUD == 4 && BROWSER == 5 && DOCUMENTS == 6 && DEVELOPER == 7 &&
               STARTUP == 8 && CONFIG_PARENT == 14, "scope values");

// Extensional, independent of strncmp's stop-at-NUL semantics. All n bytes
// are readable, including arbitrary bytes after an embedded NUL.
static inline int spec_compare(const char *a, const char *b, __u32 n) {
    int agree = 1;
    for (__u32 k = 0; k < n; ++k)
        agree &= (a[k] == b[k]);
    return agree;
}

static inline int spec_home(const struct policy *rule, const char *path, __u32 n) {
    return spec_compare(rule->home, path, n > HOME_SIZE ? HOME_SIZE : n);
}

static inline int spec_unsafe(__u32 uid, __u32 mode, int writing) {
    const int regular = ((mode >> 12) & 15u) == 8u;
    const int writable_by_others = (mode & 2u) || (mode & 16u);
    const int eligible = uid == 0 && regular && !writable_by_others && !writing;
    return !eligible;
}

#define SPEC_PREFIX(p, word) spec_compare((p), (word), sizeof(word) - 1)
#define SPEC_FILE(p, word) spec_compare((p), (word), sizeof(word))
#define SPEC_TREE(p, word) (SPEC_FILE((p), word) || SPEC_PREFIX((p), word "/"))

static inline int spec_in_home(const struct policy *rule, const char *path) {
    const __u32 n = rule->home_len;
    return n >= 1 && n <= 127 && spec_home(rule, path, n);
}

static inline int spec_quarantine(const struct policy *rule, const char *path) {
    return spec_in_home(rule, path) &&
           SPEC_PREFIX(path + rule->home_len, ".local/state/hearthav/quarantine/");
}

// The first terminator decides. Exhausting the entire window is conservative.
// Index directly back from a NUL instead of simulating a sliding suffix.
static inline int spec_python_leaf(const char *leaf) {
    if (SPEC_FILE(leaf, "sitecustomize.py") || SPEC_FILE(leaf, "usercustomize.py"))
        return 1;
    for (__u32 k = 0; k < 256; ++k) {
        if (leaf[k] == 0)
            return k >= 4 && SPEC_PREFIX(leaf + (k - 4), ".pth");
        if (leaf[k] == '/')
            return 0;
    }
    return 1;
}

static inline int spec_python(const char *p) {
    __u32 used = 0;
    while (used < 7 && ((p[used] >= '0' && p[used] <= '9') ||
                        p[used] == '.' || p[used] == 't'))
        ++used;
    return SPEC_PREFIX(p + used, "/site-packages/") &&
           spec_python_leaf(p + used + sizeof("/site-packages/") - 1);
}

// All names below are relative to the home prefix unless specified. This
// partition is by protected resource, independent of first-byte dispatch.
static inline int spec_private_state(const char *name) {
    return SPEC_PREFIX(name, ".auth-") ||
           SPEC_PREFIX(name, "authority-state.json.") ||
           SPEC_PREFIX(name, "authority.json.") ||
           SPEC_TREE(name, "immune") || SPEC_TREE(name, "quarantine") ||
           SPEC_FILE(name, "authority-state.json") ||
           SPEC_FILE(name, "authority.json") || SPEC_FILE(name, "authority.lock") ||
           SPEC_FILE(name, "baseline-v1.json") || SPEC_FILE(name, "baseline-v1.key") ||
           SPEC_FILE(name, "baseline-v1.mac") || SPEC_FILE(name, "deception.ack") ||
           SPEC_FILE(name, "deception.json") || SPEC_FILE(name, "deception.key") ||
           SPEC_FILE(name, "decoy-inodes.json") || SPEC_FILE(name, "decoy-inodes.key") ||
           SPEC_FILE(name, "decoy-pred.sock") || SPEC_FILE(name, "history.sqlite") ||
           SPEC_FILE(name, "history.sqlite-journal") || SPEC_FILE(name, "history.sqlite-shm") ||
           SPEC_FILE(name, "history.sqlite-wal") || SPEC_FILE(name, "immune.key") ||
           SPEC_FILE(name, "ledger.db") || SPEC_FILE(name, "monitor.lock") ||
           SPEC_FILE(name, "preferences.json") || SPEC_FILE(name, "relay.json") ||
           SPEC_FILE(name, "responder.json") || SPEC_FILE(name, "startup.json") ||
           SPEC_FILE(name, "status.json") || SPEC_FILE(name, "thaw.gen");
}

static inline int spec_native_messaging(const char *r) {
    return SPEC_TREE(r, ".mozilla/native-messaging-hosts") ||
           SPEC_TREE(r, ".librewolf/native-messaging-hosts") ||
           SPEC_TREE(r, ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts") ||
           SPEC_TREE(r, ".config/chromium/NativeMessagingHosts") ||
           SPEC_TREE(r, ".config/google-chrome/NativeMessagingHosts") ||
           SPEC_TREE(r, ".config/microsoft-edge/NativeMessagingHosts") ||
           SPEC_TREE(r, ".config/vivaldi/NativeMessagingHosts") ||
           SPEC_TREE(r, "snap/chromium/common/chromium/NativeMessagingHosts") ||
           SPEC_TREE(r, "snap/firefox/common/.mozilla/native-messaging-hosts");
}

static inline int spec_browser(const char *r, int writing) {
    return SPEC_TREE(r, ".mozilla/firefox") || SPEC_TREE(r, ".librewolf") ||
           SPEC_TREE(r, ".config/BraveSoftware/Brave-Browser") ||
           SPEC_TREE(r, ".config/chromium") || SPEC_TREE(r, ".config/google-chrome") ||
           SPEC_TREE(r, ".config/microsoft-edge") || SPEC_TREE(r, ".config/vivaldi") ||
           SPEC_TREE(r, ".var/app/com.brave.Browser") ||
           SPEC_TREE(r, ".var/app/com.google.Chrome") ||
           SPEC_TREE(r, ".var/app/org.mozilla.firefox") ||
           SPEC_TREE(r, "snap/chromium/common/chromium") ||
           SPEC_TREE(r, "snap/firefox/common/.mozilla/firefox") ||
           (writing && (SPEC_FILE(r, ".config/BraveSoftware") || SPEC_FILE(r, ".mozilla") ||
                        SPEC_FILE(r, ".var") || SPEC_FILE(r, ".var/app") ||
                        SPEC_FILE(r, "snap") || SPEC_FILE(r, "snap/chromium") ||
                        SPEC_FILE(r, "snap/chromium/common") || SPEC_FILE(r, "snap/firefox") ||
                        SPEC_FILE(r, "snap/firefox/common") ||
                        SPEC_FILE(r, "snap/firefox/common/.mozilla")));
}

static inline int spec_developer(const char *r, int writing) {
    return SPEC_FILE(r, ".cargo/credentials") || SPEC_FILE(r, ".cargo/credentials.toml") ||
           SPEC_TREE(r, ".config/gh") || SPEC_FILE(r, ".docker/config.json") ||
           SPEC_FILE(r, ".git-credentials") || SPEC_FILE(r, ".netrc") ||
           SPEC_FILE(r, ".npmrc") || SPEC_FILE(r, ".pypirc") ||
           (writing && SPEC_FILE(r, ".docker"));
}

static inline int spec_startup_config(const char *r) {
    return SPEC_FILE(r, ".config/Code") || SPEC_FILE(r, ".config/Code/User") ||
           SPEC_FILE(r, ".config/Code/User/mcp.json") ||
           SPEC_FILE(r, ".config/Code/User/settings.json") ||
           SPEC_FILE(r, ".config/Code/User/tasks.json") ||
           SPEC_TREE(r, ".config/autostart") || SPEC_FILE(r, ".config/containers") ||
           SPEC_TREE(r, ".config/containers/systemd") || SPEC_TREE(r, ".config/dconf") ||
           SPEC_TREE(r, ".config/environment.d") || SPEC_FILE(r, ".config/fish") ||
           SPEC_TREE(r, ".config/fish/conf.d") || SPEC_FILE(r, ".config/fish/config.fish") ||
           SPEC_TREE(r, ".config/fish/functions") || SPEC_FILE(r, ".config/git") ||
           SPEC_FILE(r, ".config/git/config") || SPEC_FILE(r, ".config/mimeapps.list") ||
           SPEC_FILE(r, ".config/pip") || SPEC_FILE(r, ".config/pip/pip.conf") ||
           SPEC_FILE(r, ".config/systemd") || SPEC_TREE(r, ".config/systemd/user") ||
           SPEC_TREE(r, ".config/systemd/user-generators") || SPEC_FILE(r, ".config/uv") ||
           SPEC_FILE(r, ".config/uv/uv.toml");
}

static inline int spec_startup_local(const char *r) {
    return SPEC_FILE(r, ".local") || SPEC_TREE(r, ".local/bin") ||
           SPEC_FILE(r, ".local/share") || SPEC_TREE(r, ".local/share/applications") ||
           SPEC_FILE(r, ".local/share/dbus-1") || SPEC_TREE(r, ".local/share/dbus-1/services") ||
           SPEC_FILE(r, ".local/share/gnome-shell") ||
           SPEC_TREE(r, ".local/share/gnome-shell/extensions") ||
           SPEC_FILE(r, ".local/share/systemd") || SPEC_TREE(r, ".local/share/systemd/user") ||
           SPEC_TREE(r, ".local/share/systemd/user-generators") ||
           SPEC_FILE(r, ".local/state") || SPEC_FILE(r, ".local/state/hearthav") ||
           SPEC_FILE(r, ".local/state/hearthav-desktop") ||
           (SPEC_PREFIX(r, ".local/lib/python") &&
            spec_python(r + sizeof(".local/lib/python") - 1));
}

static inline int spec_startup_user(const char *r) {
    return SPEC_FILE(r, ".bash_login") || SPEC_FILE(r, ".bash_profile") ||
           SPEC_FILE(r, ".bashrc") || SPEC_FILE(r, ".cargo") ||
           SPEC_FILE(r, ".cargo/config") || SPEC_FILE(r, ".cargo/config.toml") ||
           SPEC_FILE(r, ".claude") || SPEC_FILE(r, ".claude/settings.json") ||
           SPEC_TREE(r, ".codex") || SPEC_FILE(r, ".cursor") ||
           SPEC_FILE(r, ".cursor/mcp.json") || SPEC_TREE(r, ".gemini") ||
           SPEC_FILE(r, ".gitconfig") || SPEC_FILE(r, ".mcp.json") ||
           SPEC_FILE(r, ".pip") || SPEC_FILE(r, ".pip/pip.conf") ||
           SPEC_FILE(r, ".profile") || SPEC_FILE(r, ".yarnrc.yml") ||
           SPEC_FILE(r, ".zprofile") || SPEC_FILE(r, ".zshenv") || SPEC_FILE(r, ".zshrc");
}

static inline int spec_relative(const char *r, int core, int managed,
                                int exec, int writing, int reading) {
    const int launch_scope = !core || exec || (managed && reading);
    const int download = SPEC_PREFIX(r, "Downloads/") ||
        (managed && (SPEC_PREFIX(r, "Desktop/") ||
                     SPEC_PREFIX(r, ".local/state/hearthav/quarantine/")));
    if (launch_scope && download) return DOWNLOADS;
    if (!core || exec) return OTHER;

    if (writing && SPEC_TREE(r, "Documents")) return DOCUMENTS;
    if (SPEC_TREE(r, ".ssh")) return SSH;
    if (SPEC_TREE(r, ".gnupg")) return GNUPG;
    if (SPEC_TREE(r, ".aws") || SPEC_TREE(r, ".azure") ||
        SPEC_TREE(r, ".config/gcloud") || SPEC_TREE(r, ".kube")) return CLOUD;
    if (spec_developer(r, writing)) return DEVELOPER;
    if (writing && spec_native_messaging(r)) return STARTUP;
    if (spec_browser(r, writing)) return BROWSER;
    if ((SPEC_PREFIX(r, ".local/state/hearthav/") &&
         spec_private_state(r + sizeof(".local/state/hearthav/") - 1)) ||
        (SPEC_PREFIX(r, ".local/state/hearthav-desktop/") &&
         spec_private_state(r + sizeof(".local/state/hearthav-desktop/") - 1))) return STARTUP;
    if (writing && SPEC_FILE(r, ".config")) return CONFIG_PARENT;
    if (writing && (spec_startup_config(r) || spec_startup_local(r) || spec_startup_user(r)))
        return STARTUP;
    return OTHER;
}

static inline int spec_classify(const struct policy *rule, const char *path,
                                int exec, int writing, int reading) {
    const int core = rule->core != 0;
    const int managed = core && rule->readers[0].ino != 0;
    const int removable = SPEC_PREFIX(path, "/media/") || SPEC_PREFIX(path, "/run/media/");
    const int temporary = SPEC_PREFIX(path, "/dev/shm/") || SPEC_PREFIX(path, "/memfd:") ||
                          SPEC_PREFIX(path, "/tmp/") || SPEC_PREFIX(path, "/var/tmp/");
    if (managed && ((removable && (exec || reading)) || (temporary && exec)))
        return DOWNLOADS;
    if (!spec_in_home(rule, path)) return OTHER;
    return spec_relative(path + rule->home_len, core, managed, exec, writing, reading);
}

#undef SPEC_TREE
#undef SPEC_FILE
#undef SPEC_PREFIX
#endif
