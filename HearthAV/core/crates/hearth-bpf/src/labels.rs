// SPDX-License-Identifier: GPL-2.0-only
// See sensor/policy.h enum label.
pub const LABELS: &[(&str, u32)] = &[
    (".ssh", 22),                  // SSH_DIR
    ("authorized_keys", 23),       // AUTHORIZED
    ("authorized_keys2", 23),      // AUTHORIZED
    (".aws", 1),                   // SECRET
    (".gnupg", 1),                 // SECRET
    (".kube", 1),                  // SECRET
    (".azure", 1),                 // SECRET
    (".git-credentials", 24),      // CREDENTIAL_FILE
    (".netrc", 24),                // CREDENTIAL_FILE
    (".npmrc", 24),                // CREDENTIAL_FILE
    (".pypirc", 24),               // CREDENTIAL_FILE
    (".docker", 25),               // DOCKER_DIR
    ("config.json", 26),           // DOCKER_CONFIG
    ("gh", 27),                    // CLOUD_DIR
    ("gcloud", 27),                // CLOUD_DIR
    (".claude", 28),               // CLAUDE_DIR
    ("settings.json", 29),         // CLAUDE_SETTINGS
    (".local", 30),                // LOCAL_DIR
    ("share", 31),                 // SHARE_DIR
    ("user", 32),                  // USER_DIR
    ("dbus-1", 33),                // DBUS_DIR
    ("services", 34),              // SERVICES_DIR
    ("Documents", 2),              // DOCS
    ("Downloads", 3),              // INBOX
    (".cache", 21),                // CACHE
    (".mozilla", 6),               // MOZILLA
    ("firefox", 7),                // FIREFOX
    (".config", 5),                // CONFIG
    ("chromium", 8),               // CHROMIUM
    ("google-chrome", 8),          // CHROMIUM
    ("BraveSoftware", 8),          // CHROMIUM
    ("key4.db", 9),                // DATABASE
    ("logins.json", 9),            // DATABASE
    ("cookies.sqlite", 9),         // DATABASE
    ("Cookies", 9),                // DATABASE
    ("Login Data", 9),             // DATABASE
    ("Login Data For Account", 9), // DATABASE
    ("Web Data", 9),               // DATABASE
    (".bashrc", 4),                // STARTUP
    (".bash_profile", 4),          // STARTUP
    (".bash_login", 4),            // STARTUP
    (".profile", 4),               // STARTUP
    (".zshrc", 4),                 // STARTUP
    (".zprofile", 4),              // STARTUP
    (".zshenv", 4),                // STARTUP
    ("fish", 14),                  // FISH
    ("config.fish", 15),           // FISH_INIT
    ("ld.so.preload", 18),         // PRELOAD
    ("autostart", 12),             // AUTOSTART
    ("systemd", 13),               // SYSTEMD
    ("cron", 17),                  // CRON
    ("crontab", 17),               // CRON
    ("cron.d", 17),                // CRON
    ("cron.daily", 17),            // CRON
    ("cron.hourly", 17),           // CRON
    ("cron.weekly", 17),           // CRON
    ("cron.monthly", 17),          // CRON
    ("mcp.json", 11),              // MCP
    (".mcp.json", 11),             // MCP
    (".cursor", 10),               // EDITOR
    (".vscode", 10),               // EDITOR
    ("Code", 19),                  // CONFIGURED_TOOL
    ("Cursor", 19),                // CONFIGURED_TOOL
    ("site-packages", 16),         // PYTHON_SITE
    ("dist-packages", 16),         // PYTHON_SITE
    ("curl", 20),                  // SOURCE
    ("wget", 20),                  // SOURCE
    ("wget2", 20),                 // SOURCE
    ("aria2c", 20),                // SOURCE
    ("firefox-esr", 20),           // SOURCE
    ("chrome", 20),                // SOURCE
    ("brave", 20),                 // SOURCE
    ("thunderbird", 20),           // SOURCE
    ("telegram-deskto", 20),       // SOURCE
    ("discord", 20),               // SOURCE
    ("slack", 20),                 // SOURCE
    ("git", 20),                   // SOURCE
    ("git-remote-http", 20),       // SOURCE
    ("sh", 35),                    // INTERPRETER_NAME
    ("bash", 35),                  // INTERPRETER_NAME
    ("dash", 35),                  // INTERPRETER_NAME
    ("zsh", 35),                   // INTERPRETER_NAME
    ("ksh", 35),                   // INTERPRETER_NAME
    ("tcsh", 35),                  // INTERPRETER_NAME
    ("node", 35),                  // INTERPRETER_NAME
    ("nodejs", 35),                // INTERPRETER_NAME
    ("deno", 35),                  // INTERPRETER_NAME
    ("bun", 35),                   // INTERPRETER_NAME
    ("pypy", 35),                  // INTERPRETER_NAME
    ("pypy3", 35),                 // INTERPRETER_NAME
    (".gitconfig", 4),             // STARTUP
    (".yarnrc.yml", 4),            // STARTUP
    ("mimeapps.list", 36),         // MIMEAPPS
    ("applications", 37),          // APPLICATIONS
    ("user-generators", 38),       // USER_GENERATORS
    ("conf.d", 39),                // FISH_DIR
    ("functions", 39),             // FISH_DIR
    ("native-messaging-hosts", 40), // NMH_DIR
    ("NativeMessagingHosts", 40),  // NMH_DIR
    (".librewolf", 41),            // LIBREWOLF
    ("vivaldi", 8),                // CHROMIUM
    ("microsoft-edge", 8),         // CHROMIUM
    ("containers", 42),            // CONTAINERS_DIR
    ("gnome-shell", 43),           // GNOME_SHELL
    ("extensions", 44),            // EXTENSIONS_DIR
    ("dconf", 45),                 // DCONF_DIR
    (".cargo", 46),                // CARGO_DIR
    ("credentials.toml", 47),      // CARGO_CRED
    ("credentials", 47),           // CARGO_CRED
    ("config.toml", 48),           // TOOL_CONFIG
    ("config", 48),                // TOOL_CONFIG
    (".pip", 49),                  // PIP_DIR
    ("pip", 49),                   // PIP_DIR
    ("pip.conf", 50),              // PIP_CONFIG
    ("uv", 51),                    // UV_DIR
    ("uv.toml", 52),               // UV_CONFIG
    ("tasks.json", 53),            // TASKS_JSON
    ("sitecustomize.py", 54),      // PYTHON_HOOK
    ("usercustomize.py", 54),      // PYTHON_HOOK
    ("environment.d", 55),         // ENV_DIR
    ("bin", 56),                   // LOCAL_BIN (.local/bin)
    (".codex", 57),                // AGENT_DIR
    (".gemini", 57),               // AGENT_DIR
    ("Local State", 9),            // DATABASE
    (".credentials.json", 24),     // CREDENTIAL_FILE
    ("keyrings", 1),               // SECRET
    ("sessionstore-backups", 9),   // DATABASE
];
// lsm/config.c fallback names for unresolved paths.
pub const NAMES: &[(&str, u32)] = &[
    ("Desktop", 0x101), // HELD_COMPONENT, managed readers only
    ("quarantine", 0x101),
    ("media", 0x101),
    ("tmp", 0x102), // VOLATILE_COMPONENT, managed execution only
    ("shm", 0x102),
    ("hearthav", 0x103),         // STATE_SECRET_COMPONENT, gated under state/
    ("hearthav-desktop", 0x103), // STATE_SECRET_COMPONENT, gated under state/
    ("Downloads", 1),        // DOWNLOADS
    ("Documents", 6),        // DOCUMENTS
    (".ssh", 2),             // SSH
    (".gnupg", 3),           // GNUPG
    (".aws", 4),             // CLOUD
    (".kube", 4),            // CLOUD
    ("firefox", 5),          // BROWSER
    ("chromium", 5),         // BROWSER
    ("google-chrome", 5),    // BROWSER
    ("Brave-Browser", 5),    // BROWSER
    (".git-credentials", 7), // DEVELOPER
    (".netrc", 7),           // DEVELOPER
    (".npmrc", 7),           // DEVELOPER
    (".pypirc", 7),          // DEVELOPER
    (".docker", 7),          // DEVELOPER
    ("gh", 7),               // DEVELOPER
    (".azure", 4),           // CLOUD
    ("gcloud", 4),           // CLOUD
    ("systemd", 8),          // STARTUP
    ("dbus-1", 8),           // STARTUP
    (".claude", 8),          // STARTUP
    ("vivaldi", 5),          // BROWSER
    ("microsoft-edge", 5),   // BROWSER
    (".librewolf", 5),       // BROWSER
    ("autostart", 8),        // STARTUP
    (".codex", 8),           // STARTUP
    (".gemini", 8),          // STARTUP
    (".bashrc", 8),          // STARTUP
    (".profile", 8),         // STARTUP
    (".bash_profile", 8),    // STARTUP
    (".bash_login", 8),      // STARTUP
    (".zshrc", 8),           // STARTUP
    (".zprofile", 8),        // STARTUP
    (".zshenv", 8),          // STARTUP
    ("config.fish", 8),      // STARTUP
    ("user-generators", 8),        // STARTUP
    ("native-messaging-hosts", 8), // STARTUP
    ("NativeMessagingHosts", 8),   // STARTUP
    ("gnome-shell", 8),            // STARTUP
    (".gitconfig", 8),             // STARTUP
    ("mimeapps.list", 8),          // STARTUP
    (".yarnrc.yml", 8),            // STARTUP
    ("dconf", 8),                  // STARTUP
    ("pip.conf", 8),               // STARTUP
    ("uv.toml", 8),                // STARTUP
    ("sitecustomize.py", 8),       // STARTUP
    ("usercustomize.py", 8),       // STARTUP
    ("environment.d", 8),          // STARTUP
    ("credentials.toml", 7),       // DEVELOPER
    (".cargo", 7),                 // DEVELOPER
    ("credentials", 7),            // DEVELOPER
    ("config.toml", 8),            // STARTUP
    ("Code", 8),                   // STARTUP
    ("mcp.json", 8),               // STARTUP
    ("tasks.json", 8),             // STARTUP
    ("settings.json", 8),          // STARTUP
    (".cursor", 8),                // STARTUP
    (".mcp.json", 8),              // STARTUP
    ("applications", 8),           // STARTUP
    ("fish", 8),                   // STARTUP
    ("conf.d", 8),                 // STARTUP
    ("functions", 8),              // STARTUP
    ("site-packages", 8),          // STARTUP
];

#[cfg(test)]
mod tests {
    use super::NAMES;

    fn lookup(component: &str) -> Option<u32> {
        NAMES
            .iter()
            .find(|&&(name, _)| name == component)
            .map(|&(_, scope)| scope)
    }

    #[test]
    fn names_include_protected_components_and_fit_map() {
        assert!(NAMES.len() <= 128);
        for name in [
            ".cargo",
            "credentials",
            "config.toml",
            "Code",
            "mcp.json",
            "tasks.json",
            "settings.json",
            ".cursor",
            ".mcp.json",
            "applications",
            "fish",
            "conf.d",
            "functions",
            "site-packages",
        ] {
            assert!(name.len() < 24, "component too long: {name}");
            assert!(lookup(name).is_some(), "missing component: {name}");
        }
        assert_eq!(lookup(".cargo"), Some(7));
        assert_eq!(lookup("credentials"), Some(7));
        assert_eq!(lookup(".cursor"), Some(8));
        assert_eq!(lookup("mcp.json"), Some(8));
        assert_eq!(lookup("applications"), Some(8));
    }
}
