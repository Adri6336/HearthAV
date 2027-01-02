// SPDX-License-Identifier: GPL-2.0-only
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Use IPv4 for topology checks on well-known translated destinations.
/// The original family and full address remain part of the enforcement key.
pub(super) fn canonical(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip.to_canonical() else {
        return ip.to_canonical();
    };
    let [a, b, c, d, e, f, g, h] = v6.segments();
    if matches!(
        [a, b, c, d, e, f],
        [0x64, 0xff9b, 0, 0, 0, 0] | [0, 0, 0, 0, 0xffff, 0]
    ) || ([a, b, c, d, e, f] == [0; 6] && (g != 0 || h > 1))
    {
        IpAddr::V4(Ipv4Addr::from((u32::from(g) << 16) | u32::from(h)))
    } else {
        ip
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Scope {
    Local,
    Metadata,
    Private,
    External,
}

impl Scope {
    pub fn of(ip: IpAddr) -> Self {
        let ip = canonical(ip);
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return Self::Local;
        }
        match ip {
            IpAddr::V4(a) => match a.octets() {
                [169, 254, 169, 253 | 254]
                | [169, 254, 170, 2]
                | [168, 63, 129, 16]
                | [100, 100, 100, 200] => Self::Metadata,
                _ if a.is_broadcast() => Self::Local,
                [100, 64..=127, _, _] => Self::Private,
                _ if a.is_private() || a.is_link_local() => Self::Private,
                _ => Self::External,
            },
            IpAddr::V6(a) if a == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254) => {
                Self::Metadata
            }
            IpAddr::V6(a) if a.is_unique_local() || a.is_unicast_link_local() => Self::Private,
            _ => Self::External,
        }
    }
}

pub(super) fn control(port: u16) -> bool {
    matches!(port, 2375 | 2376 | 2379 | 2380 | 6443 | 10250 | 10255)
}

pub(super) fn admin(port: u16) -> bool {
    control(port)
        || matches!(
            port,
            22 | 23
                | 135
                | 139
                | 445
                | 3306
                | 3389
                | 5432
                | 5900
                | 5985
                | 5986
                | 6379
                | 9200
                | 27017
        )
}

/// All roles come from an inventory lookup on a freshly verified executable
/// identity. No inference from comm, argv, the user's path, or peer metadata.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    #[default]
    Unknown,
    Package,
    Offline,
    Loopback,
    LanService,
    Updater,
    Browser,
    Developer,
    Media,
    Ssh,
    Dns,
    Vpn,
    Cloud,
    Management,
    Backup,
}

fn valid_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.starts_with('.')
        && seg.len() <= 255
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+._-".contains(&b))
}

fn verified_leaf(path: &str) -> Option<&str> {
    if path.len() > 300 {
        return None;
    }
    if let Some(name) = path
        .strip_prefix("/usr/bin/")
        .or_else(|| path.strip_prefix("/usr/sbin/"))
    {
        return valid_segment(name).then_some(name);
    }
    let rel = path
        .strip_prefix("/usr/lib/")
        .or_else(|| path.strip_prefix("/usr/libexec/"))
        .or_else(|| path.strip_prefix("/usr/share/"))
        .or_else(|| path.strip_prefix("/opt/"))?;
    let mut leaf = None;
    let mut depth = 0usize;
    for seg in rel.split('/') {
        depth += 1;
        if depth > 8 || !valid_segment(seg) {
            return None;
        }
        leaf = Some(seg);
    }
    leaf
}

impl Role {
    pub fn verified(path: &str) -> Self {
        let Some(name) = verified_leaf(path) else {
            return Self::Unknown;
        };
        match name {
            "bc" | "cat" | "cut" | "diff" | "file" | "grep" | "gzip" | "head" | "jq" | "sed"
            | "sort" | "tail" | "tr" | "uniq" | "unzip" | "xz" | "zstd" => Self::Offline,
            "pipewire" | "pipewire-pulse" | "wireplumber" | "sqlite3" => Self::Loopback,
            "avahi-daemon" | "cupsd" | "smbd" | "nmbd" | "minidlna" => Self::LanService,
            "apt" | "apt-get" | "apt-helper" | "dnf" | "yum" | "pacman" | "fwupdmgr"
            | "unattended-upgrade" | "zypper" => Self::Updater,
            "firefox" | "firefox-esr" | "firefox-bin" | "chromium" | "chromium-browser"
            | "google-chrome" | "chrome" | "brave" | "brave-browser" | "vivaldi-bin"
            | "opera" | "zen-bin" | "epiphany" | "librewolf" => Self::Browser,
            "git" | "git-remote-https" | "git-remote-http" | "git-remote-ftp"
            | "cargo" | "rustc" | "gcc" | "g++" | "clang" | "npm" | "code" | "podman"
            | "docker" | "kubectl" | "helm" => Self::Developer,
            "steam" | "steamwebhelper" | "obs" | "discord" | "Discord" => Self::Media,
            "ssh" | "scp" | "sftp" | "mosh-client" => Self::Ssh,
            "systemd-resolved" | "unbound" | "stubby" | "dnscrypt-proxy" => Self::Dns,
            "openvpn" | "strongswan" | "tailscale" | "tailscaled" | "wg" | "NetworkManager"
            | "systemd-networkd" | "wpa_supplicant" => Self::Vpn,
            "cloud-init" | "waagent" | "amazon-ssm-agent" => Self::Cloud,
            "ssh-agent" | "sshd" | "login" | "sudo" | "polkitd" | "systemd" | "init"
            | "dbus-daemon" => Self::Management,
            "borg" | "rsync" | "restic" | "rclone" => Self::Backup,
            _ => Self::Package,
        }
    }

    pub fn protected(self) -> bool {
        matches!(
            self,
            Self::Management | Self::Ssh | Self::Vpn | Self::Dns | Self::Cloud
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn metadata_precedes_private_and_link_local() {
        for ip in [
            "169.254.169.253",
            "169.254.169.254",
            "169.254.170.2",
            "168.63.129.16",
            "100.100.100.200",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "::ffff:0:a9fe:a9fe",
            "::a9fe:a9fe",
        ] {
            assert_eq!(Scope::of(ip.parse().unwrap()), Scope::Metadata, "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "224.0.0.251",
            "ff02::1",
            "::",
        ] {
            assert_eq!(Scope::of(ip.parse().unwrap()), Scope::Local, "{ip}");
        }
        for ip in [
            "::ffff:192.168.0.1",
            "10.0.1.2",
            "172.31.3.4",
            "fd00::2",
            "100.125.1.2",
            "169.254.1.2",
        ] {
            assert_eq!(Scope::of(ip.parse().unwrap()), Scope::Private, "{ip}");
        }
        for ip in ["100.128.0.1", "172.32.0.1", "192.0.2.1", "2001:db8::2"] {
            assert_eq!(Scope::of(ip.parse().unwrap()), Scope::External, "{ip}");
        }
    }

    #[test]
    fn positive_roles_require_the_inventory_shape() {
        for name in [
            "ssh",
            "/tmp/ssh",
            "/usr/bin/../sbin/ssh",
            "/usr/bin/.ssh",
            "/usr/bin/ssh\0",
            "/usr/bin/ssh/",
            "/usr/bin/a/b",
            "/usr/lib/../tmp/firefox",
            "/opt/google/.hidden/chrome",
            "/usr/lib/firefox/",
        ] {
            assert_eq!(Role::verified(name), Role::Unknown);
        }
        assert!(Role::verified("/usr/bin/ssh").protected());
        assert_eq!(Role::verified("/usr/sbin/unbound"), Role::Dns);
        assert_eq!(Role::verified("/usr/bin/cat"), Role::Offline);
        assert_eq!(Role::verified("/usr/lib/firefox/firefox"), Role::Browser);
        assert_eq!(Role::verified("/opt/google/chrome/chrome"), Role::Browser);
        assert_eq!(Role::verified("/usr/share/code/code"), Role::Developer);
        for helper in ["git-remote-https", "git-remote-http", "git-remote-ftp"] {
            assert_eq!(Role::verified(&format!("/usr/lib/git-core/{helper}")), Role::Developer);
        }
        for path in [
            "/usr/bin/steam",
            "/usr/lib/steam/steam",
            "/usr/lib/steam/steamwebhelper",
            "/usr/bin/obs",
            "/usr/bin/discord",
            "/usr/share/discord/Discord",
            "/opt/discord/Discord",
        ] {
            assert_eq!(Role::verified(path), Role::Media, "{path}");
        }
        for bad in ["/tmp/steam", "/usr/bin/../tmp/discord", "/home/user/obs"] {
            assert_eq!(Role::verified(bad), Role::Unknown, "{bad}");
        }
        assert_eq!(
            Role::verified("/usr/libexec/polkit-agent-helper-1"),
            Role::Package
        );
        assert!(admin(2379) && control(6443));
        assert!(admin(22) && !control(22));
    }
}
