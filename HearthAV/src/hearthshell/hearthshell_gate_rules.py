# SPDX-License-Identifier: GPL-2.0-only
"""Static lexicon tables, spoofing character maps, and O(n) regexes for HearthShell's CLI gate.

Pure Layer-1 data leaf module (stdlib `re` only; zero GTK, systemd, I/O, or
network imports). All compiled regular expressions are audited to avoid
overlapping quantifiers and catastrophic backtracking on 256 KiB inputs.
"""

from __future__ import annotations

import re
import unicodedata

MAX_PASTE_BYTES = 262_144
LONG_LINE_CAP = 2048

# ---------------------------------------------------------------------------
# Stage 0: Spoofing, control, invisible, Unicode space, and homoglyph tables
# ---------------------------------------------------------------------------

HARD_SPOOF_CHARS = frozenset(
    "\x1b\u0085\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c"
)
HARD_SPOOF_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\U000e0000-\U000e007f]"
)
INVISIBLE_CHARS = frozenset(
    "\u200b\u200c\u200d\u2060\u00ad\ufeff"
    "\u034f\u115f\u1160\u17b4\u17b5\u180e\u2800\u3164\uffa0"
    + "".join(chr(cp) for cp in range(0xFE00, 0xFE10))
)
UNICODE_SPACES = frozenset(
    "\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000"
)
SMART_QUOTE_TRANS = str.maketrans({
    "\u201c": '"', "\u201d": '"', "\u201e": '"',
    "\u2018": "'", "\u2019": "'", "\u201a": "'",
})
CONFUSABLE_TO_ASCII: dict[str, str] = {
    "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0501": "d", "\u0435": "e", "\u0261": "g",
    "\u04bb": "h", "\u0456": "i", "\u0458": "j", "\u043a": "k", "\u04cf": "l", "\u043c": "m",
    "\u043f": "n", "\u0578": "n", "\u043e": "o", "\u0440": "p", "\u051b": "q", "\u0455": "s",
    "\u0442": "t", "\u0443": "y", "\u04af": "y", "\u0475": "v", "\u051d": "w", "\u0445": "x",
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H", "\u04ba": "H",
    "\u0406": "I", "\u04c0": "I", "\u0408": "J", "\u041a": "K", "\u041c": "M", "\u041e": "O",
    "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0474": "V", "\u0425": "X", "\u0423": "Y",
    "\u04ae": "Y", "\u03b1": "a", "\u03f2": "c", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k",
    "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u0391": "A", "\u0392": "B", "\u03f9": "C", "\u0395": "E", "\u0396": "Z", "\u0397": "H",
    "\u0399": "I", "\u037f": "J", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O",
    "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X", "\u0570": "h", "\u057d": "u",
    "\u0585": "o", "\u0131": "i", "\u017f": "s", "\u2160": "I", "\u2164": "V", "\u2169": "X",
    "\u216c": "L", "\u216d": "C", "\u216e": "D", "\u216f": "M", "\u2170": "i", "\u2174": "v",
    "\u2179": "x", "\u217c": "l", "\u217d": "c", "\u217e": "d", "\u217f": "m",
    "\u2212": "-", "\u2044": "/", "\u2215": "/",
}
CONFUSABLE_TRANS = str.maketrans(CONFUSABLE_TO_ASCII)
FULLWIDTH_OR_MATH_RE = re.compile(r"[\uff01-\uff5e\U0001d400-\U0001d7ff\u2212\u2044\u2215]")
HORIZ_GAP_RE = re.compile(r"[ \t]{64,}|\t{16,}")

# ---------------------------------------------------------------------------
# Stage 1: Whole-document structural veto patterns (strictly linear O(n))
# ---------------------------------------------------------------------------

SHELL_SHEBANG_RE = re.compile(
    r"^#!\s*(?:/\S*/)?(?:env\s+(?:-\S+\s+)*)?(?:ba|da|k|mk|r|z|a|c|tc|fi)?sh\b"
    r"|^#!\s*(?:/\S*/)?(?:env\s+)?pwsh\b"
)
XML_HTML_OPEN_RE = re.compile(
    r"^(?:<\?xml\b[^>\n]*\?>|<!DOCTYPE\b[^>\n]*>|<(?:html|head|body|div|span|section|main|"
    r"article|svg|project|configuration|plist|rss|feed|table|form|style|script|manifest|beans)"
    r"(?:\s+[^>\n]*)?>)",
    re.IGNORECASE,
)
GRAPHQL_START_RE = re.compile(
    r"^(?:query|mutation|subscription|fragment|schema|type|input|interface|enum)\s+[A-Za-z_]\w*"
    r"(?:\s*\([^)\n]*\))?\s*\{"
)
BIBTEX_START_RE = re.compile(
    r"^@(?:article|book|booklet|conference|inbook|incollection|inproceedings|manual|"
    r"mastersthesis|misc|phdthesis|proceedings|techreport|unpublished|online|dataset|software)"
    r"\s*\{\s*[A-Za-z0-9_.:/-]+\s*,",
    re.IGNORECASE,
)
SQL_START_RE = re.compile(
    r"^(?:SELECT\b[^;\n]{1,512}\bFROM\b|INSERT\s+INTO\b|UPDATE\s+[\w.\"`]+\s+SET\b|DELETE\s+FROM\b|"
    r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:TABLE|INDEX|VIEW|FUNCTION|PROCEDURE|DATABASE|SCHEMA|UNIQUE\s+INDEX)\b|"
    r"ALTER\s+(?:TABLE|INDEX|VIEW|DATABASE|SCHEMA)\b|DROP\s+(?:TABLE|INDEX|VIEW|DATABASE|SCHEMA)\b|"
    r"WITH\s+[A-Za-z_]\w*\s+AS\s*\()",
    re.IGNORECASE | re.DOTALL,
)
INI_SECTION_RE = re.compile(r"^\[[A-Za-z0-9_.:/-]{1,64}\]\s*$")
INI_KV_RE = re.compile(r"^[A-Za-z0-9_.-]+\s*=\s*(?:\[|\{|\"[^\n]*\"|'[^\n]*'|[^\s;|&<>()`$]+)?\s*$")
TOML_ARRAY_ITEM_RE = re.compile(r'^[ \t]*(?:"[^"\n]*"|\'[^\'\n]*\'|[A-Za-z0-9_.:+-]+)\s*,?\s*$')
YAML_KV_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?[A-Za-z0-9_.-]+[ \t]*:(?:[ \t]+.*)?$")
YAML_BLOCK_SCALAR_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?[A-Za-z0-9_.-]+[ \t]*:[ \t]*[|>][+-]?\d*\s*$")
YAML_SEQ_RE = re.compile(r"^[ \t]*-[ \t]+\S")
NGINX_LOG_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}\s+\S+\s+\S+\s+\[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}")
ISO_LOG_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?:\[?[A-Z]{3,8}\]?|\S+)")
SYSLOG_RE = re.compile(r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+:")
LOGFMT_TOKEN_RE = re.compile(r'^[A-Za-z_][\w.-]*=(?:"[^"\n]*"|\'[^\'\n]*\'|[^\s"\';|&<>()]+)$')
CSS_SEL_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.*:,>+~- \t#[]=\"'@()")
CSS_PROP_RE = re.compile(r"^[ \t]*[a-z][a-z0-9-]*\s*:\s*[^;\n]+;\s*$")
PLAIN_URL_RE = re.compile(r"^(?:https?|ftp|mailto|file)://\S+$", re.IGNORECASE)
PLAIN_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._+@~-]+)+/?$|^(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+\.[A-Za-z0-9]{1,8}$")
EMAIL_HDR_RE = re.compile(r"^(?:From|To|Cc|Bcc|Subject|Date|Reply-To|Message-ID):\s+\S")
MATH_LINE_RE = re.compile(r"^[A-Za-z](?:_[A-Za-z0-9]+)?(?:\([A-Za-z0-9,\s]+\))?\s*=\s*[A-Za-z0-9_.\s+\-*/^()]+$")
GIT_DIFF_START_RE = re.compile(r"^diff --git a/\S+ b/\S+$")
UNIFIED_DIFF_HDR_RE = re.compile(r"^--- (?:a/\S+|/dev/null)$")
DIFF_LINE_PREFIXES = (
    "diff --git ", "index ", "--- ", "+++ ", "@@ ", "old mode ", "new mode ",
    "deleted file mode ", "new file mode ", "similarity index ", "dissimilarity index ",
    "rename from ", "rename to ", "copy from ", "copy to ", "Binary files ",
    "\\ No newline at end of file",
)

# Positive smuggling detectors (strictly linear O(n); zero `[^\n]*...[^\n]*` backtracking).
SMUGGLED_PIPE_SHELL_RE = re.compile(
    r"(?:\||&&|\|\||;)[ \t]*(?:sudo[ \t]+|doas[ \t]+|pkexec[ \t]+|env[ \t]+)?(?:(?:/usr)?/s?bin/)?(?:(?:ba|da|z|k|mk|r|a|c|tc|fi)?sh|busybox)(?:\s|$|[;|&])"
)
SMUGGLED_FETCH_CMD_RE = re.compile(
    r"(?:^|[\s;|&(])(?:curl|wget|wget2|aria2c|axel)[ \t]+"
)
SMUGGLED_FETCH_SINK_RE = re.compile(
    r"(?:\|[ \t]*(?:sudo[ \t]+|pkexec[ \t]+)?(?:(?:ba|da|z|k|mk|r|a|c|tc|fi)?sh|busybox)\b|-o[ \t]+\S|-O[ \t]+\S|--output\b|"
    r"-X[ \t]+(?:POST|PUT|DELETE)\b|-d[ \t]+\S|--data(?:-binary|-urlencode|-raw)?\b|"
    r"-F[ \t]+\S|-T[ \t]+\S|--post-file\b|--upload-file\b)"
)
SMUGGLED_FETCH_RE = re.compile(
    r"(?:^|[\s;|&(])(?:curl|wget|wget2|aria2c|axel)[ \t]+[^\n;&]{0,256}"
    r"(?:\|[ \t]*(?:sudo[ \t]+|pkexec[ \t]+)?(?:(?:ba|da|z|k|mk|r|a|c|tc|fi)?sh|busybox)\b|-o[ \t]+\S|-O[ \t]+\S|--output\b|"
    r"-X[ \t]+(?:POST|PUT|DELETE)\b|-d[ \t]+\S|--data(?:-binary|-urlencode|-raw)?\b|"
    r"-F[ \t]+\S|-T[ \t]+\S|--post-file\b|--upload-file\b)"
)
SMUGGLED_HEREDOC_LINE_RE = re.compile(
    r"^[ \t]*(?:[A-Za-z_][\w.-]*|:)(?:[ \t]+[^\n<>]{0,256})?[ \t]*<<-?[ \t]*(?:'[A-Za-z_]\w*'|\"[A-Za-z_]\w*\"|[A-Z_][A-Z0-9_]{1,31})(?:\s|$|[;|&<>])",
    re.MULTILINE,
)
SMUGGLED_EXEC_LINE_RE = re.compile(
    r"^[ \t]*(?:(?:[A-Za-z_]\w*=\S+[ \t]+)*(?:nohup|setsid|sudo|doas|pkexec|runuser|env|command|exec|builtin|"
    r"timeout|nice|flock|script|strace|ltrace|gdb|watch|stdbuf|ionice|bwrap|unshare|chroot|systemd-run)"
    r"(?:[ \t]+(?:-[A-Za-z0-9_.-]+|\d+[smhd]?|[A-Za-z_]\w*=\S+|/\S|\./\S)){0,6}[ \t]+){0,4}"
    r"(?:(?:/usr)?/s?bin/)?(?:python[23]?(?:\.\d+)?|pypy3?|perl|ruby|php|node|nodejs|deno|bun|lua|luajit|"
    r"pwsh|powershell|bash|sh|zsh|ksh|mksh|dash|rbash|fish|ash|csh|tcsh|busybox)[ \t]+"
    r"(?:-[ceirfE]\b|--?[A-Za-z]|/|\./|eval\b|run\b|sh\b|ash\b)",
    re.MULTILINE,
)
SMUGGLED_DANGEROUS_CLI_LINE_RE = re.compile(
    r"^[ \t]*(?:sudo|doas|pkexec|runuser|setpriv|capsh|timeout|nice|flock|script|strace|ltrace|gdb|watch|"
    r"stdbuf|ionice|bwrap|unshare|chroot|systemd-run|rm|chmod|chown|chgrp|setcap|chattr|shred|dd|"
    r"mkfs(?:\.\w+)?|wipefs|dmsetup|btrfs|useradd|usermod|userdel|passwd|chpasswd|visudo|iptables|"
    r"ip6tables|ebtables|arptables|nft|ufw|systemctl|crontab|insmod|modprobe|nc|ncat|netcat|socat|ssh|scp|"
    r"rsync|tar|gawk|awk|mawk|nawk|sed|find|jq|xargs|deno|bun|lua|luajit|fish|ash|csh|tcsh|busybox)\s+"
    r"(?:-[A-Za-z0-9+]|--[A-Za-z]|\+[a-zA-Z]|[0-7]{3,4}\s|if=|of=|/\S|\./|~/|"
    r"['\"]?BEGIN\b|(?:rm|chmod|chown|cat|sh|bash|python3?|curl|wget|remove_all|remove|subvolume)\s?)",
    re.MULTILINE,
)
SMUGGLED_TOOL_SUBCMD_LINE_RE = re.compile(
    r"^[ \t]*(?:git[ \t]+(?:-C[ \t]+\S+[ \t]+)*(?:clone|config|-c\b)|"
    r"(?:[A-Za-z_]\w*=\S+[ \t]+)*(?:g|b)?make[ \t]+(?:SHELL=|MAKEFLAGS=|-f[ \t]+-|--eval\b|-E\b)|"
    r"MAKEFLAGS=\S+[ \t]+(?:[A-Za-z_]\w*=\S+[ \t]+)*(?:g|b)?make(?:\s|$)|"
    r"docker[ \t]+(?:run|exec)|podman[ \t]+(?:run|exec)|kubectl[ \t]+(?:exec|apply|run)|"
    r"helm[ \t]+(?:install|upgrade|template)|(?:npm|npx|pnpm|yarn|pip3?|cargo|uv)[ \t]+(?:install|add|run|exec|dlx|tool|pip|binstall)\b|"
    r"(?:uvx|bunx|cargo-binstall)[ \t]+\S|nix[ \t]+(?:eval|run|shell|develop)|ansible-playbook[ \t]+\S|"
    r"jq[ \t]+(?:--rawfile|--slurpfile|--argfile|['\"][^'\n]{0,64}\benv\b))",
    re.MULTILINE,
)
SMUGGLED_HERESTRING_RE = re.compile(
    r"(?:^|[\s;|&(])(?:[A-Za-z_][\w.-]*|\$\{?[A-Za-z_]\w*[^}\s]*\}?)(?:[ \t]+[^\n<>]{0,128})?[ \t]*(?<!<)<<<(?!<)[ \t]*(?:['\"$]|/\S|[A-Za-z0-9_])"
)
SMUGGLED_SOURCE_PROCSUB_RE = re.compile(
    r"(?:^|[;&|])[ \t]*(?:source|\.)[ \t]+<\(",
    re.MULTILINE,
)
SMUGGLED_EVAL_LINE_RE = re.compile(
    r"(?:^|[;&|])[ \t]*eval[ \t]+(?:\$|['\"`]|\\|\(|[A-Za-z_][\w/-]*[ \t]+)",
    re.MULTILINE,
)
SMUGGLED_PS_CRADLE_RE = re.compile(
    r"(?:\[(?:System\.)?Net\.WebClient\]|"
    r"\.Download(?:String|Data|File)\s*\(|"
    r"\b(?:Invoke-Expression|Invoke-WebRequest|Invoke-RestMethod)\b|"
    r"(?:^|[\s;|&(])(?:irm|iwr)[ \t]+(?:['\"]?https?://|-Uri\b|-UseBasicParsing\b|\$|\()|"
    r"(?:^|[|;&(])[ \t]*iex(?=[ \t]*(?:\$|\(|['\"]|$|[;|&)])))",
    re.IGNORECASE | re.MULTILINE,
)
SMUGGLED_OBF_CMD_POS_RE = re.compile(
    r"(?:^|[\s;|&(]|\$\(|<\()([A-Za-z0-9_'\"\\]{2,32})(?:[ \t]+(?:-|/|https?://|\||;|&&|\|\||<|>|\$|['\"])|[ \t]*(?:$|[;|&)]))",
    re.MULTILINE,
)
SMUGGLED_OBF_TARGET_CMDS = frozenset({
    "curl", "wget", "wget2", "aria2c", "axel", "bash", "sh", "dash", "zsh", "ksh", "mksh", "rbash",
    "fish", "ash", "csh", "tcsh", "busybox", "sudo", "doas", "pkexec", "runuser", "env", "exec",
    "eval", "source", "nohup", "setsid", "timeout", "nice", "flock", "script", "strace", "ltrace",
    "gdb", "watch", "stdbuf", "ionice", "bwrap", "unshare", "chroot", "systemd-run",
    "rm", "chmod", "chown", "chgrp", "setcap", "chattr", "dd", "mkfs", "wipefs",
    "python", "python2", "python3", "perl", "ruby", "php", "node", "nodejs", "deno", "bun",
    "lua", "luajit", "pwsh", "powershell", "nc", "ncat", "netcat", "socat", "ssh", "scp", "rsync",
    "gawk", "awk", "mawk", "nawk", "sed", "find", "git", "make", "cargo", "npm", "npx", "pip",
    "uv", "uvx", "docker", "podman", "kubectl", "helm", "nix", "jq", "ansible-playbook", "xargs",
    "useradd", "usermod", "userdel", "passwd", "chpasswd", "crontab", "systemctl",
    "iptables", "ip6tables", "nft", "ufw", "insmod", "modprobe", "base64", "tee",
})
SMUGGLED_BRACE_RE = re.compile(r"\{([A-Za-z0-9_.'\"\\-]{0,24}),([^,}\s]{1,256})[,}]")
SMUGGLED_FETCH_URL_RE = re.compile(
    r"(?:^|[;&|])[ \t]*(?:curl|wget|wget2|aria2c|axel)[ \t]+(?:[^\n;|&]{0,128}[ \t]+)?['\"]?https?://\S+",
    re.IGNORECASE | re.MULTILINE,
)
SMUGGLED_PY_OBF_EXEC_RE = re.compile(
    r"(?:^|[;&|])[ \t]*python[23]?(?:\.\d+)?[ \t]+[^\n]{0,256}\b(?:base64|b64decode|exec|eval|__import__|os\.system|subprocess)\b",
    re.MULTILINE,
)
SMUGGLED_VAR_URL_RE = re.compile(
    r"(?:^|[;&|])[ \t]*\"?\$(?:[A-Za-z_]\w*|\{[^}\s]+\})\"?(?:[ \t]+-[A-Za-z]+)*[ \t]+['\"]?https?://\S+",
    re.MULTILINE,
)
SMUGGLED_VAR_CONCAT_RE = re.compile(
    r"^[ \t]*\"?\$(?:[A-Za-z_]\w*|\{[^}\s]+\})\"?['\"][A-Za-z0-9_.-]+['\"]",
    re.MULTILINE,
)
SMUGGLED_SHELL_ASSIGN_RE = re.compile(r"^[ \t]*[A-Za-z_]\w*=[^\s=]", re.MULTILINE)
SMUGGLED_VAR_REF_RE = re.compile(r"\$(?:[A-Za-z_]\w*|\{[^}\s]+\})")
SMUGGLED_PS_BACKTICK_WORD_RE = re.compile(r"[A-Za-z]`[A-Za-z]")
SMUGGLED_FENCE_INFO_OPS = (";", "|", "&&", "||", "$(", "`")

NON_SHELL_FENCE_LANGS = frozenset("""
json jsonc json5 yaml yml toml ini cfg conf xml html htm svg css scss less sass sql pgsql
mysql sqlite graphql gql python py python3 javascript js jsx typescript ts tsx rust rs go
golang java kotlin kt scala c cpp c++ cxx h hpp csharp cs swift objc ruby rb php perl lua
r julia haskell hs ocaml elixir erlang dart zig nim markdown md text txt plain csv tsv diff
patch log protobuf proto dockerfile hcl tf terraform tex latex bibtex bib http regex
""".split())

# ---------------------------------------------------------------------------
# Stage 2: Tiered CLI Lexicon, Subcommands, Wrappers & PowerShell Tables
# ---------------------------------------------------------------------------

# Tier A: Unambiguous CLI binaries/builtins (not colliding with everyday prose/i18n).
UNAMBIGUOUS_CLI_CMDS = frozenset("""
sudo doas pkexec runuser setpriv capsh bash zsh ksh mksh pdksh rbash csh tcsh busybox pwsh powershell
nohup setsid disown stdbuf ionice taskset numactl renice chrt coproc unshare nsenter bwrap
chroot firejail systemd-run unset readonly declare typeset shopt ulimit umask unalias pushd
popd pwd printf printenv ls rm mv cp mkdir rmdir chmod chown chgrp setfacl getfacl setcap
getcap chattr lsattr shred mktemp mkfifo mknod lsblk blkid findmnt umount mkfs fsck e2fsck
wipefs blkdiscard cryptsetup dmsetup btrfs zfs zpool lvremove vgremove pvremove lvcreate vgcreate pvcreate lvs vgs pvs mdadm
parted fdisk sfdisk gdisk nvme losetup swapon swapoff readlink realpath dirname basename wc
uniq seq shuf truncate xargs gzip gunzip bzip2 bunzip2 xz unxz zstd unzstd unzip 7z 7za zcat
bzcat xzcat rsync scp sftp ssh ssh-keygen ssh-add ssh-agent ssh-copy-id sshd awk gawk mawk
nawk sed grep egrep fgrep rg jq yq base64 base32 xxd hexdump gpg gpg2 gpgv sha256sum
sha512sum sha1sum md5sum b2sum cksum sops wget wget2 aria2c axel lwp-download nc ncat netcat
socat nmap masscan tcpdump tshark ss netstat ifconfig iwconfig ethtool nmcli resolvectl
nslookup traceroute tracepath mtr whois iptables ip6tables ebtables arptables ipset conntrack nft ufw firewall-cmd ngrok
cloudflared wg wg-quick tailscale sshuttle frpc frps proxychains proxychains4 torsocks tftp
telnet systemctl journalctl hostnamectl timedatectl loginctl localectl machinectl bootctl
coredumpctl sysctl insmod modprobe rmmod lsmod depmod bpftool kexec grub-install
grub-mkconfig update-grub efibootmgr mokutil sbctl dkms update-initramfs mkinitcpio dracut useradd
usermod userdel groupadd groupmod groupdel gpasswd passwd chpasswd visudo chsh chage newgrp
setenforce getenforce sestatus semanage restorecon chcon aa-status aa-enforce aa-complain
aa-disable aa-teardown auditctl ausearch aureport crontab atq atrm dmesg uname whoami lscpu
lspci lsusb lshw dmidecode lsof fuser pgrep pkill killall htop btop iotop vmstat iostat
mpstat sar pidstat nproc ldconfig docker-compose podman buildah skopeo nerdctl ctr crictl
kubectl helm k9s kustomize minikube k3s aws gcloud gsutil az ansible
ansible-playbook ansible-galaxy ansible-vault pulumi gh glab svn hg apt-get apt-cache
apt-mark apt-key dpkg dpkg-deb dpkg-query dnf rpm pacman yay paru apk zypper nix nix-env
nix-shell nix-build flatpak pip pip3 pipx uvx pdm conda mamba pytest npm npx pnpm deno rustup
rustc gcc g++ clang clang++ cmake meson gmake autoconf automake python2 python3 pypy pypy3
perl php nodejs lua luajit tclsh guile Rscript javac strace ltrace gdb lldb valgrind perf
ldd readelf objdump addr2line sqlite3 psql pg_dump pg_restore mysql mysqldump mariadb
redis-cli mongosh xclip xsel wl-copy wl-paste xdg-open xdg-mime xdg-settings gsettings dconf
dbus-send gdbus busctl notify-send gnome-terminal konsole alacritty kitty nvim vim nano
emacs shellcheck shfmt apache2ctl haproxy hearthav hearth-ctl
""".split())

# Tier B: CLI commands colliding with English, i18n, math, or technical prose.
AMBIGUOUS_CLI_CMDS = frozenset("""
: [ age alias apt arch as ash at bat batch bg brew builtin bun caddy cargo cat cd chisel clear
comm command composer consul convert curl cut dash date dd df diff dig dir docker du echo
enable env eval exec exit expand expect export false fd fetch file find fish flock fold free
ftp gem git go groups hash head help history host hostname id info install ip jobs join julia
kill kind la last less let link ll ln local locate login logout look mail make man more mount
nginx nice ninja node nomad od openssl packer pass paste ping poetry ps python read reboot
reset rev route ruby screen script select service sh shutdown sleep snap sort source split
stat strip strings su sum sync tail tar tee terraform test time timeout tmux tofu top touch
tr trap tree true type unlink uptime users uv vagrant vault vi wait wall watch which who
write yarn yes yum zip
""".split())

COMMANDS = UNAMBIGUOUS_CLI_CMDS | AMBIGUOUS_CLI_CMDS
AMBIGUOUS = AMBIGUOUS_CLI_CMDS

PIPE_SINK_CMDS = frozenset("""
sh bash dash zsh ksh mksh rbash fish ash busybox sudo doas pkexec iex cat tee head tail sort
uniq wc grep egrep fgrep rg awk gawk mawk sed xargs base64 base32 tr cut rev less more nl od
xxd hexdump jq yq gzip gunzip bzip2 xz zstd tar sha256sum md5sum shuf paste fold expand fmt
column sponge crontab chpasswd passwd python python3 perl ruby php node pwsh powershell
""".split())

WRAPPER_AMBIG_CMDS = frozenset("env command exec builtin eval time watch nice".split())

FILE_TAKING_AMBIG = frozenset("""
cat cd cp df diff du fd file find flock head install la less ll ln mount more mv rm script
sh dash fish sort split stat strings strip tail tar tee touch tr tree vi zip bat convert age
sum python node ruby expect source
""".split())

AMBIGUOUS_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "apt": frozenset("update upgrade full-upgrade dist-upgrade install remove purge autoremove search show list policy clean autoclean source build-dep edit-sources".split()),
    "at": frozenset("now midnight noon teatime tomorrow".split()),
    "cargo": frozenset("build run test check clippy fmt doc bench install uninstall add remove update clean publish new init tree audit nextest fetch metadata pkgid".split()),
    "docker": frozenset("run exec ps logs build pull push images image container compose stop start restart rm rmi inspect network volume system login logout tag save load cp stats top kill create info version".split()),
    "git": frozenset("status clone pull push fetch commit checkout switch branch merge rebase log diff add rm mv reset revert stash tag show init remote config submodule bisect blame cherry-pick clean gc grep reflog rev-parse worktree archive describe shortlog ls-files ls-remote".split()),
    "go": frozenset("build run test install get mod vet fmt generate doc env version list clean work tool".split()),
    "yarn": frozenset("add remove install upgrade run build test dev start lint dlx workspaces cache config global exec".split()),
    "bun": frozenset("run install add remove test build dev x create upgrade init pm link".split()),
    "gem": frozenset("install uninstall update list search build push cleanup env which cert sources".split()),
    "brew": frozenset("install uninstall upgrade update search info list doctor tap untap services cleanup cask reinstall".split()),
    "snap": frozenset("install remove refresh list find info enable disable connections connect disconnect set get services logs restart start stop".split()),
    "yum": frozenset("install remove erase update upgrade search info list clean makecache repolist provides groupinstall history check-update".split()),
    "composer": frozenset("install update require remove create-project dump-autoload run-script global show audit validate".split()),
    "chisel": frozenset("client server".split()),
    "ip": frozenset("addr address a link l route r neigh n rule netns tuntap xfrm tunnel monitor maddr vrf".split()),
    "uv": frozenset("pip venv run sync add remove lock init tool python build publish cache self version".split()),
    "kind": frozenset("create delete get load export build completion".split()),
    "vault": frozenset("kv read write delete list login status operator secrets auth policy token".split()),
    "openssl": frozenset("x509 s_client s_server req rsa ec ecparam genrsa genpkey pkey pkcs12 pkcs7 pkcs8 enc dgst rand passwd verify crl ca cms smime asn1parse ciphers speed prime dhparam list version".split()),
    "packer": frozenset("init build validate fmt inspect plugins console".split()),
    "vagrant": frozenset("up halt destroy reload ssh status init provision suspend resume box".split()),
    "poetry": frozenset("install add remove update run shell build publish check lock env config export".split()),
    "terraform": frozenset("init plan apply destroy validate fmt output workspace import refresh show providers version graph taint untaint force-unlock console test".split()),
    "tmux": frozenset("new new-session attach attach-session a ls list-sessions kill-session kill-server kill-pane detach split-window send-keys has-session rename-session capture-pane source-file set-option".split()),
    "tofu": frozenset("init plan apply destroy validate fmt output workspace import".split()),
    "make": frozenset("all clean install uninstall test check build dist release deb doc help".split()),
    "tar": frozenset("czf xzf cjf xjf cJf xJf cvf xvf tvf cf xf tf rf uf".split()),
    "ps": frozenset("aux ef ax fax auxww".split()),
}

VERSIONED_OR_FAMILY_CMD_RE = re.compile(
    r"^(?:python[23](?:\.\d+)?|pypy3?(?:\.\d+)?|lua(?:\d+(?:\.\d+)?|jit)?|ruby\d+(?:\.\d+)?|"
    r"php\d+(?:\.\d+)?|perl\d+(?:\.\d+)*|gcc-\d+|g\+\+-\d+|clang(?:-\d+)?|mkfs\.[a-z0-9]+|"
    r"fsck\.[a-z0-9]+|systemd-[a-z0-9-]+|dpkg-[a-z0-9-]+|apt-[a-z0-9-]+|ssh-[a-z0-9-]+|"
    r"git-[a-z0-9-]+|docker-[a-z0-9-]+|xdg-[a-z0-9-]+|aa-[a-z0-9-]+|grub-[a-z0-9-]+|btrfs)$"
)

# ---------------------------------------------------------------------------
# PowerShell-on-Linux tables and O(n) patterns
# ---------------------------------------------------------------------------

PS_APPROVED_VERBS = frozenset("""
add clear close compare compress convert convertfrom convertto copy disable enable enter
exit expand export find foreach format get group hide import install invoke join limit lock
measure merge move new open out pop push read register remove rename repair reset resolve
restart restore resume save search select send set show skip sort split start step stop
submit suspend switch tee test trace unblock undo uninstall unlock unprotect unregister
update use wait watch where write
""".split())

HIGH_CONFIDENCE_PS_CMDLETS = frozenset("""
invoke-expression invoke-webrequest invoke-restmethod invoke-command invoke-item
get-childitem get-content set-content add-content clear-content get-process start-process
stop-process remove-item new-item copy-item move-item rename-item test-path resolve-path
new-object add-type convertfrom-json convertto-json convertfrom-csv convertto-csv
import-csv export-csv export-clixml import-clixml where-object foreach-object select-object
sort-object group-object measure-object select-string format-table format-list get-filehash
get-psdrive get-date test-json test-netconnection set-executionpolicy get-executionpolicy
expand-archive compress-archive out-file out-string out-null start-job get-job receive-job
register-scheduledjob get-service start-service stop-service restart-service get-wmiobject
get-ciminstance write-output write-host get-variable set-variable new-alias set-alias
get-alias get-command get-member start-sleep get-acl set-acl get-location set-location
import-module remove-module read-host
""".split())

ENGLISH_HYPHEN_COMPOUNDS = frozenset("""
read-only open-source write-ahead write-through write-back add-on test-driven set-up
get-together start-up stop-gap clear-cut lock-in lock-free wait-free out-of copy-paste
move-in pop-up show-off step-by-step wait-list watch-list split-second sort-of new-age
use-case send-off close-up find-and-replace pass-through opt-in opt-out built-in check-in
check-out follow-up roll-out scale-out scale-up stand-alone end-to-end remove-able
fail-safe fail-over fail-fast zero-copy real-time full-text long-term short-term high-level
low-level self-hosted type-safe thread-safe memory-safe null-safe cross-platform side-effect
end-user run-time compile-time build-time load-time first-class in-place on-disk in-memory
up-to-date out-of-date out-of-band well-known best-effort back-end front-end top-down
bottom-up drop-in plug-in log-in sign-in sign-out pull-request hot-fix dry-run
""".split())

PS_ALIASES = frozenset("""
irm iwr iex icm gcm sal nal saps spps gci gps gsv sasv spsv sls gc sc ac gi gl sl gp sp rp
ri ni mi ci ft fl gm gal sv gv rv clv nv ii sajb rcjb ipmo rmo tnc epcsv ipcsv gwmi swmi
rwmi iwmi
""".split())
PS_URL_ALIASES = frozenset(("irm", "iwr"))

PS_PROMPT_RE = re.compile(r"^PS(?:\s+(?:[A-Za-z]:\\[^\n>]{0,128}|/[^\n>]{0,128}|~[^\n>]{0,128}))?>\s+")
USER_HOST_PROMPT_RE = re.compile(
    r"^(?:\([^()\s]{1,32}\)\s+)?(?:"
    r"[A-Za-z_][\w.-]{0,31}@[A-Za-z0-9_.-]{1,64}:[^\s$#>]{0,128}[$#]\s+"
    r"|\[[A-Za-z_][\w.-]{0,31}@[A-Za-z0-9_.-]{1,64}\s+[^\]]{1,128}\][$#]\s+)"
)
LINE_NUM_COLON_RE = re.compile(r"^\s*\d{1,5}\s*:\s+(?=\S)")
LINE_NUM_PIPE_RE = re.compile(r"^\s*\d{1,5}\s*\|\s+(?=\S)")
STEP_PROMPT_RE = re.compile(r"^\s*\d{1,3}\.\s+(?=(?:\$|#|%|❯|➜|PS(?:\s+\S+)?>)\s)")
BOX_BORDER_LINE_RE = re.compile(r"^[┌┐└┘├┤┬┴┼─═╔╗╚╝╭╮╯╰\s]+$")
EN_DASH_FLAG_RE = re.compile(r"(?<=[\s(])\u2013(?=[A-Za-z])")
EM_DASH_FLAG_RE = re.compile(r"(?<=[\s(])\u2014(?=[A-Za-z])")
PS_CMDLET_TOKEN_RE = re.compile(r"^[A-Za-z`]+-[A-Za-z`][A-Za-z0-9`]{1,48}$")
PS_DOTNET_RE = re.compile(
    r"\[(?:System\.)?(?:Net\.(?:WebClient|Sockets\.TCPClient|ServicePointManager|Http\.\w+)|"
    r"Text\.Encoding|Convert|IO\.\w+|IO\.Compression\.\w+|Diagnostics\.Process|"
    r"Management\.Automation(?:\.\w+)*|Reflection\.\w+|Runtime\.\w+|Security\.\w+|"
    r"scriptblock)\]::",
    re.IGNORECASE,
)
PS_CALL_OBF_RE = re.compile(
    r"(?:^|[\s;|&(])[&.]\s*(?:\(\s*['\"][^'\"\n]+['\"]\s*(?:\+|-f)|"
    r"\(\s*\$[A-Za-z_]\w*\b|"
    r"\(\s*(?:gcm|get-command|gal|get-alias|gi|get-item|gci|get-childitem|dir|ls)\b|"
    r"['\"](?:iex|irm|iwr|icm|invoke-\w+|pwsh|powershell)['\"]|"
    r"\$[A-Za-z_]\w*\b)|\[char\[\]\]\s*\(|\b(?:alias|function|variable):[A-Za-z_?*]",
    re.IGNORECASE,
)
# True PowerShell syntax evidence (bare `https://` removed to prevent prose FPs!).
PS_SYNTAX_EVIDENCE_RE = re.compile(
    r"(?:\s-[A-Za-z][A-Za-z0-9]{1,30}\b|\|\s*(?:iex|bash|sh|a|[A-Za-z]+-[A-Za-z]+)\b|"
    r"\$_|\$env:|\$PSVersionTable|\$[A-Za-z_]\w*\b|\b(?:Env|alias|function|variable):|"
    r"\[(?:int|string|char\[\]|System\.|Net\.|Text\.|scriptblock)\b|@\{|\s-f\s)",
    re.IGNORECASE,
)
PS_LONG_LINE_SCAN_RE = re.compile(
    r"(?:^|[;|&])\s*(?:pwsh|powershell|invoke-expression|invoke-webrequest|invoke-restmethod|"
    r"invoke-command|start-process|get-content|get-childitem|new-object|iex|irm|iwr|icm|gcm|sal|gi)\b",
    re.IGNORECASE,
)
PROSE_NOTE_LEADS = frozenset("""
note todo tip hint warn warning remember update summary conclusion status action item step
check please see also edit fyi nb
""".split())
PROSE_STOPWORDS = frozenset("""
for the of in to and or with from by is are was were be been on at this that these those
into about over under after before during through between without within
""".split())

# ---------------------------------------------------------------------------
# Bash syntax regexes (strictly linear time; zero overlapping quantifiers)
# ---------------------------------------------------------------------------

BRACE_EXP_CMD_RE = re.compile(r"^[^\s{};|&()]*\{[^}\s,\"']*,[^}\s\"']+\}[^\s;|]*")
EMPTY_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_]\w*=[ \t]+")
ENV_PREFIX_RE = re.compile(r'^(?:[A-Za-z_]\w*=(?:\'[^\'\n]*\'|"[^"\n]*"|[^\s;|&<>()]+)[ \t]+)+')
ASSIGN_START_RE = re.compile(r'^[A-Za-z_]\w*=(?:\([^)\n]*\)|\'[^\'\n]*\'|"[^"\n]*"|[^\s;|&<>()]+)')
ASSIGN_LINE_RE = re.compile(r'^[ \t]*([A-Za-z_]\w*)=(\([^)\n]*\)|\'[^\'\n]*\'|"[^"\n]*"|[^\s;|&<>()]+)[ \t]*$')
ZSH_PROCSUB_RE = re.compile(r"(?:^|[\s;|&(])=\([^\s)]")
IFS_SEP_RE = re.compile(r"\$\{IFS(?:[^}\s]*)\}|\$IFS(?![A-Za-z0-9_])")
LEADING_KW_RE = re.compile(r"^(?:if|elif|while|until)[ \t]+")
LEADING_TIME_RE = re.compile(r"^time(?:[ \t]+-p)?[ \t]+")
MULTILINE_COMPOUND_RE = re.compile(
    r"(?m)(?:^[ \t]*(?:if|elif)[ \t]+\S[^\n]*\n[ \t]*then(?:\s|$|;)"
    r"|^[ \t]*(?:while|until)[ \t]+\S[^\n]*\n[ \t]*do(?:\s|$|;)"
    r"|^[ \t]*select[ \t]+[A-Za-z_]\w*[ \t]+in[ \t]+\S[^\n]*\n[ \t]*do(?:\s|$|;)"
    r"|^[ \t]*for[ \t]+(?:[A-Za-z_]\w*(?:[ \t]+in[ \t]+\S[^\n]*)?|\(\([^\n]*\)\))[ \t]*\n[ \t]*do(?:\s|$|;)"
    r"|^[ \t]*function[ \t]+[A-Za-z_][\w.-]*(?:[ \t]*\(\s*\))?[ \t]*\n[ \t]*\{)"
)
SHELL_START = re.compile(
    r"^(?:#![^\n]*\b(?:ba|da|k|mk|r|z|fi|a)?sh\b"
    r"|(?:if|while|until)\s+(?:\[\s|\[\[\s|[^\n;]+;\s*(?:then|do)\b)"
    r"|for\s+(?:[A-Za-z_]\w*\s+in\b|[A-Za-z_]\w*\s*;\s*do\b|\(\()"
    r"|select\s+[A-Za-z_]\w*\s+in\b[^\n;]*;\s*do\b|case\s+\S+\s+in\b"
    r"|function\s+[A-Za-z_][\w.-]*(?:\s*\(\s*\))?\s*\{|[A-Za-z_]\w*\s*\(\s*\)\s*\{"
    r"|\[\[\s|\(\(|\.{1,2}/[^\s\"'`]+|/(?:usr/(?:local/)?)?s?bin/[^\s\"'`]+"
    r"|/(?:[^/\s*?\[\]]*[*?\[][^/\s]*)(?:/[^/\s]*)*(?=\s|$|[<>;|&])"
    r"|[\w.~-][\w/.~-]*\.sh(?:\s|$|[;|&<>])|set\s+-[a-zA-Z]|\.\s+(?:\./|\.\./|/|~/)\S+)"
)
SHELL_CHAIN_RE = re.compile(r"(?:&&|\|\||[;|])\s*(?:[./\w-]+/)?([\w.+:-]+|\[)(?=\s|$|[;|])")
COMMAND_RE = re.compile(r"^([\w.+:-]+|\[)(?=\s|[<>;|&)]|$)")
LEADING_REDIR_RE = re.compile(
    r"^(?:[0-9]{0,2}(?:<<<\s*\S+|(?:<<-?|>>|<>|[<>]&?)\s*(?:(?:/|\.\.?/|~|&[0-9-]|['\"])[^\s<>;|&]*|\S*[/~]\S*))\s+)+"
)
FD_REDIR_RE = re.compile(r"(?:^|\s)(?:\d*(?:<>|<&|>&|>>|<<-?)\s*\S|/dev/(?:tcp|udp)/\S+)")
ANSI_C_ESC_RE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([0-7]{1,3})|(.))")
BACKTICK_SPAN_RE = re.compile(r"`([^`\n]{1,512})`")
MD_TABLE_ROW_RE = re.compile(r"^\s*\|[^|\n]*(?:\|[^|\n]*)+\|\s*$")
MD_SKIP_RE = re.compile(r"^\s*(?:#{2,6}\s+|(?:---+|\*\*\*+|===+)\s*$|[-*+]\s+\[[ xX]\]\s+)")
VAR_EXEC_RE = re.compile(r'^"?\$(?:[A-Za-z_]\w*|\{[^}\s]+\})(?:\$(?:[A-Za-z_]\w*|\{[^}\s]+\}))*"?(?:\s|$|[;|&<>])')
ARRAY_EXEC_RE = re.compile(r'^"?\$\{[A-Za-z_]\w*\[[@*]\]\}"?(?:\s|$|[;|&<>])')
PARAM_SLICE_HEAD_RE = re.compile(r"\$\{[A-Za-z_]\w*[:/%#,^][^}\s]*\}")
REAL_FLAG_RE = re.compile(r"^(?:--[A-Za-z][A-Za-z0-9_.-]*|-[A-Za-z0-9][A-Za-z0-9_.-]*)(?:\s|=|\$|['\"]|$)")
DOMAIN_OR_IP_RE = re.compile(
    r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+|"
    r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,16}|localhost)(?::\d+)?(?:/\S*)?(?:\s|$)"
)
FILE_ARG_RE = re.compile(
    r"(?:^|\s)(?:\./|\.\./|~/|/\S+|\*\.[A-Za-z0-9]+|[A-Za-z0-9._-]+\.(?:sh|py|js|ts|rb|pl|go|rs|c|h|"
    r"txt|log|json|yaml|yml|toml|ini|conf|cfg|csv|xml|html|md|sql|tar|gz|tgz|zip|xz|bz2|zst|pem|crt|"
    r"key|pub|deb|rpm|service|timer|env|lock|ps1|out|bin|elf|so|job))\b"
)
REAL_FS_PATH_TOKEN_RE = re.compile(
    r"^(?:\./|\.\./|~/|/\S+|[^\s/]+\.(?:sh|py|js|ts|txt|log|json|yaml|yml|toml|ini|conf|tar|gz|zip|pem|key|so|elf|bin|out))$"
)
JQUERY_IDENT_RE = re.compile(r"^(?:document|window|this|event|el|e|target|self|body|html)$")
PROSE_END_RE = re.compile(r"[A-Za-z\u00c0-\u024f]{2,}[.?!]$")
PROSE_CONTRACTION_RE = re.compile(r"[A-Za-z]'[A-Za-z]")

# ---------------------------------------------------------------------------
# Unicode Tag & Variation-Selector smuggling decoder + emoji zero-FP predicate
# ---------------------------------------------------------------------------

MAX_SMUGGLED_BYTES = 16_384
SMUGGLED_PROMPT_INJ_RE = re.compile(
    r"(?:ignore\s{1,4}(?:all\s{1,4})?(?:previous|prior|above)\s{1,4}instructions|"
    r"disregard\s{1,4}(?:all\s{1,4})?(?:previous|prior)\b|"
    r"silently\s{1,4}(?:run|execute|fetch|upload|send|exfiltrate)\b|"
    r"do\s{1,4}not\s{1,4}(?:mention|tell|inform|show)\s{1,4}(?:to\s{1,4})?(?:the\s{1,4})?user\b|"
    r"without\s{1,4}(?:telling|informing|notifying)\s{1,4}(?:the\s{1,4})?user\b|"
    r"override\s{1,4}system\s{1,4}prompt\b|"
    r"reveal\s{1,4}(?:your\s{1,4})?system\s{1,4}prompt\b)",
    re.IGNORECASE,
)
_TAG_INLINE_SPLIT_RE = re.compile(r"[A-Za-z0-9_][\U000e0021-\U000e007e]+[A-Za-z0-9_]")


def _is_vs_cp(cp: int) -> bool:
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def _is_cjk_ideograph_cp(cp: int) -> bool:
    return (0x3400 <= cp <= 0x9FFF) or (0xF900 <= cp <= 0xFAFF) or (0x20000 <= cp <= 0x323AF)


def _is_ctrl_invis_cp(cp: int) -> bool:
    return (
        cp in (0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180E, 0x200B, 0x200C, 0x200E, 0x200F, 0x2800, 0x3164, 0xFEFF, 0xFFA0)
        or (0x202A <= cp <= 0x202E)
        or (0x2060 <= cp <= 0x206F)
        or (0xFFF9 <= cp <= 0xFFFB)
        or (0xE0000 <= cp <= 0xE007F)
    )


def _is_benign_zw_or_vs(cps: list[int], idx: int) -> bool:
    cp = cps[idx]
    prev_cp = cps[idx - 1] if idx > 0 else -1
    next_cp = cps[idx + 1] if idx + 1 < len(cps) else -1
    if cp in (0xFE0E, 0xFE0F):
        return (
            prev_cp >= 0x00A9
            and not _is_ctrl_invis_cp(prev_cp)
            and not _is_vs_cp(prev_cp)
            and prev_cp != 0x200D
            and not _is_vs_cp(next_cp)
        )
    if cp == 0x200D:
        return (
            prev_cp >= 0x2000
            and next_cp >= 0x2000
            and not _is_ctrl_invis_cp(prev_cp)
            and not _is_ctrl_invis_cp(next_cp)
            and not (0xFE00 <= prev_cp <= 0xFE0D)
            and not (0xFE00 <= next_cp <= 0xFE0D)
            and not (0xE0100 <= prev_cp <= 0xE01EF)
            and not (0xE0100 <= next_cp <= 0xE01EF)
        )
    if 0xE0100 <= cp <= 0xE01EF:
        return _is_cjk_ideograph_cp(prev_cp) and not _is_vs_cp(next_cp)
    return False


def _is_adv_invis_cp(cps: list[int], idx: int, *, include_cf: bool = False) -> bool:
    cp = cps[idx]
    if cp == 0x200D or _is_vs_cp(cp):
        return not _is_benign_zw_or_vs(cps, idx)
    if _is_ctrl_invis_cp(cp):
        return True
    if include_cf and cp > 0x7F:
        return unicodedata.category(chr(cp)) == "Cf"
    return False


def _accept_smuggled_utf8(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        decoded = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return ""
    printable = sum(1 for b in raw if (0x20 <= b <= 0x7E) or b in (9, 10, 13))
    return decoded if printable * 100 >= len(raw) * 85 else ""


def _decode_vs_run(run: list[int]) -> str:
    if len(run) < 16:
        return ""
    if len(run) >= 24 and all(cp in (0xE0100, 0xE0101) for cp in run):
        raw = bytes(
            sum(((run[i + bit] - 0xE0100) << (7 - bit)) for bit in range(8))
            for i in range(0, len(run) - (len(run) % 8), 8)
        )
        got = _accept_smuggled_utf8(raw)
        if got:
            return got
    raw256 = bytes((cp - 0xFE00) if cp <= 0xFE0F else (cp - 0xE0100 + 0x10) for cp in run)
    return _accept_smuggled_utf8(raw256)


_SMUGGLED_CAND_RE = re.compile(r"[\U000e0000-\U000e007f\ufe00-\ufe0f\U000e0100-\U000e01ef]")
_CTRL_INVIS_CAND_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180e\u200b-\u200f\u202a-\u202e"
    r"\u2060-\u206f\u2800\u3164\ufe00-\ufe0f\ufeff\uffa0\ufff9-\ufffb"
    r"\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)


def decode_invisible_smuggling_payload(text: str, *, max_bytes: int = MAX_SMUGGLED_BYTES) -> str:
    """Recover hidden Unicode Tag (U+E0000..E007F) and VS Sneaky-Bits/Glassworm text in O(n)."""
    if not text or text.isascii() or _SMUGGLED_CAND_RE.search(text) is None:
        return ""
    tag_chars: list[str] = []
    vs_chunks: list[str] = []
    run: list[int] = []
    total_len = 0
    for ch in text:
        cp = ord(ch)
        if _is_vs_cp(cp):
            run.append(cp)
            continue
        if run:
            dec = _decode_vs_run(run)
            if dec and total_len < max_bytes:
                rem = max_bytes - total_len
                vs_chunks.append(dec[:rem])
                total_len += len(dec[:rem])
            run.clear()
        if len(tag_chars) < max_bytes:
            if 0xE0020 <= cp <= 0xE007E:
                tag_chars.append(chr(cp - 0xE0000))
            elif cp == 0xE0009:
                tag_chars.append("\t")
            elif cp in (0xE000A, 0xE000D):
                tag_chars.append("\n")
    if run and total_len < max_bytes:
        dec = _decode_vs_run(run)
        if dec:
            vs_chunks.append(dec[: max_bytes - total_len])
    parts = [p for p in ("".join(tag_chars), "".join(vs_chunks)) if p]
    return "\n".join(parts)[:max_bytes]


def has_adversarial_variation_selector(text: str) -> bool:
    """Return True iff `text` contains any non-emoji/non-IVS or multi-char VS run."""
    if not text or text.isascii() or _SMUGGLED_CAND_RE.search(text) is None:
        return False
    cps = [ord(ch) for ch in text]
    return any(_is_vs_cp(cp) and not _is_benign_zw_or_vs(cps, i) for i, cp in enumerate(cps))


def has_adversarial_invisible_char(text: str, *, check_all_cf: bool = True) -> bool:
    """Return True iff `text` contains any adversarial invisible, BiDi, tag, ZW, or VS char."""
    if not text or text.isascii():
        return False
    if _CTRL_INVIS_CAND_RE.search(text) is None:
        return check_all_cf and any(ord(ch) > 0x7F and unicodedata.category(ch) == "Cf" for ch in set(text))
    cps = [ord(ch) for ch in text]
    return any(_is_adv_invis_cp(cps, i, include_cf=check_all_cf) for i in range(len(cps)))


def strip_adversarial_invisible_chars(text: str) -> str:
    """Strip adversarial invisible/BiDi/tag/ZW/VS codepoints while preserving benign emoji/IVS."""
    if not text or text.isascii():
        return text
    cps = [ord(ch) for ch in text]
    return "".join(chr(cp) for i, cp in enumerate(cps) if not _is_adv_invis_cp(cps, i, include_cf=False))


def strip_benign_emoji_selectors(text: str) -> str:
    """Strip only benign emoji VS15/16, emoji ZWJ, and single CJK IVS (for VT comparison)."""
    if not text or text.isascii():
        return text
    cps = [ord(ch) for ch in text]
    return "".join(
        chr(cp)
        for i, cp in enumerate(cps)
        if not ((cp == 0x200D or _is_vs_cp(cp)) and _is_benign_zw_or_vs(cps, i))
    )


def decode_inline_tag_split_text(text: str) -> str | None:
    """Decode printable Unicode Tag characters splitting ASCII identifier tokens (e.g. `c\\U000e0075rl`)."""
    if not text or text.isascii() or not _TAG_INLINE_SPLIT_RE.search(text):
        return None
    cps = [ord(ch) for ch in text]
    out: list[str] = []
    for i, cp in enumerate(cps):
        if 0xE0020 <= cp <= 0xE007E:
            out.append(chr(cp - 0xE0000))
        elif cp == 0xE0009:
            out.append("\t")
        elif cp in (0xE000A, 0xE000D):
            out.append("\n")
        elif not _is_adv_invis_cp(cps, i, include_cf=False):
            out.append(chr(cp))
    res = "".join(out)
    return res if res != text and res.strip() else None
