# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic, linear-time 4-stage CLI clipboard gate for HearthShell.

Pure Layer-1 leaf module (stdlib-only; zero GTK, systemd, I/O, or network
imports) classifying untrusted clipboard text into executable CLI (`bash`,
`powershell`, `mixed`, or `spoof`) vs. `non_cli` documents with near-zero false
positives on prose/configs/source-code/logs and near-100% recall on obfuscated
commands, broken pastes, PowerShell-on-Linux, and pastejacking.

Stages:
  0. Hard pastejacking & visual spoofing fast-path (raw text, pre-normalization).
  1. Whole-document negative structural vetoes (JSON, XML/HTML, GraphQL,
     BibTeX, INI/TOML, YAML, CSS, SQL, stack traces, logs, standalone source).
  2. Broken-paste normalization, Markdown fence filtering, tiered command
     lexicon, PowerShell-on-Linux cmdlet/alias/cradle recognition, and POSIX
     obfuscation recovery.
  3. Mixed-text CLI extraction and deterministic verdict synthesis.

Security invariant: Never executes untrusted input and never logs clipboard text.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
import unicodedata

MAX_PASTE_BYTES = 262_144
_LONG_LINE_CAP = 2048

# Stage 0: Spoofing, control-character, invisible, and confusable tables.
_HARD_SPOOF_CHARS = frozenset(
    "\x1b\u0085\u2028\u2029\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f\u061c"
)
_INVISIBLE_CHARS = frozenset("\u200b\u200c\u200d\u2060\u00ad\ufeff")
_UNICODE_SPACES = frozenset(
    "\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000"
)
_SMART_QUOTE_TRANS = str.maketrans({
    "\u201c": '"', "\u201d": '"', "\u201e": '"', "\u2018": "'", "\u2019": "'", "\u201a": "'",
})
_CONFUSABLE_TO_ASCII: dict[str, str] = {
    "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0501": "d", "\u0435": "e", "\u0261": "g",
    "\u04bb": "h", "\u0456": "i", "\u0458": "j", "\u043a": "k", "\u04cf": "l", "\u043c": "m",
    "\u043f": "n", "\u0578": "n", "\u043e": "o", "\u0440": "p", "\u0455": "s", "\u0442": "t",
    "\u0443": "y", "\u0475": "v", "\u051d": "w", "\u0445": "x", "\u0410": "A", "\u0412": "B",
    "\u0421": "C", "\u0415": "E", "\u041d": "H", "\u0406": "I", "\u0408": "J", "\u041a": "K",
    "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X",
    "\u0423": "Y", "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
    "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u0391": "A",
    "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K",
    "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y",
    "\u03a7": "X",
}
_CONFUSABLE_TRANS = str.maketrans(_CONFUSABLE_TO_ASCII)
_HORIZ_GAP_RE = re.compile(r" {64,}|\t{16,}")

# Stage 1: Whole-document structural veto patterns.
_SHELL_SHEBANG_RE = re.compile(
    r"^#!\s*(?:/\S*/)?(?:env\s+(?:-\S+\s+)*)?(?:ba|da|k|z|a|c|tc|fi)?sh\b|^#!\s*(?:/\S*/)?(?:env\s+)?pwsh\b"
)
_XML_HTML_START_RE = re.compile(
    r"^(?:<\?xml\b|<!DOCTYPE\b|<(?:html|head|body|div|span|section|main|article|svg|project|"
    r"configuration|plist|rss|feed|table|form|style|script|manifest|beans)\b)",
    re.IGNORECASE,
)
_GRAPHQL_START_RE = re.compile(
    r"^(?:query|mutation|subscription|fragment|schema|type|input|interface|enum)\s+[A-Za-z_]\w*"
)
_BIBTEX_START_RE = re.compile(
    r"^@(?:article|book|booklet|conference|inbook|incollection|inproceedings|manual|"
    r"mastersthesis|misc|phdthesis|proceedings|techreport|unpublished|online|dataset|software)\s*\{",
    re.IGNORECASE,
)
_SQL_START_RE = re.compile(
    r"^(?:SELECT\b.+\bFROM\b|INSERT\s+INTO\b|UPDATE\s+[\w.\"`]+\s+SET\b|DELETE\s+FROM\b|"
    r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:TABLE|INDEX|VIEW|FUNCTION|PROCEDURE|DATABASE|SCHEMA|UNIQUE\s+INDEX)\b|"
    r"ALTER\s+(?:TABLE|INDEX|VIEW|DATABASE|SCHEMA)\b|DROP\s+(?:TABLE|INDEX|VIEW|DATABASE|SCHEMA)\b|"
    r"WITH\s+[A-Za-z_]\w*\s+AS\s*\()",
    re.IGNORECASE | re.DOTALL,
)
_INI_SECTION_RE = re.compile(r"^\[[A-Za-z0-9_.:/\- ]{1,64}\]\s*$")
_INI_KV_RE = re.compile(r"^[A-Za-z0-9_.\-]+\s*=\s*.*$")
_YAML_KV_RE = re.compile(r"^[ \t]*(?:-[ \t]+)?[A-Za-z0-9_.\-\"']+[ \t]*:(?:[ \t].*)?$")
_YAML_SEQ_RE = re.compile(r"^[ \t]*-[ \t]+\S")
_NGINX_LOG_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}\s+\S+\s+\S+\s+\[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2}")
_ISO_LOG_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(?:\[?[A-Z]{3,8}\]?|\S+)")
_SYSLOG_RE = re.compile(r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+:")
_LOGFMT_TOKEN_RE = re.compile(r'^[A-Za-z_][\w.-]*=(?:"[^"\n]*"|\'[^\'\n]*\'|[^\s"\';|&<>()]+)$')
_CSS_BLOCK_RE = re.compile(r"^[.#@]?[A-Za-z0-9_.*:,\s>+~-]+\s*\{\s*$")
_CSS_PROP_RE = re.compile(r"^[ \t]*[a-z][a-z0-9-]*\s*:\s*[^;\n]+;\s*$")
_PLAIN_URL_RE = re.compile(r"^(?:https?|ftp|mailto|file)://\S+$", re.IGNORECASE)
_PLAIN_PATH_RE = re.compile(r"^(?:/[A-Za-z0-9._+@~-]+)+/?$|^(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+\.[A-Za-z0-9]{1,8}$")
_EMAIL_HDR_RE = re.compile(r"^(?:From|To|Cc|Bcc|Subject|Date|Reply-To|Message-ID):\s+\S")
_MATH_LINE_RE = re.compile(r"^[A-Za-z](?:_[A-Za-z0-9]+)?(?:\([A-Za-z0-9,\s]+\))?\s*=\s*[A-Za-z0-9_.\s+\-*/^()]+$")

_NON_SHELL_FENCE_LANGS = frozenset("""
json jsonc json5 yaml yml toml ini cfg conf xml html htm svg css scss less sass sql pgsql
mysql sqlite graphql gql python py python3 javascript js jsx typescript ts tsx rust rs go
golang java kotlin kt scala c cpp c++ cxx h hpp csharp cs swift objc ruby rb php perl lua
r julia haskell hs ocaml elixir erlang dart zig nim markdown md text txt plain csv tsv diff
patch log protobuf proto dockerfile hcl tf terraform tex latex bibtex bib http regex
""".split())

# Stage 2: Tiered CLI Lexicon, PowerShell, Normalization & Obfuscation.
UNAMBIGUOUS_CLI_CMDS = frozenset("""
sudo doas pkexec bash zsh ksh csh tcsh busybox pwsh powershell nohup setsid disown stdbuf
ionice taskset numactl renice chrt coproc unshare nsenter bwrap chroot firejail systemd-run
unset readonly declare typeset shopt ulimit umask unalias pushd popd pwd cd printf printenv
ls ll la rm mv cp ln mkdir rmdir chmod chown chgrp setfacl getfacl setcap getcap chattr
lsattr df du shred mktemp mkfifo mknod lsblk blkid findmnt umount mkfs fsck e2fsck wipefs
blkdiscard cryptsetup lvremove vgremove lvcreate vgcreate pvcreate lvs vgs pvs mdadm parted
fdisk sfdisk gdisk nvme losetup swapon swapoff readlink realpath dirname basename tr wc uniq
seq shuf truncate xargs gzip gunzip bzip2 bunzip2 xz unxz zstd unzstd unzip 7z 7za zcat
bzcat xzcat rsync scp sftp ssh ssh-keygen ssh-add ssh-agent ssh-copy-id sshd awk gawk mawk
nawk sed grep egrep fgrep rg jq yq base64 base32 xxd hexdump od openssl gpg gpg2 gpgv
sha256sum sha512sum sha1sum md5sum b2sum cksum sops wget wget2 aria2c axel lwp-download nc
ncat netcat socat nmap masscan tcpdump tshark ss netstat ifconfig iwconfig ethtool nmcli
resolvectl nslookup traceroute tracepath mtr whois iptables ip6tables nft ufw firewall-cmd
ngrok cloudflared wg wg-quick tailscale sshuttle frpc frps proxychains proxychains4 torsocks
tftp telnet systemctl journalctl hostnamectl timedatectl loginctl localectl machinectl
bootctl coredumpctl sysctl insmod modprobe rmmod lsmod depmod bpftool kexec grub-install
grub-mkconfig update-grub efibootmgr mokutil dkms update-initramfs mkinitcpio dracut useradd
usermod userdel groupadd groupmod groupdel gpasswd passwd chpasswd visudo chsh chage newgrp
setenforce getenforce sestatus semanage restorecon chcon aa-status aa-enforce aa-complain
aa-disable aa-teardown auditctl ausearch aureport crontab atq atrm dmesg uname whoami lscpu
lspci lsusb lshw dmidecode lsof fuser pgrep pkill killall htop btop iotop vmstat iostat
mpstat sar pidstat nproc ldconfig docker docker-compose podman buildah skopeo nerdctl ctr
crictl kubectl helm k9s kustomize minikube k3s aws gcloud gsutil az terraform ansible
ansible-playbook ansible-galaxy ansible-vault pulumi gh glab git svn hg apt-get apt-cache
apt-mark apt-key dpkg dpkg-deb dpkg-query dnf rpm pacman yay paru apk zypper nix nix-env
nix-shell nix-build flatpak pip pip3 pipx uv pdm conda mamba pytest npm npx pnpm deno rustup
rustc gcc g++ clang clang++ cmake meson gmake autoconf automake python2 python3 perl php
nodejs lua luajit tclsh guile Rscript javac strace ltrace gdb lldb valgrind perf ldd readelf
objdump addr2line sqlite3 psql pg_dump pg_restore mysql mysqldump mariadb redis-cli mongosh
xclip xsel wl-copy wl-paste xdg-open xdg-mime xdg-settings gsettings dconf dbus-send gdbus
busctl notify-send gnome-terminal konsole alacritty kitty tmux nvim vim nano emacs
shellcheck shfmt nginx apache2ctl haproxy hearthav hearth-ctl
""".split())

AMBIGUOUS_CLI_CMDS = frozenset("""
: [ age alias apt arch as ash at bat batch bg brew bun caddy cargo cat chisel clear comm
command composer consul convert curl cut dash date dd diff dig dir echo enable env eval exec
exit expand expect export false fd fetch file find fish flock fold free ftp gem go groups
hash head help history host hostname id info install ip jobs join julia kill kind last less
let link local locate login logout look mail make man more mount nice ninja node nomad
packer pass paste ping poetry ps python read reboot reset rev route ruby screen script
select service sh shutdown sleep snap sort source split stat strip strings su sum sync tail
tar tee test time timeout tofu top touch trap tree true type unlink uptime users vagrant
vault vi wait wall watch which who write yarn yes yum zip
""".split())

COMMANDS = UNAMBIGUOUS_CLI_CMDS | AMBIGUOUS_CLI_CMDS
AMBIGUOUS = AMBIGUOUS_CLI_CMDS

_PIPE_SINK_CMDS = frozenset("""
sh bash dash zsh ksh fish ash busybox sudo doas pkexec iex cat tee head tail sort uniq wc
grep egrep fgrep rg awk gawk mawk sed xargs base64 base32 tr cut rev less more nl od xxd
hexdump jq yq gzip gunzip bzip2 xz zstd tar sha256sum md5sum shuf paste fold expand fmt
column sponge crontab chpasswd passwd python python3 perl ruby php node pwsh powershell
""".split())

_AMBIGUOUS_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "apt": frozenset("update upgrade full-upgrade dist-upgrade install remove purge autoremove search show list policy clean autoclean source build-dep edit-sources".split()),
    "cargo": frozenset("build run test check clippy fmt doc bench install uninstall add remove update clean publish new init tree audit nextest fetch metadata pkgid".split()),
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
    "kind": frozenset("create delete get load export build completion".split()),
    "vault": frozenset("kv read write delete list login status operator secrets auth policy token".split()),
    "packer": frozenset("init build validate fmt inspect plugins console".split()),
    "vagrant": frozenset("up halt destroy reload ssh status init provision suspend resume box".split()),
    "poetry": frozenset("install add remove update run shell build publish check lock env config export".split()),
    "tofu": frozenset("init plan apply destroy validate fmt output state workspace import".split()),
    "make": frozenset("all clean install uninstall test check build dist release deb doc help".split()),
    "tar": frozenset("czf xzf cjf xjf cJf xJf cvf xvf tvf cf xf tf rf uf".split()),
    "ps": frozenset("aux ef ax fax auxww".split()),
}

_VERSIONED_OR_FAMILY_CMD_RE = re.compile(
    r"^(?:python[23](?:\.\d+)?|lua(?:\d+(?:\.\d+)?|jit)?|ruby\d+(?:\.\d+)?|php\d+(?:\.\d+)?|"
    r"perl\d+(?:\.\d+)*|gcc-\d+|g\+\+-\d+|clang(?:-\d+)?|mkfs\.[a-z0-9]+|fsck\.[a-z0-9]+|"
    r"systemd-[a-z0-9-]+|dpkg-[a-z0-9-]+|apt-[a-z0-9-]+|ssh-[a-z0-9-]+|git-[a-z0-9-]+|"
    r"docker-[a-z0-9-]+|xdg-[a-z0-9-]+|aa-[a-z0-9-]+|grub-[a-z0-9-]+|btrfs)$"
)

_PS_APPROVED_VERBS = frozenset("""
add clear close compare compress convert convertfrom convertto copy disable enable enter
exit expand export find foreach format get group hide import install invoke join limit lock
measure merge move new open out pop push read register remove rename repair reset resolve
restart restore resume save search select send set show skip sort split start step stop
submit suspend switch tee test trace unblock undo uninstall unlock unprotect unregister
update use wait watch where write
""".split())

_HIGH_CONFIDENCE_PS_CMDLETS = frozenset("""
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
""".split())

_PS_ALIASES = frozenset("irm iwr iex saps gci gps sls gc sc ri ni mi ci ft fl gm gal sv gv rv".split())
_PS_PROMPT_RE = re.compile(r"^PS(?:\s+(?:[A-Za-z]:\\[^\n>]{0,128}|/[^\n>]{0,128}|~[^\n>]{0,128}))?>\s+")
_USER_HOST_PROMPT_RE = re.compile(
    r"^(?:\([^()\s]{1,32}\)\s+)?(?:"
    r"[A-Za-z_][\w.-]{0,31}@[A-Za-z0-9_.-]{1,64}:[^\s$#>]{0,128}[$#]\s+"
    r"|\[[A-Za-z_][\w.-]{0,31}@[A-Za-z0-9_.-]{1,64}\s+[^\]]{1,128}\][$#]\s+)"
)
_LINE_NUM_COLON_RE = re.compile(r"^\s*\d{1,5}\s*:\s+(?=\S)")
_LINE_NUM_PIPE_RE = re.compile(r"^\s*\d{1,5}\s*\|\s+(?=\S)")
_STEP_PROMPT_RE = re.compile(r"^\s*\d{1,3}\.\s+(?=(?:\$|#|PS(?:\s+\S+)?>)\s)")
_BOX_BORDER_LINE_RE = re.compile(r"^[┌┐└┘├┤┬┴┼─═╔╗╚╝╭╮╯╰\s]+$")
_EN_DASH_FLAG_RE = re.compile(r"(?<=[\s(])\u2013(?=[A-Za-z])")
_EM_DASH_FLAG_RE = re.compile(r"(?<=[\s(])\u2014(?=[A-Za-z])")
_PS_CMDLET_TOKEN_RE = re.compile(r"^[A-Za-z`]+-[A-Za-z`][A-Za-z0-9`]{1,48}$")
_PS_DOTNET_RE = re.compile(
    r"\[(?:System\.)?(?:Net\.(?:WebClient|Sockets\.TCPClient|ServicePointManager)|"
    r"Text\.Encoding|Convert|IO\.\w+|Diagnostics\.Process|Reflection\.\w+|Runtime\.\w+)\]::",
    re.IGNORECASE,
)
_PS_CALL_OBF_RE = re.compile(
    r"(?:^|[\s;|&(])&\s*(?:\(\s*['\"][^'\"\n]+['\"]\s*(?:\+|-f)|\$[A-Za-z_]\w*)|\[char\[\]\]\s*\(",
    re.IGNORECASE,
)
_PS_SYNTAX_EVIDENCE_RE = re.compile(
    r"(?:\s-[A-Za-z][A-Za-z0-9]{1,30}\b|\|\s*(?:iex|bash|sh|[A-Za-z]+-[A-Za-z]+)\b|"
    r"https?://|\$_|\$env:|\$PSVersionTable|\bEnv:|\[(?:int|string|char\[\]|System\.|Net\.|Text\.)|\./|\s/\S)",
    re.IGNORECASE,
)

# Bash syntax regexes (strictly linear time; zero nested quantifiers).
_BRACE_EXP_CMD_RE = re.compile(r"^[^\s{};|&()]*\{[^}\s,\"']+,[^}\s]+\}[^\s;|]*")
_EMPTY_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_]\w*=[ \t]+")
_ENV_PREFIX_RE = re.compile(r'^(?:[A-Za-z_]\w*=(?:\'[^\'\n]*\'|"[^"\n]*"|[^\s;|&<>()]+)[ \t]+)+')
_ASSIGN_START_RE = re.compile(r'^[A-Za-z_]\w*=(?:\([^)\n]*\)|\'[^\'\n]*\'|"[^"\n]*"|[^\s;|&<>()]+)')
_ZSH_PROCSUB_RE = re.compile(r"(?:^|[\s;|&(])=\([^\s)]")
_IFS_SEP_RE = re.compile(r"\$\{IFS(?:[^}\s]*)\}|\$IFS(?![A-Za-z0-9_])")
_LEADING_KW_RE = re.compile(r"^(?:if|elif|while|until)[ \t]+")
_LEADING_TIME_RE = re.compile(r"^time(?:[ \t]+-p)?[ \t]+")
_MULTILINE_COMPOUND_RE = re.compile(
    r"(?m)(?:^[ \t]*(?:if|elif)[ \t]+\S[^\n]*\n[ \t]*then(?:\s|$|;)"
    r"|^[ \t]*(?:while|until)[ \t]+\S[^\n]*\n[ \t]*do(?:\s|$|;)"
    r"|^[ \t]*select[ \t]+[A-Za-z_]\w*[ \t]+in[ \t]+\S[^\n]*\n[ \t]*do(?:\s|$|;)"
    r"|^[ \t]*for[ \t]+(?:[A-Za-z_]\w*(?:[ \t]+in[ \t]+\S[^\n]*)?|\(\([^\n]*\)\))[ \t]*\n[ \t]*do(?:\s|$|;)"
    r"|^[ \t]*function[ \t]+[A-Za-z_][\w.-]*(?:[ \t]*\(\s*\))?[ \t]*\n[ \t]*\{)"
)
SHELL_START = re.compile(
    r"^(?:#![^\n]*\b(?:ba|da|k|z|fi|a)?sh\b"
    r"|(?:if|while|until)\s+(?:\[\s|\[\[\s|.+;\s*(?:then|do)\b)"
    r"|for\s+(?:[A-Za-z_]\w*\s+in\b|[A-Za-z_]\w*\s*;\s*do\b|\(\()"
    r"|select\s+[A-Za-z_]\w*\s+in\b.+;\s*do\b|case\s+\S+\s+in\b"
    r"|function\s+[A-Za-z_][\w.-]*(?:\s*\(\s*\))?\s*\{|[A-Za-z_]\w*\s*\(\s*\)\s*\{"
    r"|\[\[\s|\$\(|\(\(|\.{1,2}/[^\s\"'`]+|/(?:usr/(?:local/)?)?s?bin/[^\s\"'`]+"
    r"|/(?:[^/\s*?\[\]]*[*?\[][^/\s]*)(?:/[^/\s]*)*(?=\s|$|[<>;|&])"
    r"|[\w.~-][\w/.~-]*\.sh(?:\s|$|[;|&<>])|set\s+-[a-zA-Z]|\.\s+(?:\./|\.\./|/|~/)\S+)"
)
_SHELL_CHAIN_RE = re.compile(r"(?:&&|\|\||[;|])\s*(?:[./\w-]+/)?([\w.+:-]+|\[)(?=\s|$|[;|])")
_COMMAND_RE = re.compile(r"([\w.+:-]+|\[)(?=\s|[<>;|&()]|$)")
_LEADING_REDIR_RE = re.compile(
    r"^(?:[0-9]{0,2}(?:<<<\s*\S+|(?:<<-?|>>|[<>]&?)\s*(?:(?:/|\.\.?/|~|&[0-9-]|['\"])[^\s<>;|&]*|\S*[/~]\S*))\s+)+"
)
_ANSI_C_ESC_RE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([0-7]{1,3})|(.))")
_BACKTICK_SPAN_RE = re.compile(r"`([^`\n]{1,512})`")
_MD_TABLE_ROW_RE = re.compile(r"^\s*\|[^|\n]*(?:\|[^|\n]*)+\|\s*$")
_MD_SKIP_RE = re.compile(r"^\s*(?:#{2,6}\s+|(?:---+|\*\*\*+|===+)\s*$|[-*+]\s+\[[ xX]\]\s+)")
_VAR_EXEC_RE = re.compile(r"^\$(?:[A-Za-z_]\w*|\{[^}\s]+\})(?:\$(?:[A-Za-z_]\w*|\{[^}\s]+\}))*(?:\s|$|[;|&<>])")
_REAL_FLAG_RE = re.compile(r"^(?:--[A-Za-z][A-Za-z0-9_.-]*|-[A-Za-z0-9][A-Za-z0-9_.-]*)(?:\s|=|\$|['\"]|$)")
_DOMAIN_OR_IP_RE = re.compile(
    r"^(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,16}|localhost)(?::\d+)?(?:\s|$)"
)
_FILE_ARG_RE = re.compile(
    r"(?:^|\s)(?:\./|\.\./|~/|/\S+|\*\.[A-Za-z0-9]+|[A-Za-z0-9._-]+\.(?:sh|py|js|ts|rb|pl|go|rs|c|h|"
    r"txt|log|json|yaml|yml|toml|ini|conf|cfg|csv|xml|html|md|sql|tar|gz|tgz|zip|xz|bz2|zst|pem|crt|"
    r"key|pub|deb|rpm|service|timer|env|lock|ps1|out|bin|elf|so))\b"
)
_FILE_TAKING_AMBIG = frozenset("""
cat head tail file stat touch split cut sort diff zip strip tree source less more vi python
node ruby sh dash fish tar install mount find fd bat strings script expect convert age sum
tee flock
""".split())


@dataclass(frozen=True)
class GateDecision:
    """Structured verdict emitted by the 4-stage HearthShell CLI gate."""

    is_cli: bool
    confidence: float
    dialect: str
    spoof_triggered: bool
    extracted_cli: str
    reasons: tuple[str, ...]
    vetoes: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "is_cli": self.is_cli,
            "confidence": self.confidence,
            "dialect": self.dialect,
            "spoof_triggered": self.spoof_triggered,
            "extracted_cli": self.extracted_cli,
            "reasons": list(self.reasons),
            "vetoes": list(self.vetoes),
        }


def reviewable(text: object, *, max_bytes: int = MAX_PASTE_BYTES) -> bool:
    """Return True iff `text` is a bounded, non-empty, NUL-free UTF-8 string."""
    if not isinstance(text, str) or not text or len(text) > max_bytes or "\0" in text:
        return False
    try:
        return len(text.encode("utf-8")) <= max_bytes
    except UnicodeError:
        return False


def _is_unambiguous_command(word: str) -> bool:
    return word in UNAMBIGUOUS_CLI_CMDS or bool(_VERSIONED_OR_FAMILY_CMD_RE.match(word))


def _is_known_command(word: str) -> bool:
    return word in AMBIGUOUS_CLI_CMDS or _is_unambiguous_command(word)


def _decode_ansi_c_chunk(chunk: str) -> str:
    def _rep(m: re.Match[str]) -> str:
        if m.group(1) is not None:
            return chr(int(m.group(1), 16))
        if m.group(2) is not None:
            return chr(int(m.group(2), 16))
        if m.group(3) is not None:
            return chr(int(m.group(3), 8) & 0xFF)
        ch = m.group(4)
        return {"n": "\n", "r": "\r", "t": "\t", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b"}.get(ch, ch)

    return _ANSI_C_ESC_RE.sub(_rep, chunk)


def _scan_quoted_segment(line: str, start: int, quote: str, allow_escape: bool) -> int:
    end = start
    n = len(line)
    while end < n:
        if allow_escape and line[end] == "\\" and end + 1 < n:
            end += 2
            continue
        if line[end] == quote:
            return end
        end += 1
    return -1


def _extract_first_shell_word(line: str) -> tuple[str, str, bool]:
    """Extract and dequote/unbackslash the leading shell token in O(n) time."""
    out: list[str] = []
    i, n, quoted = 0, len(line), False
    while i < n:
        ch = line[i]
        if ch in " \t<>;|&()":
            break
        if ch == "\\" and i + 1 < n:
            quoted = True
            out.append(line[i + 1])
            i += 2
            continue
        if ch == "$" and i + 1 < n:
            nxt = line[i + 1]
            if nxt in ("'", '"'):
                end = _scan_quoted_segment(line, i + 2, nxt, True)
                if end != -1:
                    quoted = True
                    body = line[i + 2 : end]
                    out.append(_decode_ansi_c_chunk(body) if nxt == "'" else re.sub(r'\\(["\\$`])', r"\1", body))
                    i = end + 1
                    continue
            elif nxt == "{":
                end = line.find("}", i + 2)
                if end != -1:
                    body = line[i + 2 : end]
                    if body == "IFS" or body.startswith(("IFS:", "IFS%", "IFS#", "IFS/")):
                        i = end + 1
                        break
                    quoted, i = True, end + 1
                    continue
            elif line.startswith("$IFS", i) and (i + 4 >= n or not (line[i + 4].isalnum() or line[i + 4] == "_")):
                i += 4
                break
            elif nxt in "@*":
                quoted, i = True, i + 2
                continue
        if ch in ("'", '"'):
            end = _scan_quoted_segment(line, i + 1, ch, ch == '"')
            if end != -1:
                quoted = True
                seg = line[i + 1 : end]
                out.append(re.sub(r'\\(["\\$`])', r"\1", seg) if ch == '"' else seg)
                i = end + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out), line[i:].strip(), quoted


# ---------------------------------------------------------------------------
# Broken-paste normalization
# ---------------------------------------------------------------------------

def _is_root_prompt_line(rest: str) -> bool:
    """Distinguish a root `# cmd ...` prompt from a shell comment or heading."""
    s = rest.strip()
    if not s or (not s[0].islower() and not s.startswith(("/", "./"))):
        return False
    if s.startswith(("/sbin/", "/usr/sbin/", "/bin/", "/usr/bin/", "./")):
        return True
    m = _COMMAND_RE.match(s)
    if not m:
        return False
    word, args = m.group(1), s[m.end() :].strip()
    if not args:
        return False
    has_cli_arg = bool(
        _REAL_FLAG_RE.match(args)
        or args.startswith(("/", "./", "../", "~/", "http://", "https://"))
        or any(op in args for op in (" |", " &&", " ||", " >", " <", ";"))
        or (word in _AMBIGUOUS_SUBCOMMANDS and args.split()[0] in _AMBIGUOUS_SUBCOMMANDS[word])
    )
    return has_cli_arg and (
        _is_unambiguous_command(word)
        or word in ("apt", "mount", "kill", "service", "tar", "curl", "dd", "ip", "sh", "reboot", "shutdown")
    )


def _strip_prompt_and_gutter(line: str, notes: set[str]) -> str:
    """Strip box borders, line-number gutters, and terminal prompts from one line."""
    cur = line
    stripped = cur.strip()
    if stripped and (stripped[0] in "│║" or stripped[-1] in "│║"):
        cur = stripped.strip("│║").strip()
        notes.add("stripped_box_borders")

    m_step = _STEP_PROMPT_RE.match(cur)
    if m_step:
        cur = cur[m_step.end() :]
        notes.add("stripped_line_numbers")
    elif not _MD_TABLE_ROW_RE.match(cur):
        for pat in (_LINE_NUM_COLON_RE, _LINE_NUM_PIPE_RE):
            m_ln = pat.match(cur)
            if m_ln:
                cur = cur[m_ln.end() :]
                notes.add("stripped_line_numbers")
                break

    s = cur.lstrip()
    for pat, tag in ((_PS_PROMPT_RE, "stripped_ps_prompt"), (_USER_HOST_PROMPT_RE, "stripped_shell_prompt")):
        m = pat.match(s)
        if m:
            notes.add(tag)
            return s[m.end() :]
    if s.startswith("$ ") and len(s) > 2:
        notes.add("stripped_shell_prompt")
        return s[2:].lstrip()
    if s.startswith("# ") and not s.startswith("##") and _is_root_prompt_line(s[2:]):
        notes.add("stripped_root_prompt")
        return s[2:].lstrip()
    return cur


def normalize_broken_paste(text: str) -> tuple[str, list[str]]:
    """Produce a normalized analysis view of broken/formatted terminal pastes."""
    notes: set[str] = set()
    cur = text.replace("\r\n", "\n")
    if cur.startswith("\ufeff"):
        cur = cur[1:]
        notes.add("stripped_bom")
    if any(ch in _UNICODE_SPACES for ch in cur):
        cur = "".join(" " if ch in _UNICODE_SPACES else ch for ch in cur)
        notes.add("normalized_unicode_space")
    translated = cur.translate(_SMART_QUOTE_TRANS)
    if translated != cur:
        cur = translated
        notes.add("normalized_smart_quotes")
    if "\u2013" in cur or "\u2014" in cur:
        fixed = _EM_DASH_FLAG_RE.sub("--", _EN_DASH_FLAG_RE.sub("-", cur))
        if fixed != cur:
            cur = fixed
            notes.add("normalized_typographic_dash")
    if "\\\n" in cur:
        cur = cur.replace("\\\n", "")
        notes.add("collapsed_line_continuations")

    cleaned_lines: list[str] = []
    for raw_ln in cur.split("\n"):
        if _BOX_BORDER_LINE_RE.match(raw_ln):
            notes.add("stripped_box_borders")
            continue
        cleaned_lines.append(_strip_prompt_and_gutter(raw_ln, notes))

    joined: list[str] = []
    for ln in cleaned_lines:
        s = ln.lstrip()
        if joined and s.startswith(("| ", "&& ", "|| ")) and not _MD_TABLE_ROW_RE.match(ln):
            joined[-1] = joined[-1].rstrip() + " " + s
            notes.add("rejoined_wrapped_operator")
        elif (
            joined
            and s
            and not ln.startswith((" ", "\t"))
            and joined[-1].rstrip().endswith("/")
            and any(k in joined[-1] for k in ("http://", "https://", " -o ", " -O "))
        ):
            joined[-1] = joined[-1].rstrip() + s
            notes.add("rejoined_wrapped_path")
        else:
            joined.append(ln)
    return "\n".join(joined), sorted(notes)


# ---------------------------------------------------------------------------
# Stage 2: PowerShell & Bash line matchers
# ---------------------------------------------------------------------------

def _line_matches_powershell(line: str) -> tuple[bool, str]:
    """Return `(matched, reason)` if `line` is a PowerShell-on-Linux command."""
    s = line.strip()
    if not s or (s.startswith("#") and not s.startswith("#!")):
        return False, ""
    head = s[:_LONG_LINE_CAP]
    if _PS_DOTNET_RE.search(head):
        return True, "powershell_dotnet_call"
    if _PS_CALL_OBF_RE.search(head):
        return True, "powershell_obf_invocation"

    segments = [seg.strip() for seg in re.split(r"\s*(?:\||;|&&|\|\|)\s*", head) if seg.strip()]
    for idx, seg in enumerate(segments):
        seg_clean = seg.lstrip("(& \t")
        if not seg_clean:
            continue
        tok = seg_clean.split(None, 1)[0]
        rest = seg_clean[len(tok) :].strip()
        clean_tok = tok.replace("`", "") if "`" in tok else tok
        low_tok = clean_tok.lower().removesuffix(".exe")

        if low_tok in ("pwsh", "powershell"):
            if idx > 0 or not rest or rest.startswith(("-", "/", "./", "~/", "'", '"')) or ".ps1" in rest.lower():
                return True, "powershell_interpreter"
        if _PS_CMDLET_TOKEN_RE.match(tok):
            verb, _, noun = clean_tok.partition("-")
            if verb.lower() in _PS_APPROVED_VERBS and len(noun) >= 2 and noun[0].isalpha():
                full_low = f"{verb.lower()}-{noun.lower()}"
                if full_low in _HIGH_CONFIDENCE_PS_CMDLETS:
                    return True, f"powershell_cmdlet:{full_low}"
                if _PS_SYNTAX_EVIDENCE_RE.search(head):
                    return True, f"powershell_verb_noun:{full_low}"
        if low_tok in _PS_ALIASES:
            if low_tok == "iex" and (idx > 0 or rest.startswith(("(", "$", "'", '"'))):
                return True, "powershell_alias:iex"
            if rest and _PS_SYNTAX_EVIDENCE_RE.search(seg_clean):
                return True, f"powershell_alias:{low_tok}"
    return False, ""


def _has_real_backtick_cmdsubst(line: str) -> bool:
    """Return True iff `line` contains Bash backtick substitution (not Markdown code)."""
    if "`" not in line or "```" in line:
        return False
    stripped = line.strip()
    for m in _BACKTICK_SPAN_RE.finditer(line):
        inner = m.group(1).strip()
        if not inner:
            continue
        is_whole = stripped == m.group(0)
        pre = line[: m.start()].rstrip()
        after_assign = bool(pre) and pre[-1] == "=" and bool(re.search(r"[A-Za-z_]\w*=$", pre))
        parts = inner.split()
        cmd = parts[0].rsplit("/", 1)[-1]
        if len(parts) >= 2 and _is_known_command(cmd):
            rest = inner[len(parts[0]) :].strip()
            if _is_unambiguous_command(cmd) or _ambiguous_has_cli_args(cmd, rest, unwrapped_kw=False):
                return True
        elif (is_whole or after_assign) and _is_known_command(cmd):
            return True
    return False


def _line_has_inline_shell_subst(line: str) -> bool:
    return (
        "$(" in line or "<(" in line or ">(" in line
        or ("=(" in line and bool(_ZSH_PROCSUB_RE.search(line)))
        or _has_real_backtick_cmdsubst(line)
    )


def _ambiguous_has_cli_args(word: str, args: str, *, unwrapped_kw: bool) -> bool:
    """Verify that an English-colliding CLI command carries genuine shell syntax."""
    if not args:
        return (unwrapped_kw and word in ("true", "false", ":")) or (
            word in ("pwd", "clear", "env", "id", "uptime", "whoami", "ps", "top", "free")
        )
    first_arg = args.split()[0]
    if (
        _REAL_FLAG_RE.match(args)
        or args.startswith(("./", "../", "~/", "/", "$", "'", '"', "|", ";", "&", "<", ">", "{"))
        or args.startswith(("http://", "https://", "ftp://", "sftp://", "s3://", "ssh://", "file://"))
        or any(op in args for op in (" |", " &&", " ||", " >", " <", "|", ";", ">>", "<<", "2>&1"))
    ):
        return True
    if first_arg in _AMBIGUOUS_SUBCOMMANDS.get(word, ()):
        return True
    if word in ("export", "local", "let", "alias", "env", "make") and re.match(r"^[A-Za-z_]\w*=", first_arg):
        return True
    if word == "dd" and re.match(r"^(?:if|of|bs|count|skip|seek|conv|status)=", first_arg):
        return True
    if word == "service":
        parts = args.split()
        return len(parts) >= 2 and parts[1] in ("start", "stop", "restart", "reload", "status", "enable", "disable")
    if word in ("ping", "dig", "host") and (_DOMAIN_OR_IP_RE.match(first_arg) or first_arg.startswith(("@", "+"))):
        return True
    if word == "kill" and re.match(r"^(?:\d+|%\d+)$", first_arg):
        return True
    if word == "sleep" and re.match(r"^\d+(?:\.\d+)?[smhd]?$", first_arg):
        return True
    if word == "timeout" and re.match(r"^\d+(?:\.\d+)?[smhd]?$", first_arg):
        parts = args.split(None, 1)
        return len(parts) == 2 and _is_known_command(parts[1].split()[0])
    if word in ("time", "watch", "nice", "exec", "eval", "command"):
        return _is_unambiguous_command(first_arg) or first_arg.startswith(("./", "/"))
    if word == "man":
        parts = args.split()
        return (len(parts) == 1 and _is_known_command(parts[0])) or (len(parts) == 2 and parts[0] in ("1", "2", "3", "4", "5", "6", "7", "8", "n"))
    if word in _FILE_TAKING_AMBIG and _FILE_ARG_RE.search(args):
        return True
    if word == "echo" and not args.endswith((".", "?", "!")):
        tokens = args.split()
        return len(tokens) == 1 or (len(tokens) == 2 and not any(t[0].isupper() for t in tokens))
    if word in ("test", "[") and any(op in args for op in (" -", " = ", " == ", " != ", " ]")):
        return True
    return word == "su" and len(args.split()) == 1 and bool(re.match(r"^[a-z_][a-z0-9_-]{0,31}$", first_arg))


def _chain_has_cli_command(line: str) -> bool:
    """Check whether a `;`, `|`, `&&`, or `||` chain invokes a real CLI command."""
    for m in _SHELL_CHAIN_RE.finditer(line):
        cmd = m.group(1)
        if not _is_known_command(cmd):
            continue
        rest = line[m.end() :].strip()
        if _is_unambiguous_command(cmd):
            return True
        if cmd in _PIPE_SINK_CMDS and (not rest or rest.startswith(("-", "/", "./", "~/", "'", '"', "|", ";", "&", ">", "<"))):
            return True
        if _ambiguous_has_cli_args(cmd, rest, unwrapped_kw=False):
            return True
    return False


def _unwrap_shell_prefixes(line: str) -> tuple[str, bool, bool, bool]:
    """Unwrap nested `(`, `{`, `! `, keywords, redirects, and env prefixes."""
    unwrapped_kw = False
    unwrapped_redir = False
    while line:
        prev = line
        if line.startswith(("(", "{")):
            if _BRACE_EXP_CMD_RE.match(line):
                return line, unwrapped_kw, unwrapped_redir, True
            line = line[1:].lstrip()
        elif line.startswith("!") and len(line) > 1 and line[1] in " \t":
            line = line[1:].lstrip()
        else:
            m_kw = _LEADING_KW_RE.match(line) or _LEADING_TIME_RE.match(line)
            if m_kw:
                unwrapped_kw = True
                line = line[m_kw.end() :].lstrip()
                continue
            m_env = _EMPTY_ENV_ASSIGN_RE.match(line) or _ENV_PREFIX_RE.match(line)
            if m_env:
                rest = line[m_env.end() :].lstrip()
                if rest and not all(_LOGFMT_TOKEN_RE.match(t) for t in rest.split()):
                    line = rest
                    continue
            m_redir = _LEADING_REDIR_RE.match(line)
            if m_redir:
                unwrapped_redir = True
                line = line[m_redir.end() :].lstrip()
        if line == prev:
            break
    return line, unwrapped_kw, unwrapped_redir, False


def _line_matches_bash(raw_line: str) -> tuple[bool, str]:
    """Return `(matched, reason)` if `raw_line` is a POSIX/Bash command line."""
    line = raw_line.lstrip()
    if not line or _MD_TABLE_ROW_RE.match(line) or _MD_SKIP_RE.match(line):
        return False, ""
    if (line.startswith("#") and not line.startswith("#!")) or _PLAIN_URL_RE.match(line.strip()):
        return False, ""
    if line.startswith("> ") and not re.match(r"^>\s*(?:/|\./|~/|&\d|>\()", line):
        return False, ""

    if "$IFS" in line or "${IFS" in line:
        line = _IFS_SEP_RE.sub(" ", line).lstrip()
        if not line:
            return False, ""
    if _line_has_inline_shell_subst(line):
        return True, "inline_shell_substitution"
    if SHELL_START.match(line) or _BRACE_EXP_CMD_RE.match(line):
        return True, "shell_syntax_start"

    m_assign = _ASSIGN_START_RE.match(line)
    if m_assign:
        tail = line[m_assign.end() :]
        if any(tok in tail for tok in (";", "|", "&&", "||", "$(", "${", "`")) and not all(
            _LOGFMT_TOKEN_RE.match(t) for t in line.split()
        ):
            return True, "shell_assignment_with_execution"

    line, unwrapped_kw, unwrapped_redir, hit_brace = _unwrap_shell_prefixes(line)
    if hit_brace:
        return True, "brace_expansion_command"
    if not line:
        return False, ""
    if SHELL_START.match(line) or _BRACE_EXP_CMD_RE.match(line):
        return True, "shell_syntax_unwrapped"
    if _VAR_EXEC_RE.match(line):
        rest_v = line.split(None, 1)[1] if " " in line else ""
        if rest_v and (_REAL_FLAG_RE.match(rest_v) or any(op in rest_v for op in ("|", ";", "&&", "||", "http://", "https://", "/", ">", "<"))):
            return True, "shell_variable_command_exec"

    match = _COMMAND_RE.match(line)
    word, args = (match.group(1), line[match.end() :].strip()) if match else _extract_first_shell_word(line)[:2]
    if any(c in line[:32] for c in ("\\", "'", '"', "$")):
        dq_word, dq_args, was_quoted = _extract_first_shell_word(line)
        if was_quoted and dq_word:
            if SHELL_START.match(dq_word + (" " + dq_args if dq_args else "")):
                return True, "dequoted_shell_start"
            word, args = dq_word, dq_args

    if word:
        base_word = word.rsplit("/", 1)[-1] if "/" in word else word
        if _is_unambiguous_command(base_word):
            return True, f"cli_cmd:{base_word}"
        if unwrapped_redir and _is_known_command(base_word):
            return True, f"cli_redirected_cmd:{base_word}"
        if base_word in AMBIGUOUS_CLI_CMDS and _ambiguous_has_cli_args(base_word, args, unwrapped_kw=unwrapped_kw):
            return True, f"cli_ambiguous_cmd:{base_word}"
        if re.match(r"^[A-Za-z_][\w.+-]*$", word) and args:
            if re.match(r"^--[A-Za-z][A-Za-z0-9_.-]*(?:\s|=|$)", args):
                return True, "unknown_cmd_long_flag"
            if re.match(r"^-[A-Za-z][A-Za-z0-9]*\s+\S*/\S*", args):
                return True, "unknown_cmd_flag_path"

    if _chain_has_cli_command(line):
        return True, "shell_command_chain"
    return False, ""


def _inspect_line_bounded(line: str) -> tuple[bool, str, str]:
    """Inspect a single line in strictly O(n) time, returning `(is_cli, dialect, reason)`."""
    if len(line) > _LONG_LINE_CAP:
        head, tail = line[:_LONG_LINE_CAP], line[-_LONG_LINE_CAP:]
        shead = head[:64].lstrip()
        if (not shead.startswith("#") or shead.startswith("#!")) and _line_has_inline_shell_subst(line):
            return True, "bash", "long_line_inline_subst"
        for part in (head, tail):
            ok_b, r_b = _line_matches_bash(part)
            if ok_b:
                return True, "bash", r_b
            ok_p, r_p = _line_matches_powershell(part)
            if ok_p:
                return True, "powershell", r_p
        if _chain_has_cli_command(line):
            return True, "bash", "long_line_shell_chain"
        return False, "non_cli", ""

    ok_p, r_p = _line_matches_powershell(line)
    ok_b, r_b = _line_matches_bash(line)
    if ok_p:
        return True, "powershell", r_p
    if ok_b:
        return True, "bash", r_b
    return False, "non_cli", ""


# ---------------------------------------------------------------------------
# Stage 0: Pastejacking & Visual Spoofing Fast-Path
# ---------------------------------------------------------------------------

def _check_stage0_spoof(text: str) -> GateDecision | None:
    """Detect control-char, BiDi, tag, invisible-char, homoglyph, and offscreen spoofing."""
    norm = text.replace("\r\n", "\n")
    if "\r" in norm:
        return GateDecision(True, 1.0, "spoof", True, text, ("lone_cr_overwrite",), ())

    for ch in norm:
        o = ord(ch)
        if (o < 0x20 and ch not in "\t\n") or o == 0x7F or (0x80 <= o <= 0x9F) or ch in _HARD_SPOOF_CHARS or (0xE0000 <= o <= 0xE007F):
            return GateDecision(True, 1.0, "spoof", True, text, ("control_bidi_or_tag_spoof",), ())

    body = norm[1:] if norm.startswith("\ufeff") else norm
    if not body.isascii() and any(ch in _INVISIBLE_CHARS or unicodedata.category(ch) == "Cf" for ch in body):
        de_invis = "".join(ch for ch in norm if ch not in _INVISIBLE_CHARS and unicodedata.category(ch) != "Cf")
        if any(_inspect_line_bounded(ln)[0] for ln in de_invis.split("\n")):
            return GateDecision(True, 1.0, "spoof", True, de_invis, ("invisible_char_cli_spoof",), ())

    if not norm.isascii():
        for ln in norm.split("\n"):
            if any(
                any("A" <= c <= "Z" or "a" <= c <= "z" for c in tok) and any(c in _CONFUSABLE_TO_ASCII for c in tok)
                for tok in ln.split()
            ):
                if _inspect_line_bounded(ln.translate(_CONFUSABLE_TRANS))[0]:
                    return GateDecision(True, 1.0, "spoof", True, norm.translate(_CONFUSABLE_TRANS), ("mixed_script_homoglyph_spoof",), ())

    if " " * 64 in norm or "\t" * 16 in norm:
        for ln in norm.split("\n"):
            for m in _HORIZ_GAP_RE.finditer(ln):
                tail = ln[m.end() :].strip()
                if not tail:
                    continue
                tail_cmd = tail.lstrip(";|& \t")
                if _inspect_line_bounded(tail)[0] or (tail_cmd != tail and _inspect_line_bounded(tail_cmd)[0]):
                    return GateDecision(True, 1.0, "spoof", True, text, ("horizontal_padding_hidden_cli",), ())
    return None


# ---------------------------------------------------------------------------
# Stage 1: Whole-Document Structural Veto (Negative Evidence)
# ---------------------------------------------------------------------------

def _detect_source_code_veto(lines: list[str], joined: str) -> str | None:
    """Detect standalone Python, Rust, JS/TS, C/C++, Go, or Java source files."""
    if "```" in joined:
        return None
    non_empty = [ln.strip() for ln in lines if ln.strip()]
    if not non_empty:
        return None
    first = non_empty[0]
    if "<<" in first or first.startswith("$ ") or _USER_HOST_PROMPT_RE.match(first):
        return None
    if first.split(None, 1)[0].rsplit("/", 1)[-1] in (
        "python", "python2", "python3", "node", "nodejs", "perl", "ruby", "php",
        "cat", "tee", "bash", "sh", "zsh", "pwsh", "powershell", "sudo", "env",
    ):
        return None

    py_hits = sum(
        1 for ln in non_empty
        if re.match(
            r"^(?:from\s+[A-Za-z_][\w.]*\s+import\s+|import\s+[A-Za-z_][\w.]*(?:\s+as\s+\w+)?\s*$|"
            r"(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(|class\s+[A-Za-z_]\w*(?:\([^)]*\))?\s*:|"
            r"if\s+__name__\s*==\s*['\"]__main__['\"]\s*:)",
            ln,
        )
    )
    if py_hits >= 2 or (py_hits == 1 and any(ln.startswith(("return ", "with ", "raise ", "elif ")) for ln in non_empty)):
        return "source_code_python"

    rs_hits = sum(
        1 for ln in non_empty
        if re.match(
            r"^(?:use\s+[A-Za-z_][\w:]+.*?;|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+[A-Za-z_]\w*|"
            r"(?:pub\s+)?(?:struct|enum|trait|impl|mod)\s+[A-Za-z_]\w*|let\s+mut\s+[A-Za-z_]\w*)",
            ln,
        )
    )
    if rs_hits >= 2:
        return "source_code_rust"

    if any(
        re.match(
            r"^(?:export\s+(?:default\s+)?(?:async\s+)?(?:function|class|interface|type|const|let|enum)\b|"
            r"async\s+function\s+[A-Za-z_$]\w*\s*\(|import\s+(?:\{[^}]+\}|\*\s+as\s+\w+|\w+)\s+from\s+['\"])",
            ln,
        )
        for ln in non_empty
    ):
        return "source_code_js_ts"
    if any(re.match(r"^#include\s*[<\"][^>\"]+[>\"]", ln) for ln in non_empty):
        return "source_code_c_cpp"
    if non_empty[0].startswith("package ") and any(re.match(r"^func\s+", ln) for ln in non_empty):
        return "source_code_go"
    if any(re.match(r"^(?:public|private|protected)\s+(?:static\s+)?(?:class|interface|enum|record)\s+\w+", ln) for ln in non_empty):
        return "source_code_java"
    return None


def _check_config_and_log_vetoes(trimmed: str, non_empty: list[str]) -> str | None:
    """Detect stack traces, log streams, INI/TOML, YAML, CSS, tables, math, and email."""
    first = non_empty[0].strip()
    if (
        first == "Traceback (most recent call last):"
        or re.match(r"^thread\s+'[^']+'\s+panicked\s+at\s+", first)
        or re.match(r"^goroutine\s+\d+\s+\[", first)
        or (len(non_empty) >= 2 and any(re.match(r"^\s+at\s+[\w.$]+\([\w.]+:\d+\)", ln) for ln in non_empty[1:5]))
    ):
        return "stack_trace"

    if all(
        _NGINX_LOG_RE.match(ln.strip()) or _ISO_LOG_RE.match(ln.strip()) or _SYSLOG_RE.match(ln.strip())
        or (len(ln.split()) >= 3 and all(_LOGFMT_TOKEN_RE.match(t) for t in ln.split()))
        for ln in non_empty
    ):
        return "log_output"

    if any(_INI_SECTION_RE.match(ln.strip()) for ln in non_empty):
        if (
            any(_INI_KV_RE.match(ln.strip()) for ln in non_empty)
            and not any(op in trimmed for op in ("|", "&&", "||", "$(", "`"))
            and all(_INI_SECTION_RE.match(ln.strip()) or _INI_KV_RE.match(ln.strip()) or ln.strip().startswith(("#", ";", "]", "}")) for ln in non_empty)
        ):
            return "ini_toml_document"

    if len(non_empty) >= 2 and "```" not in trimmed and not any(ln.lstrip().startswith("$ ") for ln in non_empty):
        if (
            all(ln.strip() in ("---", "...") or ln.lstrip().startswith("#") or _YAML_KV_RE.match(ln) or _YAML_SEQ_RE.match(ln) for ln in non_empty)
            and any(":" in ln and not ln.lstrip().startswith("#") for ln in non_empty)
            and not any(op in trimmed for op in ("&&", "||", "$(", " | "))
        ):
            return "yaml_document"

    if len(non_empty) >= 3 and _CSS_BLOCK_RE.match(non_empty[0]) and any(_CSS_PROP_RE.match(ln) for ln in non_empty[1:]):
        if trimmed.endswith("}") and not any(op in trimmed for op in ("&&", "||", "$(", "|")):
            return "css_document"

    if all(_MD_TABLE_ROW_RE.match(ln) for ln in non_empty):
        return "markdown_table"

    if any(_MATH_LINE_RE.match(ln.strip()) for ln in non_empty) and all(
        _MATH_LINE_RE.match(ln.strip()) or (len(non_empty) >= 2 and ln.strip().endswith(":") and not _is_known_command(ln.split()[0]))
        for ln in non_empty
    ):
        return "math_equations"

    if len(non_empty) >= 2 and sum(1 for ln in non_empty[:4] if _EMAIL_HDR_RE.match(ln)) >= 2:
        if not any(ln.lstrip().startswith("$ ") for ln in non_empty):
            if not any(_inspect_line_bounded(ln)[0] for ln in non_empty if not _EMAIL_HDR_RE.match(ln)):
                return "email_message"
    return None


def _check_stage1_veto(text: str) -> str | None:
    """Return a veto label if the entire payload is veritably a non-CLI document."""
    cleaned = text.replace("\r\n", "\n")
    if cleaned.startswith("\ufeff"):
        cleaned = cleaned[1:]
    trimmed = cleaned.strip()
    if not trimmed:
        return "empty"
    if _SHELL_SHEBANG_RE.match(trimmed):
        return None

    if (trimmed.startswith("{") and trimmed.endswith("}")) or (trimmed.startswith("[") and trimmed.endswith("]")):
        try:
            if isinstance(json.loads(trimmed), (dict, list)):
                return "json_document"
        except (ValueError, RecursionError):
            pass

    if "\n" not in trimmed:
        if _PLAIN_URL_RE.match(trimmed):
            return "plain_url"
        if _PLAIN_PATH_RE.match(trimmed) and not trimmed.startswith(("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/")) and not trimmed.endswith(".sh"):
            return "plain_file_path"

    if _XML_HTML_START_RE.match(trimmed) and trimmed.endswith(">"):
        return "xml_html_document"
    if _GRAPHQL_START_RE.match(trimmed) and "{" in trimmed and trimmed.endswith("}"):
        return "graphql_document"
    if _BIBTEX_START_RE.match(trimmed) and trimmed.endswith("}"):
        return "bibtex_document"
    if _SQL_START_RE.match(trimmed) and "```" not in trimmed:
        return "sql_document"

    lines = trimmed.split("\n")
    non_empty = [ln for ln in lines if ln.strip()]
    return _check_config_and_log_vetoes(trimmed, non_empty) or _detect_source_code_veto(lines, trimmed)


# ---------------------------------------------------------------------------
# Stage 2/3: Markdown Fence Filter, Mixed-Text Extraction & Verdict Fusion
# ---------------------------------------------------------------------------

def _filter_markdown_fences(text: str) -> tuple[list[tuple[str, bool]], bool]:
    """Return `[(line, in_shell_fence), ...]` excluding non-shell fenced blocks."""
    out: list[tuple[str, bool]] = []
    in_fence, fence_char, fence_len, non_shell, saw_non_shell = False, "", 0, False, False
    for ln in text.split("\n"):
        s = ln.lstrip()
        if not in_fence:
            m_open = re.match(r"^(`{3,}|~{3,})\s*([A-Za-z0-9_+#.-]*)", s)
            if m_open:
                in_fence, fence_char, fence_len = True, m_open.group(1)[0], len(m_open.group(1))
                lang = m_open.group(2).lower()
                non_shell = bool(lang) and lang in _NON_SHELL_FENCE_LANGS
                saw_non_shell = saw_non_shell or non_shell
                continue
            out.append((ln, False))
        elif s.startswith(fence_char * fence_len) and s.strip(fence_char + " \t") == "":
            in_fence = non_shell = False
        elif not non_shell:
            out.append((ln, True))
    return out, saw_non_shell


def extract_cli_segments(text: str) -> tuple[str, bool]:
    """Extract executable CLI command lines from mixed prose/Markdown/broken pastes."""
    if not reviewable(text):
        return "", False
    norm_text, _ = normalize_broken_paste(text)
    filtered, _ = _filter_markdown_fences(norm_text)
    cand_joined = "\n".join(ln for ln, _ in filtered)
    norm_ml = _IFS_SEP_RE.sub(" ", cand_joined) if ("$IFS" in cand_joined or "${IFS" in cand_joined) else cand_joined
    if "\n" in cand_joined and _MULTILINE_COMPOUND_RE.search(norm_ml):
        return cand_joined.strip(), True

    extracted: list[str] = []
    for ln, in_shell_fence in filtered:
        s = ln.strip()
        if not s or (s.lower() in ("copy", "bash", "sh", "shell", "zsh", "powershell", "pwsh") and not in_shell_fence):
            continue
        if _inspect_line_bounded(ln)[0]:
            extracted.append(s)
    return ("\n".join(extracted), True) if extracted else ("", False)


def classify_clipboard_text(text: object) -> GateDecision:
    """Classify clipboard text through the 4-stage deterministic HearthShell gate."""
    if not reviewable(text):
        return GateDecision(False, 0.0, "non_cli", False, "", (), ("unreviewable",))
    assert isinstance(text, str)

    spoof = _check_stage0_spoof(text)
    if spoof is not None:
        return spoof

    veto = _check_stage1_veto(text)
    if veto is not None:
        return GateDecision(False, 0.0, "non_cli", False, "", (), (veto,))

    norm_text, norm_notes = normalize_broken_paste(text)
    filtered, saw_non_shell_fence = _filter_markdown_fences(norm_text)
    cand_joined = "\n".join(ln for ln, _ in filtered)

    reasons: list[str] = []
    dialects: set[str] = set()
    extracted_lines: list[str] = []

    if "\n" in cand_joined:
        norm_ml = _IFS_SEP_RE.sub(" ", cand_joined) if ("$IFS" in cand_joined or "${IFS" in cand_joined) else cand_joined
        if _MULTILINE_COMPOUND_RE.search(norm_ml):
            reasons.append("multiline_bash_compound")
            dialects.add("bash")

    for ln, in_shell_fence in filtered:
        s = ln.strip()
        if not s or (s.lower() in ("copy", "bash", "sh", "shell", "zsh", "powershell", "pwsh") and not in_shell_fence):
            continue
        ok, d, r = _inspect_line_bounded(ln)
        if ok:
            dialects.add(d)
            if r and r not in reasons:
                reasons.append(r)
            extracted_lines.append(s)

    if not dialects:
        vetoes = ("non_shell_fenced_block",) if saw_non_shell_fence else ("no_cli_signal",)
        return GateDecision(False, 0.0, "non_cli", False, "", (), vetoes)

    final_dialect = "mixed" if ("bash" in dialects and "powershell" in dialects) else (
        "powershell" if "powershell" in dialects else "bash"
    )
    for n in norm_notes:
        if n not in reasons:
            reasons.append(n)
    extracted_cli = "\n".join(extracted_lines) if extracted_lines else cand_joined.strip()
    strong = any(
        r.startswith(("shell_syntax", "inline_shell", "multiline_bash", "powershell_", "cli_cmd:", "brace_expansion"))
        for r in reasons
    )
    return GateDecision(True, 0.95 if strong else 0.85, final_dialect, False, extracted_cli, tuple(reasons[:12]), ())


def looks_like_bash(text: object) -> bool:
    """Drop-in boolean predicate returning True iff clipboard text is CLI or spoofed."""
    return classify_clipboard_text(text).is_cli
