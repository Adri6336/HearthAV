# SPDX-License-Identifier: GPL-2.0-only
"""Linux privilege escalation, PAM, accounts, capabilities, MAC (AppArmor/SELinux), and security tools."""

from __future__ import annotations

from atlas_catalog.constants import (
    CatalogBuilder,
    DSL_NONE,
    F_DEST,
    F_DRY,
    F_EXEC,
    F_FORCE,
    F_PREAD,
    F_PRIV,
    F_PWRITE,
    F_REC,
    F_SUB,
    F_VAL,
    F_WEAK,
    R_ADMIN,
    R_CRED,
    R_CRYPTO,
    R_DEST,
    R_EXEC,
    R_KERN,
    R_NFETCH,
    R_NSEND,
    R_PERSIST,
    R_PRIV,
    R_RO,
    R_WR,
)


def _register_priv_auth_accounts(b: CatalogBuilder) -> None:
    """Register privilege wrappers, sudoers, account management, PAM, Kerberos, and LDAP tools."""
    b.add("sudo", "executes a command with administrator (root) privileges", "security", "run as administrator", R_PRIV | R_EXEC, 2, DSL_NONE, [
        ("-u", "runs the command as a different target user", F_VAL | F_PRIV, 2, 1, "user"),
        ("-g", "runs the command with a specific target group", F_VAL | F_PRIV, 2, 1, "group"),
        ("-i", "starts an interactive root login shell", F_PRIV, 2, 0, ""),
        ("-s", "runs a root shell", F_PRIV, 2, 0, ""),
        ("-E", "preserves your current environment variables into the root process", F_WEAK | F_PRIV, 2, 0, ""),
        ("-n", "fails immediately instead of prompting for a password", 0, 0, 0, ""),
        ("-l", "lists allowed sudo privileges for the current user (read-only)", 0, 0, 0, ""),
        ("-k", "invalidates cached sudo credentials", 0, 0, 0, ""),
        ("-v", "refreshes cached sudo timestamp", 0, 0, 0, ""),
    ])
    b.add("su", "switches user identity and starts a shell or command", "security", "switch user", R_PRIV | R_EXEC, 2, DSL_NONE, [
        ("-", "starts a full login shell for the target user", F_PRIV, 2, 0, ""),
        ("-l", "starts a login shell for the target user", F_PRIV, 2, 0, ""),
        ("-c", "runs a single command string as the target user", F_VAL | F_EXEC | F_PRIV, 2, 1, "command"),
        ("-s", "specifies the shell to invoke", F_VAL, 1, 1, "shell"),
    ])
    b.add("doas", "runs a command as administrator (OpenBSD doas)", "security", "run as administrator", R_PRIV | R_EXEC, 2, DSL_NONE, [
        ("-u", "executes command as specified target user", F_VAL | F_PRIV, 2, 1, "user"),
        ("-n", "fails non-interactively if a password is required", 0, 0, 0, ""),
        ("-C", "parses and checks a doas configuration file (read-only)", F_VAL, 0, 1, "config"),
    ])
    b.add("pkexec", "runs a command as another user via Polkit authorization", "security", "run via Polkit", R_PRIV | R_EXEC, 2, DSL_NONE, [
        ("--user", "executes command as specified user", F_VAL | F_PRIV, 2, 1, "user"),
        ("--disable-internal-agent", "disables fallback terminal authentication agent", 0, 0, 0, ""),
    ])
    b.add("visudo", "edits or validates /etc/sudoers administrator privilege rules", "security", "edit sudoers", R_PRIV | R_ADMIN, 3, DSL_NONE, [
        ("-c", "validates /etc/sudoers syntax without editing (read-only)", F_DRY, 0, 0, ""),
        ("--check", "validates /etc/sudoers syntax without editing (read-only)", F_DRY, 0, 0, ""),
        ("-f", "targets an alternate sudoers file path", F_VAL | F_PWRITE, 2, 1, "sudoers_file"),
        ("-q", "quiet mode on check success", 0, 0, 0, ""),
    ])
    b.add("passwd", "changes or manages a user account password", "security", "change password", R_PRIV | R_CRED, 3, DSL_NONE, [
        ("-l", "locks a user account password", F_PRIV, 2, 0, ""),
        ("-u", "unlocks a locked user account password", F_PRIV, 3, 0, ""),
        ("-d", "deletes an account password (allows passwordless login)", F_WEAK | F_PRIV, 4, 0, ""),
        ("-S", "displays account password status (read-only)", 0, 0, 0, ""),
        ("-e", "expires password to force immediate change", F_PRIV, 2, 0, ""),
    ])
    b.add("chpasswd", "batch-updates user passwords non-interactively from stdin", "security", "change passwords", R_PRIV | R_CRED, 4, DSL_NONE, [
        ("-e", "accepts pre-encrypted password hashes", F_PRIV, 4, 0, ""),
        ("-c", "selects password hashing algorithm", F_VAL, 0, 1, "method"),
    ])
    b.add("usermod", "modifies a user account's groups, shell, or home directory", "security", "modify user", R_PRIV | R_ADMIN, 3, DSL_NONE, [
        ("-a", "appends user to supplementary groups (use with -G)", 0, 1, 0, ""),
        ("-G", "sets supplementary groups for the user", F_VAL | F_PRIV, 3, 1, "groups"),
        ("-aG", "appends the user to specified supplementary groups", F_VAL | F_PRIV, 3, 1, "groups"),
        ("-s", "changes the user's login shell", F_VAL | F_PRIV, 2, 1, "shell"),
        ("-d", "changes the user's home directory", F_VAL, 2, 1, "home_dir"),
        ("-u", "changes the user's numeric UID (0 grants root)", F_VAL | F_PRIV, 4, 1, "uid"),
        ("-o", "allows non-unique duplicate UID (e.g. duplicate UID 0)", F_WEAK | F_PRIV, 4, 0, ""),
        ("-L", "locks the user account password", F_PRIV, 2, 0, ""),
        ("-U", "unlocks the user account password", F_PRIV, 2, 0, ""),
    ])
    b.add("useradd", "creates a new system user account", "security", "create user", R_PRIV | R_ADMIN, 3, DSL_NONE, [
        ("-m", "creates the user's home directory", 0, 1, 0, ""),
        ("-s", "sets the user's login shell", F_VAL, 1, 1, "shell"),
        ("-G", "adds the new user to supplementary groups", F_VAL | F_PRIV, 3, 1, "groups"),
        ("-u", "assigns a specific numeric UID", F_VAL | F_PRIV, 3, 1, "uid"),
        ("-o", "allows creating an account with a duplicate UID", F_WEAK | F_PRIV, 4, 0, ""),
        ("-r", "creates a system account", 0, 1, 0, ""),
    ])
    b.add("userdel", "deletes a system user account", "security", "delete user", R_PRIV | R_DEST, 3, DSL_NONE, [
        ("-r", "deletes the user's home directory and mail spool", F_DEST | F_REC, 3, 0, ""),
        ("-f", "forces deletion even if the user is logged in", F_FORCE | F_DEST, 3, 0, ""),
    ])
    b.add("gpasswd", "administers Linux group memberships and passwords", "security", "modify group", R_PRIV | R_ADMIN, 3, DSL_NONE, [
        ("-a", "adds a user to a group", F_VAL | F_PRIV, 3, 1, "user"),
        ("-d", "removes a user from a group", F_VAL, 2, 1, "user"),
        ("-M", "sets the complete list of group members", F_VAL | F_PRIV, 3, 1, "members"),
    ])
    b.add_simple([
        ("sudoedit", "edits privileged files safely using an unprivileged editor", "security", "edit privileged file", R_PRIV | R_WR, 2),
        ("sudoreplay", "replays recorded sudo I/O audit sessions", "security", "replay sudo log", R_RO | R_PRIV, 0),
        ("runuser", "runs a command with substitute user and group ID (root helper)", "security", "run as user", R_PRIV | R_EXEC, 2),
        ("pkcheck", "checks whether a process is authorized for a Polkit action", "security", "check Polkit", R_RO, 0),
        ("pkaction", "displays registered Polkit actions and policies", "security", "list Polkit actions", R_RO, 0),
        ("adduser", "creates a new system user account", "security", "create user", R_PRIV | R_ADMIN, 3),
        ("deluser", "deletes a system user account", "security", "delete user", R_PRIV | R_DEST, 3),
        ("groupadd", "creates a new system group", "security", "create group", R_PRIV | R_ADMIN, 2),
        ("addgroup", "creates a new system group", "security", "create group", R_PRIV | R_ADMIN, 2),
        ("groupmod", "modifies a system group definition", "security", "modify group", R_PRIV | R_ADMIN, 2),
        ("groupdel", "deletes a system group", "security", "delete group", R_PRIV | R_DEST, 2),
        ("delgroup", "deletes a system group", "security", "delete group", R_PRIV | R_DEST, 2),
        ("groupmems", "administers members of a user's primary group", "security", "modify group", R_PRIV | R_ADMIN, 2),
        ("newgrp", "switches current effective group ID in a new shell", "security", "switch group", R_PRIV, 1),
        ("sg", "executes a command under a different group ID", "security", "run with group", R_PRIV | R_EXEC, 2),
        ("chgpasswd", "batch-updates group passwords from stdin", "security", "change group passwords", R_PRIV | R_CRED, 3),
        ("chage", "views or changes user password expiration policy", "security", "manage password expiry", R_ADMIN, 1),
        ("chsh", "changes a user's default login shell", "security", "change login shell", R_ADMIN, 2),
        ("chfn", "changes user GECOS full-name and contact fields", "security", "change user info", R_WR, 1),
        ("vipw", "safely edits /etc/passwd or /etc/shadow with file locking", "security", "edit passwd", R_PRIV | R_ADMIN, 3),
        ("vigr", "safely edits /etc/group or /etc/gshadow with file locking", "security", "edit group", R_PRIV | R_ADMIN, 3),
        ("pwck", "verifies integrity of /etc/passwd and /etc/shadow", "security", "verify passwd", R_RO | R_PRIV, 0),
        ("grpck", "verifies integrity of /etc/group and /etc/gshadow", "security", "verify group", R_RO | R_PRIV, 0),
        ("pwconv", "creates or updates /etc/shadow from /etc/passwd", "security", "sync shadow", R_PRIV | R_ADMIN, 3),
        ("pwunconv", "merges /etc/shadow hashes back into /etc/passwd", "security", "unshadow passwd", R_PRIV | R_ADMIN, 3),
        ("grpconv", "creates or updates /etc/gshadow from /etc/group", "security", "sync gshadow", R_PRIV | R_ADMIN, 2),
        ("newusers", "batch-creates or updates multiple user accounts from a file", "security", "batch create users", R_PRIV | R_ADMIN, 4),
        ("faillock", "displays or resets PAM failed login attempt locks", "security", "manage faillock", R_ADMIN, 1),
        ("pam-auth-update", "configures system PAM authentication modules (Debian/Ubuntu)", "security", "configure PAM", R_PRIV | R_ADMIN, 3),
        ("authselect", "selects system PAM and NSS authentication profiles (RHEL/Fedora)", "security", "configure PAM", R_PRIV | R_ADMIN, 3),
        ("pamtester", "tests PAM authentication service stacks", "security", "test PAM", R_RO, 0),
        ("last", "displays recent user login history", "system", "show login history", R_RO, 0),
        ("lastb", "displays failed login attempt history", "security", "show failed logins", R_RO | R_PRIV, 0),
        ("lastlog", "reports most recent login timestamp for all accounts", "security", "inspect logins", R_RO, 0),
        ("utmpdump", "dumps binary utmp/wtmp/btmp login records", "security", "dump login logs", R_RO, 0),
        ("faillog", "displays or configures login failure limits", "security", "inspect faillog", R_RO, 0),
        ("lastcomm", "displays previously executed commands from process accounting", "security", "inspect accounting", R_RO, 0),
        ("accton", "enables or disables kernel BSD process accounting", "security", "toggle accounting", R_PRIV | R_ADMIN, 3),
        ("kinit", "obtains and caches a Kerberos ticket-granting ticket (TGT)", "security", "get Kerberos ticket", R_CRED | R_NFETCH, 1),
        ("klist", "lists cached Kerberos principals and tickets", "security", "list Kerberos tickets", R_RO, 0),
        ("kdestroy", "destroys active Kerberos credential cache", "security", "clear Kerberos cache", R_CRED, 1),
        ("kpasswd", "changes a Kerberos principal password", "security", "change Kerberos password", R_CRED, 2),
        ("kadmin", "administers Kerberos KDC principals and policies", "security", "manage Kerberos", R_PRIV | R_CRED, 3),
        ("ktutil", "reads and manages Kerberos keytab credential files", "security", "manage keytab", R_CRED, 2),
        ("kvno", "acquires a Kerberos service ticket for a principal", "security", "query Kerberos", R_CRED, 1),
        ("sssctl", "inspects and controls SSSD authentication daemon", "security", "manage SSSD", R_ADMIN, 1),
        ("sss_cache", "invalidates SSSD cached user/group entries", "security", "flush SSSD cache", R_ADMIN, 1),
        ("realm", "joins or leaves Active Directory / FreeIPA authentication realms", "security", "manage realm", R_PRIV | R_ADMIN, 2),
        ("adcli", "performs Active Directory domain join and keytab tasks", "security", "manage AD join", R_PRIV | R_CRED, 2),
        ("wbinfo", "queries Winbind Active Directory daemon information", "security", "query Winbind", R_RO, 0),
        ("ldapsearch", "queries directory entries from an LDAP server", "network", "query LDAP", R_RO | R_NFETCH, 0),
        ("ldapmodify", "modifies entries in an LDAP directory", "network", "modify LDAP", R_NSEND | R_ADMIN, 2),
        ("ldapadd", "adds new entries to an LDAP directory", "network", "add LDAP entry", R_NSEND | R_ADMIN, 2),
        ("ldapdelete", "deletes entries from an LDAP directory", "network", "delete LDAP entry", R_NSEND | R_DEST, 3),
        ("ldappasswd", "changes an LDAP account password", "security", "change LDAP password", R_CRED | R_NSEND, 2),
        ("ldapwhoami", "verifies LDAP authentication identity", "network", "check LDAP identity", R_RO, 0),
        ("slapcat", "exports an OpenLDAP database to LDIF text", "security", "dump LDAP db", R_CRED | R_PRIV, 2),
        ("getent", "queries NSS system databases (passwd, group, hosts, services)", "system", "query NSS database", R_RO, 0),
        ("nscd", "runs or invalidates the Name Service Cache Daemon", "system", "manage nscd", R_ADMIN, 1),
    ])


def _register_caps_acls_mac_sandbox(b: CatalogBuilder) -> None:
    """Register capabilities, ACLs, extended attributes, AppArmor, SELinux, auditd, and sandboxes."""
    b.add("setcap", "assigns Linux kernel capabilities to an executable binary", "security", "grant capability", R_PRIV | R_ADMIN, 3, DSL_NONE, [
        ("-r", "removes all capabilities from a file", F_DEST, 2, 0, ""),
        ("-v", "verifies file capabilities match specification (read-only)", 0, 0, 0, ""),
        ("-q", "quiet mode", 0, 0, 0, ""),
    ])
    b.add("chattr", "modifies extended Linux filesystem attributes (such as immutable +i)", "security", "change attributes", R_WR | R_ADMIN, 2, DSL_NONE, [
        ("-R", "changes attributes recursively across directories", F_REC, 2, 0, ""),
        ("+i", "sets immutable bit preventing modification or deletion", F_PRIV, 3, 0, ""),
        ("-i", "clears immutable bit allowing modification or deletion", F_PRIV, 2, 0, ""),
        ("+a", "sets append-only attribute on a file", F_PRIV, 2, 0, ""),
        ("-a", "clears append-only attribute (enables log tampering)", F_WEAK, 3, 0, ""),
    ])
    b.add("setfacl", "modifies filesystem Access Control Lists (ACLs)", "security", "modify ACL", R_WR | R_PRIV, 2, DSL_NONE, [
        ("-m", "modifies file ACL permissions", F_VAL | F_PRIV, 2, 1, "acl_spec"),
        ("-x", "removes specified ACL entries", F_VAL, 1, 1, "acl_spec"),
        ("-b", "removes all extended ACL entries", F_DEST, 2, 0, ""),
        ("-R", "applies ACL changes recursively", F_REC, 2, 0, ""),
    ])
    b.add("setenforce", "switches SELinux enforcement mode (0 disables enforcement)", "security", "change SELinux mode", R_PRIV | R_ADMIN, 3, DSL_NONE, [
        ("0", "switches SELinux to Permissive mode (disables blocking)", F_SUB | F_WEAK, 3, 0, ""),
        ("Permissive", "switches SELinux to Permissive mode (disables blocking)", F_SUB | F_WEAK, 3, 0, ""),
        ("1", "switches SELinux to Enforcing mode", F_SUB, 2, 0, ""),
        ("Enforcing", "switches SELinux to Enforcing mode", F_SUB, 2, 0, ""),
    ])
    b.add("auditctl", "controls the Linux kernel audit daemon rules", "security", "configure auditd", R_PRIV | R_ADMIN, 3, DSL_NONE, [
        ("-l", "lists active kernel audit rules (read-only)", 0, 0, 0, ""),
        ("-s", "displays current audit subsystem status (read-only)", 0, 0, 0, ""),
        ("-D", "deletes and flushes all active Linux audit rules", F_DEST | F_WEAK, 3, 0, ""),
        ("-e", "enables (1), disables (0), or locks (2) auditing", F_VAL | F_WEAK, 3, 1, "state"),
        ("-w", "adds a filesystem watch audit rule", F_VAL, 1, 1, "path"),
        ("-a", "appends a syscall audit rule", F_VAL, 1, 1, "rule"),
    ])
    b.add("apparmor_parser", "loads, replaces, or unloads AppArmor kernel confinement profiles", "security", "manage AppArmor", R_PRIV | R_ADMIN, 3, DSL_NONE, [
        ("-r", "replaces an already-loaded AppArmor profile", F_PRIV, 2, 0, ""),
        ("-R", "removes/unloads an AppArmor profile from the kernel", F_DEST | F_WEAK, 3, 0, ""),
        ("-C", "loads profile in complain (non-enforcing) mode", F_WEAK, 2, 0, ""),
    ])
    b.add("bwrap", "runs a command inside an unprivileged Bubblewrap sandbox", "security", "sandbox", R_EXEC, 1, DSL_NONE, [
        ("--ro-bind", "bind-mounts a host path read-only inside the sandbox", F_VAL, 0, 2, "bind_paths"),
        ("--bind", "bind-mounts a host path read-write inside the sandbox", F_VAL, 1, 2, "bind_paths"),
        ("--dev", "mounts a minimal /dev inside the sandbox", F_VAL, 0, 1, "dest"),
        ("--proc", "mounts a private /proc inside the sandbox", F_VAL, 0, 1, "dest"),
        ("--unshare-all", "unshares all supported Linux namespaces", 0, 0, 0, ""),
        ("--unshare-net", "isolates network namespace inside the sandbox", 0, 0, 0, ""),
        ("--uid", "maps a custom UID inside the user namespace", F_VAL | F_PRIV, 2, 1, "uid"),
    ])
    b.add("unshare", "runs a command in newly isolated Linux namespaces", "security", "isolate namespaces", R_EXEC | R_KERN, 2, DSL_NONE, [
        ("-r", "maps current user to UID 0 (root) inside a new user namespace", F_PRIV, 3, 0, ""),
        ("--map-root-user", "maps current user to UID 0 inside a new user namespace", F_PRIV, 3, 0, ""),
        ("-U", "creates a new user namespace", F_PRIV, 2, 0, ""),
        ("--user", "creates a new user namespace", F_PRIV, 2, 0, ""),
        ("-m", "creates a new mount namespace", 0, 1, 0, ""),
        ("-n", "creates a new network namespace", 0, 1, 0, ""),
        ("-p", "creates a new PID namespace", 0, 1, 0, ""),
        ("-f", "forks the specified program as a child", 0, 0, 0, ""),
    ])
    b.add("nsenter", "runs a command inside another process's Linux namespaces", "security", "enter namespaces", R_EXEC | R_PRIV | R_KERN, 3, DSL_NONE, [
        ("-t", "targets the PID whose namespaces to join (1 = host init)", F_VAL | F_PRIV, 3, 1, "pid"),
        ("--target", "targets the PID whose namespaces to join", F_VAL | F_PRIV, 3, 1, "pid"),
        ("-a", "enters all namespaces of the target process", F_PRIV, 4, 0, ""),
        ("-m", "enters the target mount namespace", F_PRIV, 3, 0, ""),
        ("-u", "enters the target UTS namespace", 0, 1, 0, ""),
        ("-i", "enters the target IPC namespace", 0, 1, 0, ""),
        ("-n", "enters the target network namespace", F_PRIV, 2, 0, ""),
        ("-p", "enters the target PID namespace", F_PRIV, 3, 0, ""),
    ])
    b.add("chroot", "runs a command with a different root filesystem directory", "security", "change root", R_EXEC | R_PRIV | R_ADMIN, 3, DSL_NONE, [
        ("--userspec", "specifies user and group ID inside chroot", F_VAL, 1, 1, "user_group"),
    ])
    b.add("semanage", "manages persistent SELinux policy modules, ports, and file contexts", "security", "manage SELinux", R_PRIV | R_ADMIN, 2, DSL_NONE, [
        ("fcontext", "manages persistent SELinux file context mappings", F_SUB, 2, 0, ""),
        ("port", "manages SELinux network port type definitions", F_SUB, 2, 0, ""),
        ("boolean", "manages persistent SELinux policy booleans", F_SUB, 2, 0, ""),
        ("permissive", "adds or deletes SELinux permissive domains", F_SUB | F_WEAK, 3, 0, ""),
        ("login", "maps Linux users to SELinux user identities", F_SUB | F_PRIV, 2, 0, ""),
    ])
    b.add_simple([
        ("getcap", "displays Linux kernel capabilities set on files", "security", "inspect capabilities", R_RO, 0),
        ("getpcaps", "displays Linux kernel capabilities of running processes", "security", "inspect process caps", R_RO, 0),
        ("capsh", "inspects or launches shells with customized Linux capabilities", "security", "manage capabilities", R_EXEC | R_PRIV, 2),
        ("setpriv", "runs a program with modified Linux privilege and NoNewPrivs settings", "security", "set privileges", R_EXEC | R_PRIV, 2),
        ("prlimit", "gets or sets process resource limits", "process", "manage rlimits", R_ADMIN, 1),
        ("getfacl", "displays filesystem Access Control Lists (ACLs)", "filesystem", "inspect ACL", R_RO, 0),
        ("lsattr", "lists extended Linux filesystem attributes", "filesystem", "list attributes", R_RO, 0),
        ("getfattr", "reads extended filesystem attributes (xattrs)", "filesystem", "read xattrs", R_RO, 0),
        ("setfattr", "sets or removes extended filesystem attributes (xattrs)", "filesystem", "write xattrs", R_WR, 1),
        ("quota", "displays user disk usage and filesystem quotas", "filesystem", "check quota", R_RO, 0),
        ("edquota", "edits user or group disk quotas", "filesystem", "edit quota", R_ADMIN, 1),
        ("repquota", "summarizes disk quotas for a filesystem", "filesystem", "report quotas", R_RO, 0),
        ("setquota", "sets filesystem disk quotas from the command line", "filesystem", "set quota", R_ADMIN, 1),
        ("firejail", "runs applications inside a SUID seccomp/namespace sandbox", "security", "sandbox", R_EXEC, 1),
        ("firecfg", "manages desktop symlink integrations for Firejail", "security", "configure Firejail", R_ADMIN, 1),
        ("firemon", "monitors active Firejail sandboxes", "security", "monitor Firejail", R_RO, 0),
        ("nsjail", "isolates processes with namespaces, cgroups, and seccomp-bpf", "security", "sandbox", R_EXEC, 1),
        ("pivot_root", "swaps the current Linux root filesystem mount", "kernel", "pivot root", R_KERN | R_PRIV, 4),
        ("fakeroot", "runs a command in a simulated root environment for packaging", "build", "simulate root", R_EXEC, 0),
        ("fakechroot", "simulates a chroot environment without root privileges", "build", "simulate chroot", R_EXEC, 0),
        ("proot", "provides user-space chroot and bind-mount emulation via ptrace", "security", "emulate chroot", R_EXEC, 1),
        ("schroot", "runs commands inside managed Debian chroot environments", "build", "run schroot", R_EXEC, 1),
        ("apparmor_status", "displays loaded AppArmor confinement profiles", "security", "check AppArmor", R_RO, 0),
        ("aa-status", "displays loaded AppArmor confinement profiles", "security", "check AppArmor", R_RO, 0),
        ("aa-enabled", "checks whether AppArmor is active in the kernel", "security", "check AppArmor", R_RO, 0),
        ("aa-unconfined", "lists network-listening processes lacking AppArmor profiles", "security", "audit AppArmor", R_RO, 0),
        ("aa-enforce", "sets AppArmor profiles to strict enforcing mode", "security", "enforce AppArmor", R_PRIV | R_ADMIN, 2),
        ("aa-complain", "switches AppArmor profiles to non-blocking complain mode", "security", "weaken AppArmor", R_PRIV | R_ADMIN, 3),
        ("aa-disable", "disables an AppArmor security profile", "security", "disable AppArmor", R_PRIV | R_ADMIN, 3),
        ("aa-teardown", "unloads all AppArmor security profiles", "security", "disable AppArmor", R_PRIV | R_ADMIN, 4),
        ("aa-logprof", "interactively updates AppArmor profiles from audit logs", "security", "update AppArmor", R_PRIV | R_ADMIN, 2),
        ("aa-genprof", "generates a new AppArmor profile interactively", "security", "create AppArmor", R_PRIV | R_ADMIN, 2),
        ("aa-audit", "enables audit logging for an AppArmor profile", "security", "audit AppArmor", R_PRIV | R_ADMIN, 2),
        ("aa-exec", "confines a program under a specified AppArmor profile", "security", "confine process", R_EXEC, 1),
        ("getenforce", "prints current SELinux enforcement mode", "security", "check SELinux", R_RO, 0),
        ("sestatus", "displays current SELinux status", "security", "check SELinux", R_RO, 0),
        ("getsebool", "queries current values of SELinux policy booleans", "security", "check SELinux bools", R_RO, 0),
        ("setsebool", "toggles SELinux policy booleans at runtime or persistently", "security", "set SELinux bool", R_PRIV | R_ADMIN, 2),
        ("restorecon", "restores default SELinux security contexts on files", "security", "restore SELinux labels", R_ADMIN, 1),
        ("fixfiles", "relabels filesystem SELinux security contexts", "security", "relabel SELinux", R_PRIV | R_ADMIN, 2),
        ("chcon", "changes SELinux security context labels on files", "security", "change SELinux label", R_ADMIN, 2),
        ("matchpathcon", "queries default SELinux context for a file path", "security", "query SELinux label", R_RO, 0),
        ("runcon", "runs a command in a specified SELinux security context", "security", "run in SELinux context", R_EXEC | R_PRIV, 2),
        ("semodule", "installs, lists, or removes SELinux policy modules", "security", "manage SELinux modules", R_PRIV | R_ADMIN, 3),
        ("seinfo", "inspects components of an SELinux policy", "security", "inspect SELinux", R_RO, 0),
        ("sesearch", "queries allow and transition rules in an SELinux policy", "security", "search SELinux", R_RO, 0),
        ("audit2allow", "generates SELinux allow rules from audit denial logs", "security", "generate SELinux rule", R_RO, 0),
        ("audit2why", "explains why SELinux denied audited actions", "security", "explain SELinux denial", R_RO, 0),
        ("sealert", "analyzes SELinux denial alerts and remediation advice", "security", "analyze SELinux", R_RO, 0),
        ("ausearch", "queries Linux kernel auditd event logs", "security", "search audit logs", R_RO | R_PRIV, 0),
        ("aureport", "generates summary reports from Linux auditd logs", "security", "report audit logs", R_RO | R_PRIV, 0),
        ("augenrules", "merges and loads persistent auditd rules files", "security", "reload audit rules", R_PRIV | R_ADMIN, 2),
        ("autrace", "traces a process with Linux kernel auditd", "security", "trace with auditd", R_PRIV | R_EXEC, 2),
        ("evmctl", "signs and verifies Linux IMA/EVM file integrity metadata", "security", "manage IMA/EVM", R_CRYPTO | R_PRIV, 2),
    ])


def _register_av_edr_and_audit_tools(b: CatalogBuilder) -> None:
    """Register HearthAV, antivirus, integrity monitors, EDR, IDS, and compliance scanners."""
    b.add("hearthav", "runs HearthAV local security scanner and audit commands", "security", "run HearthAV", R_RO, 0, DSL_NONE, [
        ("scan", "scans files or directories for threats", F_SUB, 0, 0, ""),
        ("status", "displays HearthAV protection status (read-only)", F_SUB, 0, 0, ""),
        ("inspect-cmd", "statically inspects a shell command in HearthShell sandbox", F_SUB, 0, 0, ""),
        ("immune", "manages HearthImmune persistence verification and healing", F_SUB, 1, 0, ""),
        ("audit", "queries the HearthAV audit ledger (read-only)", F_SUB, 0, 0, ""),
    ])
    b.add("hearth-ctl", "manages HearthAV unified core firewall and defense policy", "security", "configure HearthAV", R_ADMIN, 1, DSL_NONE, [
        ("status", "shows HearthAV core status (read-only)", F_SUB, 0, 0, ""),
        ("wall", "controls HearthWall eBPF firewall rules", F_SUB, 2, 0, ""),
        ("gate", "controls HearthGate kernel execution policies", F_SUB, 2, 0, ""),
        ("feed", "manages signed threat intelligence feeds", F_SUB, 1, 0, ""),
    ])
    b.add("fail2ban-client", "controls Fail2Ban intrusion prevention jails and IP bans", "security", "manage Fail2Ban", R_ADMIN, 1, DSL_NONE, [
        ("status", "shows active Fail2Ban jails and banned counts (read-only)", F_SUB, 0, 0, ""),
        ("reload", "reloads Fail2Ban configuration", F_SUB, 1, 0, ""),
        ("stop", "stops the Fail2Ban intrusion prevention daemon", F_SUB | F_WEAK, 3, 0, ""),
        ("unban", "removes an IP ban from Fail2Ban", F_SUB, 1, 0, ""),
    ])
    b.add_simple([
        ("hearthd", "runs the HearthAV privileged Rust/eBPF defense daemon", "security", "run HearthAV daemon", R_PRIV | R_KERN, 2),
        ("hearth-recovery", "runs HearthAV system recovery helper", "security", "run recovery", R_PRIV | R_ADMIN, 2),
        ("hearthboot-guardian", "runs HearthAV offline boot and TPM cross-view verifier", "security", "verify boot integrity", R_PRIV | R_CRYPTO, 2),
        ("clamscan", "scans files and directories for malware using ClamAV", "security", "scan with ClamAV", R_RO, 0),
        ("clamdscan", "scans files via the running ClamAV daemon", "security", "scan with ClamAV", R_RO, 0),
        ("clamonacc", "runs ClamAV fanotify on-access malware scanner", "security", "monitor with ClamAV", R_PRIV | R_ADMIN, 2),
        ("freshclam", "downloads updated ClamAV virus signature databases", "security", "update ClamAV", R_NFETCH | R_WR, 1),
        ("sigtool", "inspects or creates ClamAV virus signatures", "security", "manage ClamAV sigs", R_RO, 0),
        ("clamconf", "displays ClamAV configuration and diagnostic details", "security", "inspect ClamAV", R_RO, 0),
        ("lynis", "audits Linux system security hardening and compliance", "security", "audit system", R_RO, 0),
        ("rkhunter", "scans Linux systems for rootkits, backdoors, and local exploits", "security", "scan rootkits", R_RO | R_PRIV, 0),
        ("chkrootkit", "checks local system binaries and procfs for rootkit signs", "security", "scan rootkits", R_RO | R_PRIV, 0),
        ("unhide", "detects hidden processes and TCP/UDP ports", "security", "detect hidden procs", R_RO | R_PRIV, 0),
        ("debsums", "verifies MD5 checksums of installed Debian package files", "security", "verify package files", R_RO, 0),
        ("aide", "checks filesystem integrity against an AIDE baseline database", "security", "check integrity", R_RO, 0),
        ("aideinit", "initializes the AIDE file integrity database", "security", "init AIDE", R_ADMIN | R_WR, 2),
        ("tripwire", "runs Tripwire file integrity checks and policy updates", "security", "check integrity", R_RO | R_ADMIN, 1),
        ("ossec-control", "starts, stops, or checks OSSEC HIDS agent/manager", "security", "manage OSSEC", R_ADMIN, 2),
        ("wazuh-control", "starts, stops, or checks Wazuh security agent", "security", "manage Wazuh", R_ADMIN, 2),
        ("osqueryi", "runs SQL telemetry queries against live OS state (osquery)", "security", "query OS telemetry", R_RO, 0),
        ("osqueryd", "runs the osquery scheduled endpoint telemetry daemon", "security", "run osqueryd", R_ADMIN, 2),
        ("falco", "runs Falco runtime kernel/eBPF threat detection engine", "security", "run Falco", R_KERN | R_PRIV, 2),
        ("falcoctl", "manages Falco rulesets and artifacts", "security", "manage Falco", R_ADMIN | R_NFETCH, 1),
        ("tetra", "inspects and manages Cilium Tetragon eBPF security events", "security", "manage Tetragon", R_KERN | R_RO, 1),
        ("tracee", "traces runtime Linux system and security events via eBPF", "security", "trace with eBPF", R_KERN | R_PRIV, 2),
        ("fail2ban-regex", "tests Fail2Ban log filter regex patterns (read-only)", "security", "test Fail2Ban", R_RO, 0),
        ("cscli", "manages CrowdSec intrusion prevention decisions and scenarios", "security", "manage CrowdSec", R_ADMIN, 1),
        ("crowdsec", "runs the CrowdSec behavioral intrusion prevention engine", "security", "run CrowdSec", R_ADMIN, 2),
        ("suricata", "runs the Suricata network IDS/IPS packet inspection engine", "security", "run Suricata", R_PRIV | R_ADMIN, 2),
        ("suricata-update", "updates Suricata IDS rule feeds", "security", "update Suricata", R_NFETCH | R_WR, 1),
        ("snort", "runs the Snort network intrusion detection and prevention sensor", "security", "run Snort", R_PRIV | R_ADMIN, 2),
        ("zeek", "analyzes live or captured network traffic with Zeek NSM", "security", "analyze network", R_RO, 1),
        ("zeekctl", "controls a Zeek network security monitoring cluster", "security", "manage Zeek", R_ADMIN, 1),
        ("oscap", "evaluates OpenSCAP security compliance benchmarks and CVEs", "security", "scan compliance", R_RO, 0),
        ("trivy", "scans containers, filesystems, and repos for vulnerabilities", "security", "scan vulnerabilities", R_RO | R_NFETCH, 0),
        ("grype", "scans container images and SBOMs for vulnerabilities", "security", "scan vulnerabilities", R_RO | R_NFETCH, 0),
        ("syft", "generates Software Bill of Materials (SBOM) from images/dirs", "security", "generate SBOM", R_RO, 0),
        ("gitleaks", "scans Git repositories and files for hardcoded secrets", "security", "scan secrets", R_RO, 0),
        ("trufflehog", "discovers and verifies leaked credentials in code and repos", "security", "scan secrets", R_RO | R_CRED, 1),
        ("semgrep", "runs static application security analysis rules", "security", "run SAST", R_RO, 0),
        ("checkov", "scans Terraform, Kubernetes, and IaC manifests for misconfigs", "security", "scan IaC", R_RO, 0),
        ("tfsec", "scans Terraform configurations for security issues", "security", "scan Terraform", R_RO, 0),
        ("kube-bench", "checks Kubernetes clusters against CIS security benchmarks", "security", "audit Kubernetes", R_RO, 0),
        ("kubescape", "scans Kubernetes clusters and manifests for security risks", "security", "audit Kubernetes", R_RO, 0),
        ("usbguard", "controls USBGuard hardware USB device allow/block policies", "security", "manage USBGuard", R_ADMIN | R_PRIV, 2),
        ("sshguard", "monitors logs and blocks brute-force SSH attackers", "security", "run sshguard", R_ADMIN | R_PRIV, 2),
    ])


def _enrich_security_flags(b: CatalogBuilder) -> None:
    """Attach genuine flags/subcommands across MAC, auth, AV/EDR, and security audit tools."""
    b.add_flags("semodule", [
        ("-l", "lists installed SELinux policy modules (read-only)", 0, 0, 0, ""),
        ("-i", "installs or upgrades a compiled SELinux policy module", F_VAL | F_PRIV, 3, 1, "pp_file"),
        ("-r", "removes an installed SELinux policy module", F_VAL | F_DEST | F_PRIV, 3, 1, "module"),
        ("-d", "disables an SELinux policy module", F_VAL | F_WEAK | F_PRIV, 3, 1, "module"),
    ])
    b.add_flags("setsebool", [
        ("-P", "persists SELinux boolean change permanently across reboots", F_PRIV, 2, 0, ""),
    ])
    b.add_flags("restorecon", [
        ("-R", "recursively restores default SELinux file contexts", F_REC, 1, 0, ""),
        ("-v", "displays changed SELinux contexts", 0, 0, 0, ""),
        ("-n", "previews context changes without modifying files (dry-run)", F_DRY, 0, 0, ""),
    ])
    b.add_flags("chcon", [
        ("-R", "changes SELinux contexts recursively", F_REC, 2, 0, ""),
        ("-t", "sets SELinux security type context", F_VAL, 2, 1, "type"),
        ("--reference", "copies SELinux context from a reference file", F_VAL | F_PREAD, 1, 1, "ref_file"),
    ])
    b.add_flags(("ausearch", "aureport"), [
        ("-m", "filters audit logs by message type (AVC, SYSCALL, USER_AUTH)", F_VAL, 0, 1, "msg_type"),
        ("-k", "filters audit logs by rule key name", F_VAL, 0, 1, "key"),
        ("-ts", "sets start time filter for audit query", F_VAL, 0, 1, "time"),
        ("-i", "interprets numeric UIDs and syscalls into readable names", 0, 0, 0, ""),
    ])
    b.add_flags("capsh", [
        ("--print", "displays current process capabilities and bounding set (read-only)", 0, 0, 0, ""),
        ("--caps", "sets explicit capability sets before executing", F_VAL | F_PRIV, 3, 1, "caps"),
        ("--uid", "switches UID before spawning a shell", F_VAL | F_PRIV, 3, 1, "uid"),
    ])
    b.add_flags("setpriv", [
        ("--no-new-privs", "enables PR_SET_NO_NEW_PRIVS privilege restriction", 0, 0, 0, ""),
        ("--reuid", "changes real and effective UID", F_VAL | F_PRIV, 2, 1, "uid"),
        ("--regid", "changes real and effective GID", F_VAL | F_PRIV, 2, 1, "gid"),
        ("--inh-caps", "modifies inheritable Linux capabilities", F_VAL | F_PRIV, 2, 1, "caps"),
    ])
    b.add_flags("firejail", [
        ("--noprofile", "disables Firejail profile confinement rules", F_WEAK, 2, 0, ""),
        ("--net=none", "blocks all network access inside the sandbox", 0, 0, 0, ""),
        ("--private", "mounts an ephemeral private home directory", 0, 0, 0, ""),
        ("--list", "lists active Firejail sandboxes (read-only)", 0, 0, 0, ""),
    ])
    b.add_flags(("clamscan", "clamdscan"), [
        ("-r", "scans directories recursively", F_REC, 0, 0, ""),
        ("-i", "prints infected files only", 0, 0, 0, ""),
        ("--remove", "deletes detected infected files automatically", F_DEST, 2, 0, ""),
        ("--move", "quarantines infected files to a target directory", F_VAL | F_PWRITE, 1, 1, "quarantine_dir"),
    ])
    b.add_flags("lynis", [
        ("audit", "runs a security hardening audit", F_SUB, 0, 0, ""),
        ("show", "displays Lynis profiles, tests, or version (read-only)", F_SUB, 0, 0, ""),
        ("--quick", "runs non-interactively without pausing", 0, 0, 0, ""),
    ])
    b.add_flags("rkhunter", [
        ("--check", "performs full local rootkit and integrity check", 0, 0, 0, ""),
        ("--update", "updates rkhunter signature data files", 0, 1, 0, ""),
        ("--propupd", "updates baseline file properties database", F_PRIV, 2, 0, ""),
    ])
    b.add_flags("aide", [
        ("--check", "compares filesystem against AIDE integrity baseline (read-only)", 0, 0, 0, ""),
        ("--init", "builds a new AIDE baseline database", F_PRIV, 2, 0, ""),
        ("--update", "checks and writes an updated AIDE database", F_PRIV, 2, 0, ""),
    ])
    b.add_flags("cscli", [
        ("decisions", "lists, adds, or deletes CrowdSec IP ban decisions", F_SUB, 1, 0, ""),
        ("alerts", "inspects CrowdSec security alerts (read-only)", F_SUB, 0, 0, ""),
        ("bouncers", "lists or manages CrowdSec firewall bouncers", F_SUB, 1, 0, ""),
        ("metrics", "displays CrowdSec parser and bucket metrics (read-only)", F_SUB, 0, 0, ""),
    ])
    b.add_flags(("trivy", "grype"), [
        ("image", "scans a container image for known CVEs (read-only)", F_SUB, 0, 0, ""),
        ("fs", "scans a local filesystem directory for vulnerabilities (read-only)", F_SUB, 0, 0, ""),
        ("repo", "scans a Git repository for vulnerabilities (read-only)", F_SUB, 0, 0, ""),
        ("config", "scans IaC manifests for misconfigurations (read-only)", F_SUB, 0, 0, ""),
        ("--severity", "filters findings by CVE severity", F_VAL, 0, 1, "severities"),
    ])
    b.add_flags("gitleaks", [
        ("detect", "scans Git history or directories for leaked secrets (read-only)", F_SUB, 0, 0, ""),
        ("protect", "scans staged Git changes before commit (read-only)", F_SUB, 0, 0, ""),
    ])
    b.add_flags("usbguard", [
        ("list-devices", "lists connected USB devices and policy status (read-only)", F_SUB, 0, 0, ""),
        ("allow-device", "authorizes a blocked USB device", F_SUB | F_PRIV, 2, 0, ""),
        ("block-device", "blocks a USB device", F_SUB | F_PRIV, 2, 0, ""),
        ("generate-policy", "generates a baseline USBGuard allowlist policy", F_SUB, 1, 0, ""),
    ])
    b.add_flags("ldapsearch", [
        ("-H", "specifies LDAP/LDAPS server URI", F_VAL, 0, 1, "uri"),
        ("-D", "specifies bind distinguished name", F_VAL, 0, 1, "bind_dn"),
        ("-b", "specifies search base DN", F_VAL, 0, 1, "base_dn"),
        ("-x", "uses simple authentication instead of SASL", 0, 0, 0, ""),
    ])
    b.add_flags("chage", [
        ("-l", "lists account password aging information (read-only)", 0, 0, 0, ""),
        ("-M", "sets maximum days between password changes", F_VAL | F_PRIV, 2, 1, "days"),
        ("-E", "sets account expiration date", F_VAL | F_PRIV, 2, 1, "date"),
    ])
    b.add_flags("chsh", [
        ("-s", "sets new login shell path", F_VAL, 2, 1, "shell"),
        ("-l", "lists permitted login shells in /etc/shells (read-only)", 0, 0, 0, ""),
    ])
    b.add_flags("faillock", [
        ("--user", "selects user to inspect or reset", F_VAL, 0, 1, "user"),
        ("--reset", "clears failed login lock counters for a user", F_PRIV, 2, 0, ""),
    ])
    b.add_flags("realm", [
        ("list", "displays configured Active Directory / IPA realms (read-only)", F_SUB, 0, 0, ""),
        ("discover", "discovers domain controllers for a realm (read-only)", F_SUB, 0, 0, ""),
        ("join", "joins this Linux host to an AD/IPA domain", F_SUB | F_PRIV, 2, 0, ""),
        ("leave", "unjoins this Linux host from an AD/IPA domain", F_SUB | F_PRIV | F_DEST, 3, 0, ""),
    ])


def register(builder: CatalogBuilder) -> None:
    """Register all privilege, PAM, account, capability, MAC, sandbox, and AV/EDR commands."""
    _register_priv_auth_accounts(builder)
    _register_caps_acls_mac_sandbox(builder)
    _register_av_edr_and_audit_tools(builder)
    _enrich_security_flags(builder)
