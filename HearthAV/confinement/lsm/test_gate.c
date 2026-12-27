// SPDX-License-Identifier: GPL-2.0-only
// Offline host tests. No BPF syscall, capability change or service start.
#define _GNU_SOURCE
#include <assert.h>
#include <fcntl.h>
#include <linux/types.h>
#include <pwd.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// Exercise the real fd walk with simulated ownership in unprivileged tests.
static struct passwd account = {.pw_uid = 1200, .pw_dir = "/tmp"};
static struct stat home;
static int writable, foreign, multiple_links;

static int metadata(int fd, struct stat *st) {
    if (fstat(fd, st)) return -1;
    if (st->st_dev == home.st_dev && st->st_ino == home.st_ino)
        st->st_uid = account.pw_uid;
    else
        st->st_uid = S_ISREG(st->st_mode) && foreign ? 99 : 0;
    if (writable && S_ISDIR(st->st_mode)) st->st_mode |= 0020;
    if (multiple_links && S_ISREG(st->st_mode)) st->st_nlink = 2;
    return 0;
}
#define fstat metadata
#define getpwuid(id) ((id) == account.pw_uid ? &account : NULL)
#include "config.c"
#undef fstat
#undef getpwuid

// Run the actual hook bodies using ordinary memory and scripted helpers.
#define HEARTH_GATE_TEST
#define __noinline __attribute__((noinline))
static int path_kfunc = 1;
#define bpf_ksym_exists(symbol) path_kfunc
#define bpf_path_d_path bpf_d_path
#define SEC(section)
#define __uint(name, value) int name
#define __type(name, type) type name
#define BPF_PROG(name, ...) name(void *ctx, __VA_ARGS__)
static int probe_failed;
#define bpf_probe_read_kernel(buf, size, src) (probe_failed ? -EFAULT : (memcpy((buf), (src), (size)), 0))
static __u64 uid = 1200, pid = 12;
static struct task_struct *task_ptr;
#define bpf_get_current_uid_gid() uid
#define bpf_get_current_pid_tgid() (pid << 32)
#define bpf_get_current_task_btf() task_ptr
struct path;
static long bpf_d_path(const struct path *source, char *buf, unsigned size);
static long bpf_probe_read_kernel_str(void *buf, unsigned size, const void *str);
static void *bpf_map_lookup_elem(void *map, const void *raw);
#include "gate.bpf.c"

static struct policy rule = {.uid=1200, .loader=42, .core=1, .home="/data/test/", .home_len=11};
static struct btrfs_layout btrfs_cfg;
static struct buffer scratch_buf;
static __u32 seen;
static struct totals stats;

static long bpf_probe_read_kernel_str(void *buf, unsigned size, const void *str) {
    if (!str) return -ENOENT;
    size_t n = strlen(str) + 1;
    if (n > size) return -ENAMETOOLONG;
    memcpy(buf, str, n);
    return n;
}

static const char *d_path_override;
static long bpf_d_path(const struct path *source, char *buf, unsigned size) {
    if (d_path_override) return bpf_probe_read_kernel_str(buf, size, d_path_override);
    return bpf_probe_read_kernel_str(buf, size, source->dentry);
}

static void *bpf_map_lookup_elem(void *map, const void *raw) {
    if (map == &names) {
        for (int i = 0; zones[i].scope; i++)
            if (!memcmp(&zones[i].key, raw, sizeof(zones[i].key))) return (void *)&zones[i].scope;
        return NULL;
    }
    const __u32 *key = raw;
    if (map == &denials) {
        assert(*key > 0 && *key < SCOPE_COUNT);
        return &stats.count[*key];
    }
    assert(!*key);
    if (map == &rules) return &rule;
    if (map == &btrfs_layout) return &btrfs_cfg;
    if (map == &observed) return &seen;
    assert(map == &scratch);
    return &scratch_buf;
}

static void grants(void) {
    char *args[] = {"hearth-gate", "--core", "1200", "--ssh", "/usr/bin/true", "--cloud", "/usr/bin/true"};
    int fds[MAX_GRANTS];
    struct policy p = {0};
    assert(!stat(account.pw_dir, &home));
    assert(configure(2, args, &p, fds));
    assert(configure(4, args, &p, fds));
    assert(configure(5+2*MAX_GRANTS, args, &p, fds));
    char *bad[] = {"0", "1199", "01200", "+1200", "1200 ", "1200x", "65534", "65535"};
    for (size_t i=0; i<sizeof(bad)/sizeof(*bad); i++) {
        args[2] = bad[i];
        assert(configure(3, args, &p, fds));
    }
    account.pw_uid = 60513;
    args[2] = "60513";
    assert(!configure(3, args, &p, fds) && p.uid == 60513 && p.core);
    account.pw_uid = 1200;
    args[2] = "1200";
    assert(!configure(3, args, &p, fds) && p.core && !p.grants[0].ino);
    assert(!configure(7, args, &p, fds));
    assert((fcntl(fds[0], F_GETFD) & FD_CLOEXEC) && p.grants[0].ino);
    __u32 rights = rights_for(&p, p.grants[0].dev, p.grants[0].ino);
    assert(rights == (SCOPE_BIT(SSH) | SCOPE_BIT(CLOUD)));
    assert(!missing_scope(SSH, rights) && !missing_scope(CLOUD, rights));
    assert(missing_scope(GNUPG, rights) == GNUPG);
    assert(!changed(7, args, &p));
    p.grants[0].ino++;
    assert(changed(7, args, &p));
    close(fds[0]);
    close(fds[1]);
    char *pairs[][2] = {{"--browser", "--ssh"}, {"--ssh", "--browser"},
                        {"--browser", "--browser"}, {"--startup", "--developer"}};
    for (size_t i=0; i<sizeof(pairs)/sizeof(*pairs); i++) {
        args[3] = pairs[i][0];
        args[5] = pairs[i][1];
        assert(!configure(7, args, &p, fds));
        rights = rights_for(&p, p.grants[0].dev, p.grants[0].ino);
        assert(rights == (SCOPE_BIT(scope_of(args[3])) | SCOPE_BIT(scope_of(args[5]))));
        assert(!p.grants[1].ino && !changed(7, args, &p));
        close(fds[0]);
        close(fds[1]);
    }
    writable = 1;
    assert(configure(5, args, &p, fds));
    writable = 0;
    foreign = 1;
    assert(configure(5, args, &p, fds));
    foreign = 0;
    multiple_links = 1;
    assert(configure(5, args, &p, fds));
    multiple_links = 0;
    args[3] = "--unknown";
    assert(configure(5, args, &p, fds));
    args[3] = "--documents";
    char *invalid[] = {"true", "/usr/bin/../bin/true", "/usr//bin/true", "/usr/bin/",
                       "/tmp/", "/usr", "/proc/self/exe", "/etc/passwd"};
    for (size_t i=0; i<sizeof(invalid)/sizeof(*invalid); i++) {
        args[4] = invalid[i];
        assert(configure(5, args, &p, fds));
    }
}

static void aliases_and_depth(void) {
    struct dentry root = {.d_name.name=(unsigned char *)"/"};
    root.d_parent = &root;
    struct fs_struct fs = {.root.dentry=&root};
    task_ptr->fs = &fs;
    struct dentry folder = {.d_parent=&root, .d_name.name=(unsigned char *)".ssh"};
    struct dentry leaf = {.d_parent=&folder, .d_name.name=(unsigned char *)"file"};
    struct dentry dest = {.d_name.name=(unsigned char *)"other"};
    struct path outside = {.dentry="/data/test"}, inside = {.dentry="/data/test/.ssh"};
    __u64 initial = stats.count[HARDLINK];
    assert(hearth_link(NULL, &leaf, &outside, &dest, -EPERM) == -EPERM);
    assert(stats.count[HARDLINK] == initial);
    assert(hearth_link(NULL, &leaf, &outside, &dest, 0) == -EACCES);
    assert(stats.count[HARDLINK] == initial + 1);
    assert(ancestry(&leaf, READ_OPEN) == SSH);
    folder.d_name.name = (unsigned char *)"Documents";
    assert(ancestry(&leaf, READ_OPEN) == OTHER);
    assert(ancestry(&leaf, WRITE_OPEN) == DOCUMENTS);
    assert(hearth_link(NULL, &leaf, &outside, &dest, 0) == -EACCES);
    folder.d_name.name = (unsigned char *)"systemd";
    assert(ancestry(&leaf, READ_OPEN) == OTHER);
    assert(ancestry(&leaf, WRITE_OPEN) == STARTUP);
    assert(ancestry(&leaf, LINK) == STARTUP);
    folder.d_name.name = (unsigned char *)".git-credentials";
    assert(ancestry(&leaf, READ_OPEN) == DEVELOPER);
    assert(ancestry(&leaf, LINK) == DEVELOPER);
    folder.d_name.name = (unsigned char *)"Documents-old";
    assert(!hearth_link(NULL, &leaf, &outside, &dest, 0));
    assert(hearth_link(NULL, &leaf, &inside, &dest, 0) == -EACCES);
    uid++;
    assert(!hearth_link(NULL, &leaf, &inside, &dest, 0));
    uid--;
    struct file file = {.f_path.dentry=&leaf};
    struct vm_area_struct vma = {.vm_file=&file};
    path_kfunc = 0;
    rule.grants[0].ino++;
    assert(!hearth_mprotect(NULL, &vma, 0, PROT_EXEC, 0));
    folder.d_name.name = (unsigned char *)"Downloads";
    assert(hearth_mprotect(NULL, &vma, 0, PROT_EXEC, 0) == -EACCES);
    path_kfunc = 1;
    rule.grants[0].ino--;
    folder.d_name.name = (unsigned char *)"ordinary";
    fs.root.dentry = &folder;
    assert(ancestry(&leaf, WRITE_OPEN) == UNRESOLVED);
    // Separate mounts (e.g. /usr, /home) must resolve across mount boundaries on Linux <= 6.17.
    struct mount root_m = {.mnt = {.mnt_root = &root}, .mnt_mountpoint = &root};
    root_m.mnt_parent = &root_m;
    fs.root.dentry = &root;
    fs.root.mnt = &root_m.mnt;
    struct dentry usr_mp = {.d_parent = &root, .d_name.name = (unsigned char *)"usr"};
    struct dentry usr_root = {.d_name.name = (unsigned char *)"/"};
    usr_root.d_parent = &usr_root;
    struct mount usr_m = {.mnt = {.mnt_root = &usr_root}, .mnt_mountpoint = &usr_mp, .mnt_parent = &root_m};
    struct dentry lib_dir = {.d_parent = &usr_root, .d_name.name = (unsigned char *)"lib"};
    struct dentry lib_so = {.d_parent = &lib_dir, .d_name.name = (unsigned char *)"libfoo.so"};
    struct file cross_file = {.f_path = {.mnt = &usr_m.mnt, .dentry = &lib_so}};
    struct vm_area_struct cross_vma = {.vm_file = &cross_file};
    path_kfunc = 0;
    rule.grants[0].ino++;
    assert(!hearth_mprotect(NULL, &cross_vma, 0, PROT_EXEC, 0));
    lib_dir.d_name.name = (unsigned char *)"Downloads";
    assert(hearth_mprotect(NULL, &cross_vma, 0, PROT_EXEC, 0) == -EACCES);
    // Detached mount (mnt_parent == self != root_mnt) must fail closed.
    lib_dir.d_name.name = (unsigned char *)"lib";
    usr_m.mnt_parent = &usr_m;
    assert(hearth_mprotect(NULL, &cross_vma, 0, PROT_EXEC, 0) == -EACCES);
    path_kfunc = 1;
    rule.grants[0].ino--;
    fs.root.mnt = NULL;
    // RC-03: Hardlinks, file_truncate, and overlong reads of ~/.local/state/hearthav{,-desktop}/**
    // MUST be denied while ~/dev/status.json, ~/dev/hearthav/status.json, and ~/HearthAV/status.json stay allowed.
    struct dentry local_d = {.d_parent = &root, .d_name.name = (unsigned char *)".local"};
    struct dentry state_d = {.d_parent = &local_d, .d_name.name = (unsigned char *)"state"};
    struct dentry hav_d = {.d_parent = &state_d, .d_name.name = (unsigned char *)"hearthav"};
    struct dentry imm_d = {.d_parent = &hav_d, .d_name.name = (unsigned char *)"immune"};
    const char *state_secrets[] = {
        "deception.key", "decoy-inodes.key", "decoy-inodes.json", "status.json", "immune.key"
    };
    for (size_t i = 0; i < sizeof(state_secrets)/sizeof(*state_secrets); i++) {
        struct dentry sfile = {
            .d_parent = (i == 4) ? &imm_d : &hav_d,
            .d_name.name = (unsigned char *)state_secrets[i],
        };
        assert(ancestry(&sfile, LINK) == STARTUP);
        assert(ancestry(&sfile, READ_OPEN) == STARTUP);
        assert(ancestry(&sfile, WRITE_OPEN) == STARTUP);
        assert(hearth_link(NULL, &sfile, &outside, &dest, 0) == -EACCES);
        struct file sf = {.f_path.dentry = &sfile};
        assert(hearth_file_truncate(NULL, &sf, 0) == -EACCES);
    }
    hav_d.d_name.name = (unsigned char *)"hearthav-desktop";
    struct dentry desk_status = {.d_parent = &hav_d, .d_name.name = (unsigned char *)"status.json"};
    assert(hearth_link(NULL, &desk_status, &outside, &dest, 0) == -EACCES);
    struct file df = {.f_path.dentry = &desk_status};
    assert(hearth_file_truncate(NULL, &df, 0) == -EACCES);
    // Benign siblings outside state/: 0.00% false positives.
    struct dentry dev_d = {.d_parent = &root, .d_name.name = (unsigned char *)"dev"};
    struct dentry dev_status = {.d_parent = &dev_d, .d_name.name = (unsigned char *)"status.json"};
    struct dentry dev_hav = {.d_parent = &dev_d, .d_name.name = (unsigned char *)"hearthav"};
    struct dentry dev_hav_status = {.d_parent = &dev_hav, .d_name.name = (unsigned char *)"status.json"};
    struct dentry repo_d = {.d_parent = &root, .d_name.name = (unsigned char *)"HearthAV"};
    struct dentry repo_status = {.d_parent = &repo_d, .d_name.name = (unsigned char *)"status.json"};
    struct dentry *benign_files[] = {&dev_status, &dev_hav_status, &repo_status};
    for (size_t i = 0; i < sizeof(benign_files)/sizeof(*benign_files); i++) {
        assert(ancestry(benign_files[i], LINK) == OTHER);
        assert(ancestry(benign_files[i], READ_OPEN) == OTHER);
        assert(ancestry(benign_files[i], WRITE_OPEN) == OTHER);
        assert(!hearth_link(NULL, benign_files[i], &outside, &dest, 0));
        struct file bf = {.f_path.dentry = benign_files[i]};
        assert(!hearth_file_truncate(NULL, &bf, 0));
    }

    folder.d_parent = &leaf;
    assert(ancestry(&leaf, LINK) == UNRESOLVED);
    assert(hearth_link(NULL, &leaf, &outside, &dest, 0) == -EACCES);
    task_ptr->fs = NULL;
}

static void scoped_paths(void) {
    static const struct {
        const char *path;
        int read, write;
    } cases[] = {
        {".ssh/authorized_keys", SSH, SSH},
        {".azure/session", CLOUD, CLOUD},
        {".config/gcloud/private", CLOUD, CLOUD},
        {".git-credentials", DEVELOPER, DEVELOPER},
        {".netrc", DEVELOPER, DEVELOPER},
        {".npmrc", DEVELOPER, DEVELOPER},
        {".pypirc", DEVELOPER, DEVELOPER},
        {".docker/config.json", DEVELOPER, DEVELOPER},
        {".config/gh/hosts.yml", DEVELOPER, DEVELOPER},
        {".local/share/systemd/user/subdir/unit", OTHER, STARTUP},
        {".local/share/dbus-1/services/test", OTHER, STARTUP},
        {".local/bin/sudo", OTHER, STARTUP},
        {".claude/settings.json", OTHER, STARTUP},
        {".cursor/mcp.json", OTHER, STARTUP},
        {".config/Code/User/mcp.json", OTHER, STARTUP},
        {".mcp.json", OTHER, STARTUP},
        {".codex/config.toml", OTHER, STARTUP},
        {".gemini/settings.json", OTHER, STARTUP},
        {".bashrc", OTHER, STARTUP},
        {".profile", OTHER, STARTUP},
        {".bash_profile", OTHER, STARTUP},
        {".bash_login", OTHER, STARTUP},
        {".zshrc", OTHER, STARTUP},
        {".zprofile", OTHER, STARTUP},
        {".zshenv", OTHER, STARTUP},
        {".config/fish/config.fish", OTHER, STARTUP},
        {".config/autostart/evil.desktop", OTHER, STARTUP},
        {".config/systemd/user/evil.service", OTHER, STARTUP},
        {".config/environment.d/99-ld.conf", OTHER, STARTUP},
        {"snap/firefox/common/.mozilla/firefox/a/key4.db", BROWSER, BROWSER},
        {"snap/chromium/common/chromium/Default/Cookies", BROWSER, BROWSER},
        {".var/app/org.mozilla.firefox/.mozilla/firefox/a/key4.db", BROWSER, BROWSER},
        {".var/app/com.google.Chrome/config/google-chrome/a", BROWSER, BROWSER},
        {".var/app/com.brave.Browser/config/BraveSoftware/a", BROWSER, BROWSER},
        {".config/vivaldi/Default/Cookies", BROWSER, BROWSER},
        {".config/microsoft-edge/Default/Cookies", BROWSER, BROWSER},
        {".librewolf/profile/key4.db", BROWSER, BROWSER},
        {"snap", OTHER, BROWSER},
        {"snap/firefox", OTHER, BROWSER},
        {"snap/firefox/common", OTHER, BROWSER},
        {"snap/firefox/common/.mozilla", OTHER, BROWSER},
        {"snap/chromium", OTHER, BROWSER},
        {"snap/chromium/common", OTHER, BROWSER},
        {".var", OTHER, BROWSER},
        {".var/app", OTHER, BROWSER},
        {".config", OTHER, CONFIG_PARENT},
        {".config/systemd", OTHER, STARTUP},
        {".config/fish", OTHER, STARTUP},
        {".config/Code", OTHER, STARTUP},
        {".config/Code/User", OTHER, STARTUP},
        {".docker", OTHER, DEVELOPER},
        {".local", OTHER, STARTUP},
        {".local/share", OTHER, STARTUP},
        {".local/share/systemd", OTHER, STARTUP},
        {".local/share/dbus-1", OTHER, STARTUP},
        {".local/state", OTHER, STARTUP},
        {".local/state/hearthav", OTHER, STARTUP},
        {".local/state/hearthav-desktop", OTHER, STARTUP},
        {".local/state/hearthav/quarantine", STARTUP, STARTUP},
        {".local/state/hearthav/immune/ledger.db", STARTUP, STARTUP},
        {".local/state/hearthav/decoy-inodes.json", STARTUP, STARTUP},
        {".local/state/hearthav/decoy-inodes.key", STARTUP, STARTUP},
        {".local/state/hearthav/decoy-pred.sock", STARTUP, STARTUP},
        {".local/state/hearthav/deception.json", STARTUP, STARTUP},
        {".local/state/hearthav/deception.key", STARTUP, STARTUP},
        {".local/state/hearthav/deception.ack", STARTUP, STARTUP},
        {".local/state/hearthav/status.json", STARTUP, STARTUP},
        {".local/state/hearthav/history.sqlite", STARTUP, STARTUP},
        {".local/state/hearthav/history.sqlite-wal", STARTUP, STARTUP},
        {".local/state/hearthav/history.sqlite-shm", STARTUP, STARTUP},
        {".local/state/hearthav/history.sqlite-journal", STARTUP, STARTUP},
        {".local/state/hearthav/baseline-v1.key", STARTUP, STARTUP},
        {".local/state/hearthav/baseline-v1.json", STARTUP, STARTUP},
        {".local/state/hearthav/baseline-v1.mac", STARTUP, STARTUP},
        {".local/state/hearthav/preferences.json", STARTUP, STARTUP},
        {".local/state/hearthav/relay.json", STARTUP, STARTUP},
        {".local/state/hearthav/responder.json", STARTUP, STARTUP},
        {".local/state/hearthav/startup.json", STARTUP, STARTUP},
        {".local/state/hearthav/monitor.lock", STARTUP, STARTUP},
        {".local/state/hearthav/immune.key", STARTUP, STARTUP},
        {".local/state/hearthav/ledger.db", STARTUP, STARTUP},
        {".local/state/hearthav/thaw.gen", STARTUP, STARTUP},
        {".local/state/hearthav/authority.json", STARTUP, STARTUP},
        {".local/state/hearthav/authority-state.json", STARTUP, STARTUP},
        {".local/state/hearthav/authority.lock", STARTUP, STARTUP},
        {".local/state/hearthav/authority.json.tmp-1", STARTUP, STARTUP},
        {".local/state/hearthav/authority-state.json.tmp-1", STARTUP, STARTUP},
        {".local/state/hearthav/.auth-abc.tmp", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/quarantine/x", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/authority.json", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/authority-state.json", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/authority.lock", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/immune/immune.sock", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/decoy-inodes.json", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/decoy-pred.sock", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/deception.json", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/deception.ack", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/status.json", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/history.sqlite", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/history.sqlite-journal", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/baseline-v1.json", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/baseline-v1.mac", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/relay.json", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/responder.json", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/startup.json", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/monitor.lock", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/immune.key", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/ledger.db", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/thaw.gen", STARTUP, STARTUP},
        {".local/state/hearthav-desktop/preferences.json", STARTUP, STARTUP},
        {".claude", OTHER, STARTUP},
        {".cursor", OTHER, STARTUP},
        {".azure-other/session", OTHER, OTHER},
        {".config/gcloud-notes", OTHER, OTHER},
        {".config/gh-old/file", OTHER, OTHER},
        {".git-credentials-old", OTHER, OTHER},
        {".pypirc/data", OTHER, OTHER},
        {".docker/config.json.old", OTHER, OTHER},
        {".docker/other", OTHER, OTHER},
        {".claude/notes.json", OTHER, OTHER},
        {".cursor/other.json", OTHER, OTHER},
        {".config/Code/User/settings.json", OTHER, STARTUP},
        {".config/Code/User/keybindings.json", OTHER, OTHER},
        {".mcp.json.bak", OTHER, OTHER},
        {".codex-old/config.toml", OTHER, OTHER},
        {".gemini2/settings.json", OTHER, OTHER},
        {".bashrc.bak", OTHER, OTHER},
        {".config/fish/fish_variables", OTHER, OTHER},
        {".config/systemd/user-old/a", OTHER, OTHER},
        {".local/bin2/tool", OTHER, OTHER},
        {".local/share/systemd/user-old/a", OTHER, OTHER},
        {".local/share/dbus-1/services2", OTHER, OTHER},
        {"snap/other/common/file", OTHER, OTHER},
        {".var/app/org.other.App/data", OTHER, OTHER},
        {".var/app/org.mozilla.firefox-old/a", OTHER, OTHER},
        {".config/vivaldi2/Default/Cookies", OTHER, OTHER},
        {".librewolf-old/key4.db", OTHER, OTHER},
        // Session 10 expanded STARTUP, E_sys plugin, NMH-before-BROWSER, Python .pth, & toolchain RCs
        {".local/share/applications/evil.desktop", OTHER, STARTUP},
        {".local/share/applications/mimeapps.list", OTHER, STARTUP},
        {".config/mimeapps.list", OTHER, STARTUP},
        {".config/systemd/user-generators/gen", OTHER, STARTUP},
        {".local/share/systemd/user-generators/gen", OTHER, STARTUP},
        {".config/fish/conf.d/evil.fish", OTHER, STARTUP},
        {".config/fish/functions/ls.fish", OTHER, STARTUP},
        {".gitconfig", OTHER, STARTUP},
        {".config/git/config", OTHER, STARTUP},
        {".config/git", OTHER, STARTUP},
        {".local/lib/python3.12/site-packages/evil.pth", OTHER, STARTUP},
        {".local/lib/python3.14t/site-packages/a.pth", OTHER, STARTUP},
        {".local/lib/python3.12/site-packages/sitecustomize.py", OTHER, STARTUP},
        {".local/lib/python3.12/site-packages/usercustomize.py", OTHER, STARTUP},
        // Normal pip install --user .py/.so and nested .pth must remain allowed (0% FP)
        {".local/lib/python3.12/site-packages/requests.py", OTHER, OTHER},
        {".local/lib/python3.12/site-packages/_numpy.cpython-312.so", OTHER, OTHER},
        {".local/lib/python3.12/site-packages/mypkg/nested.pth", OTHER, OTHER},
        {".local/lib/python3.12/site-packages/evil.pth.bak", OTHER, OTHER},
        // NativeMessagingHosts checked BEFORE BROWSER on write (even --browser cannot write!)
        {".mozilla/native-messaging-hosts/evil.json", OTHER, STARTUP},
        {".librewolf/native-messaging-hosts/evil.json", BROWSER, STARTUP},
        {".config/chromium/NativeMessagingHosts/evil.json", BROWSER, STARTUP},
        {".config/google-chrome/NativeMessagingHosts/evil.json", BROWSER, STARTUP},
        {".config/BraveSoftware/Brave-Browser/NativeMessagingHosts/evil.json", BROWSER, STARTUP},
        {".config/vivaldi/NativeMessagingHosts/evil.json", BROWSER, STARTUP},
        {".config/microsoft-edge/NativeMessagingHosts/evil.json", BROWSER, STARTUP},
        {"snap/firefox/common/.mozilla/native-messaging-hosts/evil.json", OTHER, STARTUP},
        {"snap/chromium/common/chromium/NativeMessagingHosts/evil.json", BROWSER, STARTUP},
        // Podman Quadlets, GNOME Shell extensions, dconf
        {".config/containers/systemd/evil.container", OTHER, STARTUP},
        {".config/containers", OTHER, STARTUP},
        {".config/containers/storage.conf", OTHER, OTHER},
        {".local/share/gnome-shell/extensions/evil@x/extension.js", OTHER, STARTUP},
        {".local/share/gnome-shell", OTHER, STARTUP},
        {".local/share/gnome-shell/application_state", OTHER, OTHER},
        {".config/dconf/user", OTHER, STARTUP},
        // Toolchain RCs & cargo credentials
        {".cargo/credentials.toml", DEVELOPER, DEVELOPER},
        {".cargo/credentials", DEVELOPER, DEVELOPER},
        {".cargo/config.toml", OTHER, STARTUP},
        {".cargo/config", OTHER, STARTUP},
        {".cargo", OTHER, STARTUP},
        {".cargo/bin/rustc", OTHER, OTHER},
        {".cargo/registry/cache/crate.crate", OTHER, OTHER},
        {".config/pip/pip.conf", OTHER, STARTUP},
        {".config/pip", OTHER, STARTUP},
        {".pip/pip.conf", OTHER, STARTUP},
        {".pip", OTHER, STARTUP},
        {".config/uv/uv.toml", OTHER, STARTUP},
        {".config/uv", OTHER, STARTUP},
        {".yarnrc.yml", OTHER, STARTUP},
        {".config/Code/User/tasks.json", OTHER, STARTUP},
    };
    struct policy legacy = rule;
    legacy.core = 0;
    struct policy managed = rule;
    managed.readers[0].ino = 8;
    const char held[256] = "/data/test/.local/state/hearthav/quarantine/id/payload";
    const char download[256] = "/data/test/Downloads/fixture";
    const char sibling[256] = "/data/test/.local/state/hearthav/quarantine-old/x";
    const char secret[256] = "/data/test/.ssh/private";
    assert(classify(&managed, held, 1, 0) == DOWNLOADS);
    assert(classify(&managed, held, 0, 1) == STARTUP);
    assert(classify(&rule, held, 1, 0) == OTHER);
    assert(classify(&rule, held, 0, 1) == STARTUP);
    assert(classify(&rule, sibling, 0, 1) == OTHER);
    assert(classify(&legacy, held, 1, 0) == OTHER);
    assert(classify_access(&managed, held, 0, 1, 1) == DOWNLOADS);
    assert(classify_access(&managed, download, 0, 0, 1) == DOWNLOADS);
    assert(classify_access(&managed, download, 0, 1, 0) == OTHER);
    assert(classify_access(&managed, sibling, 0, 0, 1) == OTHER);
    assert(classify_access(&managed, secret, 0, 0, 1) == SSH);
    for (size_t i=0; i<sizeof(cases)/sizeof(*cases); i++) {
        char path[256];
        snprintf(path, sizeof(path), "%s%s", rule.home, cases[i].path);
        assert(classify(&rule, path, 0, 0) == cases[i].read);
        assert(classify(&rule, path, 0, 1) == cases[i].write);
        assert(classify(&rule, path, 1, 0) == OTHER);
        assert(classify(&legacy, path, 0, 1) == OTHER);
    }
    // RC-11: Long valid Linux *.pth filenames (128..255 bytes) MUST classify as STARTUP,
    // while long ordinary *.py filenames remain OTHER.
    {
        char long_pth[512];
        char name128[129];
        memset(name128, 'a', 124);
        memcpy(name128 + 124, ".pth", 5);
        snprintf(long_pth, sizeof(long_pth), "%s.local/lib/python3.11/site-packages/%s", rule.home, name128);
        assert(classify(&rule, long_pth, 0, 0) == OTHER);
        assert(classify(&rule, long_pth, 0, 1) == STARTUP);

        char name255[256];
        memset(name255, 'b', 251);
        memcpy(name255 + 251, ".pth", 5);
        snprintf(long_pth, sizeof(long_pth), "%s.local/lib/python3.11/site-packages/%s", rule.home, name255);
        assert(classify(&rule, long_pth, 0, 1) == STARTUP);

        memset(name255, 'c', 252);
        memcpy(name255 + 252, ".py", 4);
        snprintf(long_pth, sizeof(long_pth), "%s.local/lib/python3.11/site-packages/%s", rule.home, name255);
        assert(classify(&rule, long_pth, 0, 1) == OTHER);
    }
    __u32 rights = SCOPE_BIT(BROWSER) | SCOPE_BIT(DEVELOPER) | SCOPE_BIT(CLOUD) | SCOPE_BIT(STARTUP);
    assert(!missing_scope(CONFIG_PARENT, rights));
    assert(missing_scope(CONFIG_PARENT, rights & ~SCOPE_BIT(BROWSER)) == BROWSER);
    assert(missing_scope(CONFIG_PARENT, rights & ~SCOPE_BIT(DEVELOPER)) == DEVELOPER);
    assert(missing_scope(CONFIG_PARENT, rights & ~SCOPE_BIT(CLOUD)) == CLOUD);
    assert(missing_scope(CONFIG_PARENT, rights & ~SCOPE_BIT(STARTUP)) == STARTUP);
}

static void grant_integrity(void) {
    struct cred cred = {.uid.val = rule.uid};
    task_ptr->real_cred = &cred;
    assert(hearth_ptrace(NULL, task_ptr, 0, -EPERM) == -EPERM);
    assert(!hearth_ptrace(NULL, task_ptr, 0x01 | 0x08, 0));
    assert(!hearth_ptrace(NULL, task_ptr, 0x01 | 0x10, 0));
    assert(hearth_ptrace(NULL, task_ptr, PTRACE_MODE_ATTACH, -EPERM) == -EPERM);
    assert(!stats.count[PTRACE]);
    assert(hearth_ptrace(NULL, task_ptr, PTRACE_MODE_ATTACH | 0x08, 0) == -EACCES);
    assert(hearth_ptrace(NULL, task_ptr, PTRACE_MODE_ATTACH | 0x10, 0) == -EACCES);
    assert(stats.count[PTRACE] == 2);
    cred.uid.val++;
    assert(!hearth_ptrace(NULL, task_ptr, PTRACE_MODE_ATTACH, 0));
    task_ptr->real_cred = NULL;
    struct inode inode = {.i_mode=IFREG|0755};
    struct file file = {.f_inode=&inode, .f_path.dentry="/usr/lib/fixture.so"};
    struct vm_area_struct vma = {.vm_file=&file};
    assert(hearth_mprotect(NULL, &vma, 0, PROT_EXEC, -EPERM) == -EPERM);
    assert(!hearth_mprotect(NULL, &vma, 0, PROT_EXEC, 0));
    assert(!hearth_mmap(NULL, &file, 0, PROT_EXEC, 0, 0));
    assert(hearth_mmap(NULL, &file, 0, PROT_WRITE|PROT_EXEC, 0, 0) == -EACCES);
    assert(hearth_mmap(NULL, NULL, 0, PROT_EXEC, 0, 0) == -EACCES);
    inode.i_mode |= 0020;
    assert(hearth_mmap(NULL, &file, 0, PROT_EXEC, 0, 0) == -EACCES);
    assert(hearth_mprotect(NULL, &vma, 0, PROT_EXEC, 0) == -EACCES);
    inode.i_mode &= ~0020;
    inode.i_uid.val = rule.uid;
    assert(!hearth_mprotect(NULL, &vma, 0, PROT_WRITE, 0));
    assert(hearth_mprotect(NULL, &vma, 0, PROT_EXEC, 0) == -EACCES);
    assert(hearth_mmap(NULL, &file, 0, PROT_EXEC, 0, 0) == -EACCES);
    assert(stats.count[MAPPING] == 6);
    const unsigned rx = PROT_READ | PROT_EXEC;
    struct vm_area_struct empty = {0};
    for (int scope = SSH; scope <= STARTUP; scope++) {
        rule.grants[0].rights = SCOPE_BIT(scope);
        int expected = scope == BROWSER ? 0 : -EACCES;
        assert(hearth_mmap(NULL, NULL, 0, rx, 0, 0) == expected);
        assert(hearth_mprotect(NULL, &empty, 0, rx, 0) == expected);
        assert(hearth_mprotect(NULL, &empty, 0, PROT_EXEC, 0) == -EACCES);
        assert(hearth_mmap(NULL, NULL, 0, rx|PROT_WRITE, 0, 0) == -EACCES);
        assert(hearth_mprotect(NULL, &empty, 0, rx|PROT_WRITE, 0) == -EACCES);
        assert(hearth_mmap(NULL, &file, 0, rx, 0, 0) == -EACCES);
        assert(hearth_mprotect(NULL, &vma, 0, rx, 0) == -EACCES);
        rule.grants[0].rights |= SCOPE_BIT(BROWSER);
        assert(hearth_mmap(NULL, NULL, 0, rx, 0, 0) == expected);
        assert(hearth_mprotect(NULL, &empty, 0, rx, 0) == expected);
    }
    rule.grants[0].rights = SCOPE_BIT(SSH);
    file.f_mode = FMODE_READ;
    file.f_path.dentry = "/data/test/.ssh/file";
    task_ptr->ptrace = 1;
    assert(hearth_open(NULL, &file, 0) == -EACCES);
    task_ptr->ptrace = 0;
    assert(!hearth_open(NULL, &file, 0));
}

static void mutations(void) {
    struct path outside = {.dentry="/data/test"}, docs = {.dentry="/data/test/Documents"};
    struct path secret = {.dentry="/data/test/.aws/config"};
    struct dentry name = {.d_name.name=(unsigned char *)"note"};
    struct dentry folder = {.d_name.name=(unsigned char *)"Documents"};
    assert(hearth_truncate(NULL, &secret, -EPERM) == -EPERM);
    assert(hearth_truncate(NULL, &secret, 0) == -EACCES);
    assert(hearth_unlink(NULL, &docs, &name, 0) == -EACCES);
    assert(hearth_rmdir(NULL, &outside, &folder, 0) == -EACCES);
    assert(hearth_rename(NULL, &docs, &name, &outside, &name, 0, -EPERM) == -EPERM);
    assert(hearth_rename(NULL, &docs, &name, &outside, &name, 0, 0) == -EACCES);
    assert(hearth_rename(NULL, &outside, &name, &docs, &name, 0, 0) == -EACCES);
    assert(hearth_rename(NULL, &outside, &name, &outside, &folder, 0, 0) == -EACCES);
    assert(!hearth_rename(NULL, &outside, &name, &outside, &name, 0, 0));
    folder.d_name.name = (unsigned char *)".config";
    assert(hearth_rename(NULL, &outside, &folder, &outside, &name, 0, 0) == -EACCES);
    struct path config = {.dentry="/data/test/.config"};
    assert(!hearth_unlink(NULL, &config, &name, 0));
    // Quarantine subtree must be protected against child unlink, truncate, write, and RENAME_EXCHANGE.
    struct path qdir = {.dentry="/data/test/.local/state/hearthav/quarantine/abc123"};
    struct path qpay = {.dentry="/data/test/.local/state/hearthav/quarantine/abc123/payload"};
    struct dentry pay = {.d_name.name=(unsigned char *)"payload"};
    struct file qfile = {.f_path=qpay};
    assert(hearth_unlink(NULL, &qdir, &pay, 0) == -EACCES);
    assert(hearth_truncate(NULL, &qpay, 0) == -EACCES);
    assert(hearth_file_truncate(NULL, &qfile, 0) == -EACCES);
    assert(hearth_rename(NULL, &outside, &name, &qdir, &pay, 2 /* RENAME_EXCHANGE */, 0) == -EACCES);
    assert(hearth_rename(NULL, &qdir, &pay, &outside, &name, 2 /* RENAME_EXCHANGE */, 0) == -EACCES);
}

static void hooks(void) {
    struct super_block sb = {.s_dev=7};
    struct inode image_inode = {.i_ino=55, .i_sb=&sb};
    struct file image = {.f_inode=&image_inode, .f_path.dentry="/usr/bin/test"};
    struct mm_struct mm = {.exe_file=&image};
    struct task_struct task = {.mm=&mm};
    task_ptr = &task;
    struct inode node = {.i_mode=IFREG};
    struct file file = {.f_mode=FMODE_READ, .f_inode=&node, .f_path.dentry="/data/test/Downloads/file"};
    struct linux_binprm bprm = {.file=&file};
    assert(hearth_open(NULL, &file, -EPERM) == -EPERM);
    assert(hearth_exec(NULL, &bprm, -EPERM) == -EPERM);
    assert(hearth_mmap(NULL, &file, 0, PROT_EXEC, 0, -EPERM) == -EPERM);
    assert(!hearth_mmap(NULL, NULL, 0, PROT_EXEC, 0, 0));
    probe_failed = 1;
    assert(hearth_mmap(NULL, &file, 0, PROT_EXEC, 0, 0) == -EACCES);
    uid++;
    assert(!hearth_mmap(NULL, &file, 0, PROT_EXEC, 0, 0));
    uid--;
    probe_failed = 0;
    assert(!hearth_mmap(NULL, &file, 0, 1, 0, 0));
    assert(hearth_mmap(NULL, &file, 0, PROT_EXEC|1, 0, 0) == -EACCES);
    assert(hearth_exec(NULL, &bprm, 0) == -EACCES);
    assert(!hearth_open(NULL, &file, 0));
    uid++;
    pid = 42;
    assert(!hearth_exec(NULL, &bprm, 0));
    assert(!hearth_open(NULL, &file, 0) && seen == OBSERVED_OPEN);
    assert(!hearth_mmap(NULL, &file, 0, PROT_EXEC, 0, 0));
    assert(seen == (OBSERVED_OPEN|OBSERVED_MMAP));
    uid--;
    pid = 12;
    char *outside[] = {"/data/test/Downloads", "/data/test/Downloads2/file", "/data/test/.ssh-old/secret",
                       "/data/test2/.aws/config", "/data/test/data/Documents/report", "/usr/bin/tool"};
    for (size_t i=0; i<sizeof(outside)/sizeof(*outside); i++) {
        file.f_path.dentry = outside[i];
        assert(!hearth_open(NULL, &file, 0) && !hearth_exec(NULL, &bprm, 0));
    }
    char *protected[] = {"/data/test/.aws/config", "/data/test/.kube/config",
                         "/data/test/.gnupg/private-keys-v1.d/secret", "/data/test/.mozilla/firefox/a/key4.db",
                         "/data/test/.config/chromium/Default/Cookies", "/data/test/.config/google-chrome/a",
                         "/data/test/.config/BraveSoftware/Brave-Browser/a"};
    rule.grants[0] = (struct grant){.rights=SCOPE_BIT(SSH), .dev=7, .ino=55};
    aliases_and_depth();
    grant_integrity();
    for (size_t i=0; i<sizeof(protected)/sizeof(*protected); i++) {
        file.f_path.dentry = protected[i];
        assert(hearth_open(NULL, &file, 0) == -EACCES);
    }
    file.f_path.dentry = "/data/test/.ssh/private";
    assert(!hearth_open(NULL, &file, 0));
    sb.s_dev++;
    assert(hearth_open(NULL, &file, 0) == -EACCES);
    sb.s_dev--;
    image_inode.i_ino++;
    assert(hearth_open(NULL, &file, 0) == -EACCES);
    task.mm = NULL;
    assert(hearth_open(NULL, &file, 0) == -EACCES);
    task.mm = &mm;
    file.f_path.dentry = "/data/test/Documents/subtree/report";
    assert(!hearth_open(NULL, &file, 0));
    file.f_flags = O_TRUNC;
    assert(hearth_open(NULL, &file, 0) == -EACCES);
    file.f_flags = 0;
    file.f_mode = FMODE_WRITE;
    assert(hearth_open(NULL, &file, 0) == -EACCES);
    file.f_mode |= FMODE_READ;
    assert(hearth_open(NULL, &file, 0) == -EACCES);
    mutations();
    rule.grants[MAX_GRANTS-1] = (struct grant){.rights=SCOPE_BIT(DOCUMENTS), .dev=7, .ino=56};
    assert(!hearth_open(NULL, &file, 0));
    file.f_path.dentry = NULL;
    assert(hearth_open(NULL, &file, 0) == -EACCES);
    assert(hearth_exec(NULL, &bprm, 0) == -EACCES);
    rule.core = 0;
    file.f_path.dentry = "/data/test/.ssh/private";
    assert(!hearth_open(NULL, &file, 0));
    file.f_path.dentry = "/data/test/Downloads/file";
    assert(!hearth_open(NULL, &file, 0));
    strcpy(rule.readers[0].name, "/usr/bin/test");
    assert(hearth_open(NULL, &file, 0) == -EACCES);
    assert(hearth_exec(NULL, &bprm, 0) == -EACCES);
}

static void btrfs_and_userns_mounts(void) {
    // V2-035 / RV-B-03: Btrfs subvolume anon_dev matches userspace stat.st_dev
    // both via CO-RE fallback and via runtime userspace-populated btrfs_layout offsets.
    struct super_block btrfs_sb = {.s_dev = 10, .s_magic = BTRFS_SUPER_MAGIC};
    struct btrfs_root___hearth subvol_root = {.anon_dev = 77};
    struct btrfs_inode___hearth bi = {
        .root = &subvol_root,
        .vfs_inode = {.i_ino = 55, .i_sb = &btrfs_sb, .i_mode = IFREG},
    };
    btrfs_cfg = (struct btrfs_layout){0};
    assert(inode_dev_id(&bi.vfs_inode) == 77);
    subvol_root.anon_dev = 0;
    assert(inode_dev_id(&bi.vfs_inode) == 10);
    subvol_root.anon_dev = 77;
    btrfs_sb.s_magic = 0xef53; // EXT4
    assert(inode_dev_id(&bi.vfs_inode) == 10);
    btrfs_sb.s_magic = BTRFS_SUPER_MAGIC;

    // RV-B-03: Runtime btrfs_layout offsets (simulating modular Btrfs kernel structs).
    struct custom_btrfs_root { char pad[72]; __u32 anon_dev; };
    struct custom_btrfs_inode { char pad1[40]; struct custom_btrfs_root *root; char pad2[88]; struct inode vfs_inode; };
    struct custom_btrfs_root croot = {.anon_dev = 133};
    struct custom_btrfs_inode cbi = {
        .root = &croot,
        .vfs_inode = {.i_ino = 55, .i_sb = &btrfs_sb, .i_mode = IFREG},
    };
    btrfs_cfg = (struct btrfs_layout){
        .vfs_inode_off = __builtin_offsetof(struct custom_btrfs_inode, vfs_inode),
        .root_off = __builtin_offsetof(struct custom_btrfs_inode, root),
        .anon_dev_off = __builtin_offsetof(struct custom_btrfs_root, anon_dev),
        .valid = 1,
    };
    assert(inode_dev_id(&cbi.vfs_inode) == 133);
    croot.anon_dev = 0;
    assert(inode_dev_id(&cbi.vfs_inode) == 10);
    croot.anon_dev = 133;
    btrfs_cfg = (struct btrfs_layout){0};

    // RV-B-01 & RV-B-02: Child userns mounts and Btrfs subvolume safety.
    rule = (struct policy){
        .uid = 1200, .loader = 42, .core = 1,
        .home = "/home/alice/", .home_len = 12,
        .home_ino = 1001, .home_dev = 7,
    };
    struct user_namespace init_uns = {.level = 0};
    struct user_namespace child_uns = {.level = 1};
    struct mnt_namespace init_mns = {.user_ns = &init_uns};
    struct mnt_namespace child_mns = {.user_ns = &child_uns};
    struct nsproxy nsp = {.mnt_ns = &init_mns};
    struct cred cred = {.uid.val = 1200, .user_ns = &init_uns};
    struct file img = {.f_inode = &bi.vfs_inode, .f_path.dentry = "/usr/bin/cat"};
    struct mm_struct mm = {.exe_file = &img};
    struct task_struct task = {.mm = &mm, .real_cred = &cred, .cred = &cred, .nsproxy = &nsp};
    task_ptr = &task;
    uid = 1200;

    // Grant bound to Btrfs anon_dev=77 works on Btrfs subvolume.
    rule.grants[0] = (struct grant){.rights = SCOPE_BIT(SSH), .dev = 77, .ino = 55};
    struct inode target_inode = {.i_mode = IFREG, .i_sb = &btrfs_sb};
    struct file ssh_file = {.f_mode = FMODE_READ, .f_inode = &target_inode, .f_path.dentry = "/home/alice/.ssh/id_rsa"};
    assert(!hearth_open(NULL, &ssh_file, 0));
    rule.grants[0].dev = 10; // s_dev mismatch must deny
    assert(hearth_open(NULL, &ssh_file, 0) == -EACCES);
    rule.grants[0] = (struct grant){0};

    // Build anchored dentry hierarchy: / -> home -> alice (home_ino=1001, dev=7) -> ...
    struct dentry sb_root = {.d_name.name = (unsigned char *)"/"};
    sb_root.d_parent = &sb_root;
    struct super_block ext_sb = {.s_dev = 7, .s_root = &sb_root};
    struct inode root_dir_inode = {.i_ino = 2, .i_uid.val = 0, .i_sb = &ext_sb};
    struct inode home_inode = {.i_ino = 1001, .i_uid.val = 1200, .i_sb = &ext_sb};
    struct inode user_dir_inode = {.i_ino = 2001, .i_uid.val = 1200, .i_sb = &ext_sb};
    struct inode bind_inode = {.i_ino = 3001, .i_mode = IFREG, .i_uid.val = 1200, .i_sb = &ext_sb};
    sb_root.d_inode = &root_dir_inode;
    struct dentry home_parent = {.d_parent = &sb_root, .d_name.name = (unsigned char *)"home", .d_inode = &root_dir_inode};
    struct dentry alice_dir = {.d_parent = &home_parent, .d_name.name = (unsigned char *)"alice", .d_inode = &home_inode};
    struct dentry ssh_dir = {.d_parent = &alice_dir, .d_name.name = (unsigned char *)".ssh", .d_inode = &user_dir_inode};
    struct dentry ssh_key = {.d_parent = &ssh_dir, .d_name.name = (unsigned char *)"id_rsa", .d_inode = &bind_inode};
    struct dentry docs_dir = {.d_parent = &alice_dir, .d_name.name = (unsigned char *)"Documents", .d_inode = &user_dir_inode};
    struct dentry doc_file = {.d_parent = &docs_dir, .d_name.name = (unsigned char *)"report.txt", .d_inode = &bind_inode};
    struct dentry dl_dir = {.d_parent = &alice_dir, .d_name.name = (unsigned char *)"Downloads", .d_inode = &user_dir_inode};
    struct dentry dl_bin = {.d_parent = &dl_dir, .d_name.name = (unsigned char *)"payload", .d_inode = &bind_inode};
    struct dentry work_dir = {.d_parent = &alice_dir, .d_name.name = (unsigned char *)"work", .d_inode = &user_dir_inode};
    struct dentry work_file = {.d_parent = &work_dir, .d_name.name = (unsigned char *)"ok.txt", .d_inode = &bind_inode};

    // RV-B-01 + QS-1D: Init userns mounts (including xdg-document-portal fuse.portal) allowed;
    // child userns allows tmpfs/proc/devpts/MS_PRIVATE/benign bind (including /run/user/1200/doc),
    // denies overlay, unprivileged FUSE (fuse / fuse.* / FUSE_SUPER_MAGIC), and MS_BIND/MS_MOVE/
    // move_mount of protected scopes (Downloads, .ssh, Documents).
    assert(!hearth_sb_mount(NULL, NULL, NULL, "overlay", 0, NULL, 0));
    assert(!hearth_sb_mount(NULL, "portal", NULL, "fuse.portal", 0, NULL, 0));
    cred.user_ns = &child_uns;
    assert(!hearth_sb_mount(NULL, "tmpfs", NULL, "tmpfs", 0, NULL, 0));
    assert(!hearth_sb_mount(NULL, "proc", NULL, "proc", 0, NULL, 0));
    assert(!hearth_sb_mount(NULL, "devpts", NULL, "devpts", 0, NULL, 0));
    assert(!hearth_sb_mount(NULL, "/run/user/1200/doc", NULL, NULL, MS_BIND, NULL, 0));
    assert(hearth_sb_mount(NULL, "fuse", NULL, "fuse", 0, NULL, 0) == -EACCES);
    assert(hearth_sb_mount(NULL, "portal", NULL, "fuse.portal", 0, NULL, 0) == -EACCES);
    assert(hearth_sb_mount(NULL, "fuseovl", NULL, "fuse.overlayfs", 0, NULL, 0) == -EACCES);
    assert(!hearth_sb_mount(NULL, NULL, NULL, NULL, MS_PRIVATE, NULL, 0));
    assert(!hearth_sb_mount(NULL, NULL, NULL, NULL, MS_REMOUNT | MS_BIND, NULL, 0));
    assert(!hearth_sb_mount(NULL, "/home/alice/work", NULL, NULL, MS_BIND, NULL, 0));
    assert(!hearth_sb_mount(NULL, "/tmp/.X11-unix", NULL, NULL, MS_BIND, NULL, 0));
    assert(!hearth_sb_mount(NULL, "/usr/lib64/firefox", NULL, NULL, MS_BIND, NULL, 0));
    assert(hearth_sb_mount(NULL, "overlay", NULL, "overlay", 0, NULL, 0) == -EACCES);
    assert(hearth_sb_mount(NULL, "/home/alice/Downloads", NULL, NULL, MS_BIND, NULL, 0) == -EACCES);
    assert(hearth_sb_mount(NULL, "/home/alice/.ssh", NULL, NULL, MS_BIND, NULL, 0) == -EACCES);
    assert(hearth_sb_mount(NULL, "/home/alice/Documents", NULL, NULL, MS_MOVE, NULL, 0) == -EACCES);
    assert(hearth_sb_mount(NULL, "/home/alice/work/../.ssh", NULL, NULL, MS_BIND, NULL, 0) == -EACCES);
    assert(hearth_sb_mount(NULL, ".ssh", NULL, NULL, MS_BIND, NULL, 0) == -EACCES);
    assert(hearth_sb_mount(NULL, "overlay", NULL, "overlay", 0, NULL, -EPERM) == -EPERM);
    // move_mount: allow tmpfs / work, deny overlay / Downloads / .ssh.
    struct super_block ovl_sb = {.s_dev = 9, .s_magic = OVERLAYFS_SUPER_MAGIC};
    struct inode ovl_inode = {.i_ino = 1, .i_sb = &ovl_sb};
    struct dentry ovl_root = {.d_name.name = (unsigned char *)"/", .d_inode = &ovl_inode};
    ovl_root.d_parent = &ovl_root;
    struct super_block tmp_sb = {.s_dev = 8, .s_magic = 0x01021994};
    struct inode tmp_inode = {.i_ino = 1, .i_sb = &tmp_sb};
    struct dentry tmp_root = {.d_name.name = (unsigned char *)"/", .d_inode = &tmp_inode};
    tmp_root.d_parent = &tmp_root;
    struct path from_tmp = {.dentry = &tmp_root};
    struct path from_ovl = {.dentry = &ovl_root};
    struct path from_dl = {.dentry = &dl_dir};
    struct path from_ssh = {.dentry = &ssh_dir};
    struct path from_work = {.dentry = &work_dir};
    struct super_block fuse_sb = {.s_dev = 11, .s_magic = FUSE_SUPER_MAGIC};
    struct inode fuse_inode = {.i_ino = 1, .i_sb = &fuse_sb};
    struct dentry fuse_root = {.d_name.name = (unsigned char *)"/", .d_inode = &fuse_inode};
    fuse_root.d_parent = &fuse_root;
    struct path from_fuse = {.dentry = &fuse_root};
    assert(!hearth_move_mount(NULL, &from_tmp, NULL, 0));
    assert(!hearth_move_mount(NULL, &from_work, NULL, 0));
    assert(hearth_move_mount(NULL, &from_ovl, NULL, 0) == -EACCES);
    assert(hearth_move_mount(NULL, &from_fuse, NULL, 0) == -EACCES);
    assert(hearth_move_mount(NULL, &from_dl, NULL, 0) == -EACCES);
    assert(hearth_move_mount(NULL, &from_ssh, NULL, 0) == -EACCES);
    uid = 1201; // non-enrolled UID unaffected
    assert(!hearth_sb_mount(NULL, "overlay", NULL, "overlay", 0, NULL, 0));
    uid = 1200;
    cred.user_ns = &init_uns;
    nsp.mnt_ns = &child_mns;
    assert(hearth_sb_mount(NULL, "overlay", NULL, "overlay", 0, NULL, 0) == -EACCES);
    assert(!hearth_sb_mount(NULL, "tmpfs", NULL, "tmpfs", 0, NULL, 0));
    nsp.mnt_ns = &init_mns;

    // RV-B-02: Fedora Btrfs subvol=root and subvol=home MUST NOT trigger false positives!
    struct dentry btrfs_sroot = {.d_name.name = (unsigned char *)"/"};
    btrfs_sroot.d_parent = &btrfs_sroot;
    btrfs_sb.s_root = &btrfs_sroot;
    struct inode subvol_root_inode = {.i_ino = BTRFS_FIRST_FREE_OBJECTID, .i_uid.val = 0, .i_sb = &btrfs_sb};
    struct inode subvol_home_inode = {.i_ino = BTRFS_FIRST_FREE_OBJECTID, .i_uid.val = 1200, .i_sb = &btrfs_sb};
    struct dentry subvol_root_d = {.d_parent = &btrfs_sroot, .d_name.name = (unsigned char *)"root", .d_inode = &subvol_root_inode};
    struct dentry usr_d = {.d_parent = &subvol_root_d, .d_name.name = (unsigned char *)"usr", .d_inode = &root_dir_inode};
    struct dentry lib64_d = {.d_parent = &usr_d, .d_name.name = (unsigned char *)"lib64", .d_inode = &root_dir_inode};
    struct dentry ff_d = {.d_parent = &lib64_d, .d_name.name = (unsigned char *)"firefox", .d_inode = &root_dir_inode};
    struct dentry libxul_d = {.d_parent = &ff_d, .d_name.name = (unsigned char *)"libxul.so"};
    struct dentry bin_d = {.d_parent = &usr_d, .d_name.name = (unsigned char *)"bin", .d_inode = &root_dir_inode};
    struct dentry gh_d = {.d_parent = &bin_d, .d_name.name = (unsigned char *)"gh"};
    struct inode sys_lib_inode = {.i_ino = 4001, .i_mode = IFREG, .i_uid.val = 0, .i_sb = &btrfs_sb};
    libxul_d.d_inode = &sys_lib_inode;
    gh_d.d_inode = &sys_lib_inode;
    struct vfsmount btrfs_root_mnt = {.mnt_root = &subvol_root_d};
    struct file ff_file = {.f_mode = FMODE_READ, .f_inode = &sys_lib_inode, .f_path = {.mnt = &btrfs_root_mnt, .dentry = &libxul_d}};
    struct file gh_file = {.f_mode = FMODE_READ, .f_inode = &sys_lib_inode, .f_path = {.mnt = &btrfs_root_mnt, .dentry = &gh_d}};
    assert(is_subtree_bind(&ff_file.f_path, &sys_lib_inode, 1200) == 0);
    d_path_override = "/usr/lib64/firefox/libxul.so";
    assert(!hearth_open(NULL, &ff_file, 0));
    cred.user_ns = &child_uns;
    assert(!hearth_open(NULL, &ff_file, 0));
    d_path_override = "/usr/bin/gh";
    assert(!hearth_open(NULL, &gh_file, 0));
    cred.user_ns = &init_uns;
    assert(!hearth_open(NULL, &gh_file, 0));

    // Fedora Btrfs subvol=home: ~/src/systemd/unit.c and ~/src/Documents/notes.md MUST be ALLOWED!
    struct dentry subvol_home_d = {.d_parent = &btrfs_sroot, .d_name.name = (unsigned char *)"home", .d_inode = &subvol_home_inode};
    struct vfsmount btrfs_home_mnt = {.mnt_root = &subvol_home_d};
    struct dentry src_d = {.d_parent = &alice_dir, .d_name.name = (unsigned char *)"src", .d_inode = &user_dir_inode};
    struct dentry src_systemd_d = {.d_parent = &src_d, .d_name.name = (unsigned char *)"systemd", .d_inode = &user_dir_inode};
    struct dentry unit_c = {.d_parent = &src_systemd_d, .d_name.name = (unsigned char *)"unit.c", .d_inode = &bind_inode};
    struct dentry src_docs_d = {.d_parent = &src_d, .d_name.name = (unsigned char *)"Documents", .d_inode = &user_dir_inode};
    struct dentry notes_md = {.d_parent = &src_docs_d, .d_name.name = (unsigned char *)"notes.md", .d_inode = &bind_inode};
    struct file src_unit_file = {.f_mode = FMODE_WRITE, .f_inode = &bind_inode, .f_path = {.mnt = &btrfs_home_mnt, .dentry = &unit_c}};
    struct file src_notes_file = {.f_mode = FMODE_WRITE, .f_inode = &bind_inode, .f_path = {.mnt = &btrfs_home_mnt, .dentry = &notes_md}};
    assert(is_subtree_bind(&src_unit_file.f_path, &sys_lib_inode, 1200) == 0);
    d_path_override = "/home/alice/src/systemd/unit.c";
    assert(!hearth_open(NULL, &src_unit_file, 0));
    cred.user_ns = &child_uns;
    assert(!hearth_open(NULL, &src_unit_file, 0));
    d_path_override = "/home/alice/src/Documents/notes.md";
    assert(!hearth_open(NULL, &src_notes_file, 0));
    cred.user_ns = &init_uns;
    assert(!hearth_open(NULL, &src_notes_file, 0));

    // User subtree bind mount (mnt_root != s_root, mnt_uid == uid, ino != 256) STILL denies protected scopes!
    struct vfsmount bind_mnt = {.mnt_root = &ssh_dir};
    struct file bind_file = {
        .f_mode = FMODE_READ,
        .f_inode = &bind_inode,
        .f_path = {.mnt = &bind_mnt, .dentry = &ssh_key},
    };
    assert(is_subtree_bind(&bind_file.f_path, &bind_inode, 1200) == 1);
    d_path_override = "/tmp/exfil/id_rsa";
    assert(hearth_open(NULL, &bind_file, 0) == -EACCES);
    bind_mnt.mnt_root = &docs_dir;
    bind_file.f_path.dentry = &doc_file;
    bind_file.f_mode = FMODE_WRITE;
    assert(hearth_open(NULL, &bind_file, 0) == -EACCES);
    struct path bind_docs_dir = {.mnt = &bind_mnt, .dentry = &docs_dir};
    assert(hearth_unlink(NULL, &bind_docs_dir, &doc_file, 0) == -EACCES);
    bind_mnt.mnt_root = &dl_dir;
    bind_file.f_path.dentry = &dl_bin;
    bind_file.f_mode = FMODE_READ;
    struct linux_binprm bind_bprm = {.file = &bind_file};
    assert(hearth_exec(NULL, &bind_bprm, 0) == -EACCES);
    // Innocent user bind-mounted work file is allowed!
    bind_mnt.mnt_root = &work_dir;
    bind_file.f_path.dentry = &work_file;
    assert(!hearth_open(NULL, &bind_file, 0));
    // Child userns with whole-fs mount (mnt_root == s_root) STILL catches bind-mounted .ssh!
    struct vfsmount root_mnt = {.mnt_root = &sb_root};
    struct path normal_path = {.mnt = &root_mnt, .dentry = &ssh_key};
    assert(is_subtree_bind(&normal_path, &bind_inode, 1200) == 0);
    bind_file.f_path = normal_path;
    cred.user_ns = &child_uns;
    assert(hearth_open(NULL, &bind_file, 0) == -EACCES);
    cred.user_ns = &init_uns;

    // C3: Bind-mounted symlink/file under an overlong (>4096 B) mountpoint MUST fail closed
    // via resolve_home_alias() before ancestry_cross_mount() jumps past .ssh.
    static char overlong_mp[4200];
    memset(overlong_mp, 'a', sizeof(overlong_mp) - 1);
    overlong_mp[0] = '/';
    overlong_mp[sizeof(overlong_mp) - 1] = '\0';
    struct dentry outer_root = {.d_name.name = (unsigned char *)"/"};
    outer_root.d_parent = &outer_root;
    struct mount outer_m = {.mnt = {.mnt_root = &outer_root}, .mnt_mountpoint = &outer_root};
    outer_m.mnt_parent = &outer_m;
    struct dentry deep_mp = {.d_parent = &outer_root, .d_name.name = (unsigned char *)"innocent"};
    struct mount bind_m = {
        .mnt = {.mnt_root = &ssh_key},
        .mnt_mountpoint = &deep_mp,
        .mnt_parent = &outer_m,
    };
    struct fs_struct *saved_fs = task.fs;
    struct fs_struct overlong_fs = {.root = {.mnt = &outer_m.mnt, .dentry = &outer_root}};
    task.fs = &overlong_fs;
    struct file overlong_ssh = {
        .f_mode = FMODE_READ,
        .f_inode = &bind_inode,
        .f_path = {.mnt = &bind_m.mnt, .dentry = &ssh_key},
    };
    d_path_override = overlong_mp;
    assert(hearth_open(NULL, &overlong_ssh, 0) == -EACCES);
    assert(hearth_file_truncate(NULL, &overlong_ssh, 0) == -EACCES);
    struct path overlong_dir = {.mnt = &bind_m.mnt, .dentry = &ssh_dir};
    bind_m.mnt.mnt_root = &ssh_dir;
    assert(hearth_unlink(NULL, &overlong_dir, &ssh_key, 0) == -EACCES);
    // Child userns with overlong path and same mount also resolves alias before ancestry.
    bind_file.f_path = (struct path){.mnt = &outer_m.mnt, .dentry = &ssh_key};
    cred.user_ns = &child_uns;
    assert(hearth_open(NULL, &bind_file, 0) == -EACCES);
    assert(hearth_file_truncate(NULL, &bind_file, 0) == -EACCES);
    cred.user_ns = &init_uns;
    task.fs = saved_fs;
    d_path_override = NULL;

    // H5: Hardlink (LINK) against newly added protected component names MUST return DENY.
    struct dentry cargo_d = {.d_parent = &alice_dir, .d_name.name = (unsigned char *)".cargo", .d_inode = &user_dir_inode};
    struct dentry cargo_cred = {.d_parent = &cargo_d, .d_name.name = (unsigned char *)"credentials", .d_inode = &bind_inode};
    struct dentry cursor_d = {.d_parent = &alice_dir, .d_name.name = (unsigned char *)".cursor", .d_inode = &user_dir_inode};
    struct dentry cursor_mcp = {.d_parent = &cursor_d, .d_name.name = (unsigned char *)"mcp.json", .d_inode = &bind_inode};
    struct dentry h5_local = {.d_parent = &alice_dir, .d_name.name = (unsigned char *)".local", .d_inode = &user_dir_inode};
    struct dentry h5_share = {.d_parent = &h5_local, .d_name.name = (unsigned char *)"share", .d_inode = &user_dir_inode};
    struct dentry h5_apps = {.d_parent = &h5_share, .d_name.name = (unsigned char *)"applications", .d_inode = &user_dir_inode};
    struct dentry h5_desktop = {.d_parent = &h5_apps, .d_name.name = (unsigned char *)"x.desktop", .d_inode = &bind_inode};
    struct path h5_outside = {.dentry = "/home/alice/work"};
    struct dentry h5_dest = {.d_name.name = (unsigned char *)"stolen"};
    assert(ancestry(&cargo_cred, LINK) == DEVELOPER);
    assert(hearth_link(NULL, &cargo_cred, &h5_outside, &h5_dest, 0) == -EACCES);
    assert(ancestry(&cursor_mcp, LINK) == STARTUP);
    assert(hearth_link(NULL, &cursor_mcp, &h5_outside, &h5_dest, 0) == -EACCES);
    assert(ancestry(&h5_desktop, LINK) == STARTUP);
    assert(hearth_link(NULL, &h5_desktop, &h5_outside, &h5_dest, 0) == -EACCES);
}

int main(void) {
    grants();
    scoped_paths();
    hooks();
    btrfs_and_userns_mounts();
    puts("LSM offline policy and loader configuration tests passed.");
}
