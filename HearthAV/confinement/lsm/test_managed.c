// SPDX-License-Identifier: GPL-2.0-only
// Exercise the unified CO-RE gate with simulated files, maps and helper results.
// No kernel hooks, real protected paths or executable fixtures are needed.
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/types.h>
#include <string.h>
#include <sys/mman.h>

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunknown-pragmas"
#ifdef __clang__
#pragma clang diagnostic ignored "-Wunknown-attributes"
#endif
#define bpf_probe_read_kernel(buf,n,p) (memcpy((buf),(p),(n)),0)
#include "../../core/bpf/include/core_types.h"

#define HEARTH_MANAGED_GATE_TEST
#define __noinline __attribute__((noinline))
#define __ksym
#define __weak
#define __type(name,t) int name
#define __uint(name,n) int name
#define SEC(name)
#define CONFIG(name,k,v,n) int name
#define BPF_PROG(name,...) name(void *ctx, __VA_ARGS__)
#define bpf_ksym_exists(name) path_kfunc
#define bpf_core_field_exists(type,field) 1
#define bpf_get_current_task_btf() (&current_task)
#define bpf_get_current_uid_gid() current_uid
#define isolated() 0
#define refuse(kind,scope) (-EPERM)
#define observe(value) ((void)(value))
enum { OTHER, STARTUP = 4 }; // Sensor labels differ from gate scopes.
static int path_kfunc = 1;
static struct task_struct current_task;
static __u32 current_uid = 1000;
static long bpf_d_path(const struct path *, char *, unsigned);
static long bpf_probe_read_kernel_str(void *, unsigned, const void *);
static void *bpf_map_lookup_elem(void *, const void *);
#include "../../core/bpf/gate.bpf.c"
#pragma GCC diagnostic pop

static const struct policy enrolled = {
    .uid = 1000, .core = 1, .home = "/home/test/", .home_len = 11,
    .readers = {
        [0] = {1, 7, "/usr/bin/bash"},
        [7] = {8, 7, "/usr/bin/python3.14"},
    },
    .home_ino = 500, .home_dev = 7,
};
static struct policy policy;
static struct btrfs_layout btrfs_cfg;
static struct buffer buf;
static struct totals hits;
static struct dentry root = {.d_parent = &root, .d_name.name = (void *)"/"};
static struct dentry parent = {.d_parent = &root, .d_name.name = (void *)"work"};
static struct dentry target = {.d_parent = &parent, .d_name.name = (void *)"file"};
static struct super_block disk = {.s_dev = 7};
static struct inode backing = {.i_mode = 0100644, .i_uid.val = 1000, .i_nlink = 1};
static struct inode program = {.i_ino = 8, .i_sb = &disk};
static struct file data = {.f_inode = &backing, .f_path.dentry = &target, .f_mode = FMODE_READ};
static struct file image = {.f_inode = &program};
static struct linux_binprm launch = {.file = &data};
static struct vm_area_struct vma = {.vm_file = &data};
static const char *path, *image_path = "/usr/bin/alternative";
static struct path src_dir_path, dst_dir_path;
static const char *dst_path = "/home/test/work";

static long bpf_probe_read_kernel_str(void *out, unsigned size, const void *text) {
    if (!text) return -EFAULT;
    size_t n = strlen(text) + 1;
    if (n > size) return -ENAMETOOLONG;
    memcpy(out, text, n);
    return n;
}

static long bpf_d_path(const struct path *p, char *out, unsigned size) {
    const char *src = p == &image.f_path ? image_path :
                      p == &dst_dir_path ? dst_path : path;
    return bpf_probe_read_kernel_str(out, size, src);
}

int bpf_path_d_path(const struct path *p, char *out, unsigned long size) {
    return bpf_d_path(p, out, size);
}

static void *bpf_map_lookup_elem(void *map, const void *key) {
    if (map == &rules) return *(__u32 *)key == policy.uid ? &policy : NULL;
    if (map == &btrfs_layout) return &btrfs_cfg;
    if (map == &scratch) return &buf;
    if (map == &denials) {
        __u32 scope = *(__u32 *)key;
        assert(scope > 0 && scope < SCOPE_COUNT);
        return &hits.count[scope];
    }
    assert(map == &names);
    static struct { const char *name; __u32 scope; } entries[] = {
        {"Downloads", DOWNLOADS}, {"Desktop", HELD_COMPONENT},
        {"quarantine", HELD_COMPONENT}, {"media", HELD_COMPONENT},
        {"tmp", VOLATILE_COMPONENT}, {"shm", VOLATILE_COMPONENT},
        {".ssh", SSH}, {".gnupg", GNUPG}, {"Documents", DOCUMENTS},
        {".aws", CLOUD}, {"systemd", GATE_STARTUP},
        {"vivaldi", BROWSER}, {"microsoft-edge", BROWSER}, {".librewolf", BROWSER},
        {"autostart", GATE_STARTUP}, {".codex", GATE_STARTUP}, {".gemini", GATE_STARTUP},
#ifdef STATE_SECRET_COMPONENT
        {"hearthav", STATE_SECRET_COMPONENT}, {"hearthav-desktop", STATE_SECRET_COMPONENT},
#endif
    };
    for (size_t i = 0; i < sizeof(entries)/sizeof(*entries); i++)
        if (!strcmp(entries[i].name, key)) return &entries[i].scope;
    return NULL;
}

static void launch_result(int expected) {
    assert(hearth_exec(NULL, &launch, 0) == expected);
    assert(hearth_mmap(NULL, &data, 0, PROT_EXEC, 0, 0) == expected);
    assert(hearth_mprotect(NULL, &vma, 0, PROT_EXEC, 0) == expected);
}

static void held_files(void) {
    const char *trees[] = {
        "/home/test/Downloads/no-extension", "/home/test/Desktop/image.png",
        "/home/test/.local/state/hearthav/quarantine/id/file",
        "/media/card/file", "/run/media/test/share/file"
    };
    for (size_t i = 0; i < sizeof(trees)/sizeof(*trees); i++) {
        path = trees[i];
        launch_result(-EPERM);
        // Last slot, pinned alias, and a replaced image at its canonical path.
        assert(hearth_open(NULL, &data, 0) == -EPERM);
        program.i_ino = 99;
        image_path = "/usr/bin/python3.14";
        assert(hearth_open(NULL, &data, 0) == -EPERM);
        image_path = "/usr/bin/hearth-reader";
        assert(!hearth_open(NULL, &data, 0));
        launch_result(-EPERM);
        program.i_ino = 1;
        assert(hearth_open(NULL, &data, 0) == -EPERM);
        data.f_mode = FMODE_WRITE;
        // Quarantine subtree rejects unauthorized writes; Downloads/Desktop/media allow writes.
        assert(hearth_open(NULL, &data, 0) == (i == 2 ? -EPERM : 0));
        data.f_mode |= FMODE_READ;
        assert(hearth_open(NULL, &data, 0) == -EPERM);
        data.f_mode = FMODE_READ;
        program.i_ino = 8;
    }
    path = "/home/test/Downloads/item";
    assert(hearth_open(NULL, &data, -EIO) == -EIO);
    current_uid = 1001;
    assert(!hearth_open(NULL, &data, 0));
    launch_result(0);
    current_uid = 1000;
    memset(policy.readers, 0, sizeof(policy.readers));
    assert(!hearth_open(NULL, &data, 0));
    launch_result(-EPERM); // Earlier grant-only execution protection remains.
    path = "/home/test/Desktop/file";
    launch_result(0);
    policy = enrolled;
}

static void aliases(void) {
    path = "/home/test/work/file";
    parent.d_name.name = (void *)"Downloads";
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    program.i_ino = 99;
    launch_result(-EPERM);
    assert(!hearth_open(NULL, &data, 0));
    parent.d_name.name = (void *)"Desktop";
    path_kfunc = 0;
    backing.i_uid.val = 0;
    assert(hearth_mprotect(NULL, &vma, 0, PROT_EXEC, 0) == -EPERM);
    assert(hearth_link(NULL, &target, &data.f_path, &target, 0) == -EPERM);
    parent.d_name.name = (void *)"tmp";
    assert(hearth_mprotect(NULL, &vma, 0, PROT_EXEC, 0) == -EPERM);
    path_kfunc = 1;
    parent.d_name.name = (void *)"work";
    launch_result(0);
    backing.i_uid.val = 1000;
    launch_result(-EPERM);
    for (unsigned links = 0; links <= 2; links += 2) {
        backing.i_nlink = links;
        launch_result(-EPERM);
        assert(!hearth_open(NULL, &data, 0));
        program.i_ino = 8;
        // Ordinary O_TMPFILE reads outside held trees must still work.
        assert(hearth_open(NULL, &data, 0) == (links ? -EPERM : 0));
        program.i_ino = 99;
    }
    // Separate mounts (e.g. /usr, /home) must resolve across mount boundaries on Linux <= 6.17.
    struct mount root_m = {.mnt = {.mnt_root = &root}, .mnt_mountpoint = &root};
    root_m.mnt_parent = &root_m;
    struct dentry usr_mp = {.d_parent = &root, .d_name.name = (void *)"usr"};
    struct dentry usr_root = {.d_name.name = (void *)"/"};
    usr_root.d_parent = &usr_root;
    struct mount usr_m = {.mnt = {.mnt_root = &usr_root}, .mnt_mountpoint = &usr_mp, .mnt_parent = &root_m};
    struct dentry lib_dir = {.d_parent = &usr_root, .d_name.name = (void *)"lib"};
    struct dentry lib_so = {.d_parent = &lib_dir, .d_name.name = (void *)"libfoo.so"};
    struct file cross_file = {.f_inode = &backing, .f_path = {.mnt = &usr_m.mnt, .dentry = &lib_so}};
    struct vm_area_struct cross_vma = {.vm_file = &cross_file};
    current_task.fs->root.mnt = &root_m.mnt;
    path_kfunc = 0;
    backing.i_uid.val = 0;
    assert(!hearth_mprotect(NULL, &cross_vma, 0, PROT_EXEC, 0));
    lib_dir.d_name.name = (void *)"Downloads";
    assert(hearth_mprotect(NULL, &cross_vma, 0, PROT_EXEC, 0) == -EPERM);
    lib_dir.d_name.name = (void *)"lib";
    usr_m.mnt_parent = &usr_m; // detached mount fails closed
    assert(hearth_mprotect(NULL, &cross_vma, 0, PROT_EXEC, 0) == -EPERM);
    path_kfunc = 1;
    current_task.fs->root.mnt = NULL;
    backing.i_uid.val = 1000;

    program.i_ino = 8;
    backing.i_nlink = 1;
}

static void temporary_files(void) {
    const char *temps[] = {"/tmp/data", "/var/tmp/data", "/dev/shm/x", "/memfd:tmp (deleted)"};
    for (size_t i = 0; i < sizeof(temps)/sizeof(*temps); i++) {
        path = temps[i];
        assert(!hearth_open(NULL, &data, 0));
        program.i_ino = 99;
        launch_result(-EPERM);
        program.i_ino = 8;
    }
    const char *siblings[] = {
        "/tmpfiles/a", "/var/tmp2/a", "/media-old/card", "/run/media2/file",
        "/home/test/Downloads2/name", "/home/test/Desktop.old/file", "/usr/lib/libpython.so"
    };
    backing.i_uid.val = 0;
    for (size_t i = 0; i < sizeof(siblings)/sizeof(*siblings); i++) {
        path = siblings[i];
        assert(!hearth_open(NULL, &data, 0));
        launch_result(0);
    }
    backing.i_mode |= 0020;
    launch_result(-EPERM);
    backing.i_mode &= ~0020;
    backing.i_mode |= 0002;
    launch_result(-EPERM);
    backing.i_mode &= ~0002;
    backing.i_nlink = 0;
    launch_result(-EPERM);
    backing.i_nlink = 2;
    launch_result(0);
    backing.i_nlink = 1;
    assert(hearth_mmap(NULL, &data, 0, PROT_WRITE | PROT_EXEC, 0, 0) == -EPERM);
    // Managed mode enforces W^X on anonymous mappings even for ungranted processes,
    // while preserving non-writable anonymous RX for ungranted JIT runtimes.
    assert(hearth_mmap(NULL, NULL, 0, PROT_WRITE | PROT_EXEC, 0, 0) == -EPERM);
    struct vm_area_struct anon_vma = {0};
    assert(hearth_mprotect(NULL, &anon_vma, 0, PROT_WRITE | PROT_EXEC, 0) == -EPERM);
    assert(!hearth_mmap(NULL, NULL, 0, PROT_EXEC, 0, 0));
    assert(!hearth_mmap(NULL, NULL, 0, PROT_READ | PROT_EXEC, 0, 0));
    assert(!hearth_mprotect(NULL, &anon_vma, 0, PROT_READ | PROT_EXEC, 0));
    // Granted non-browser processes must still reject anonymous PROT_EXEC and RWX.
    program.i_ino = 99;
    policy.grants[0] = (struct grant){99, 7, SCOPE_BIT(SSH)};
    assert(hearth_mmap(NULL, NULL, 0, PROT_READ | PROT_EXEC, 0, 0) == -EPERM);
    assert(hearth_mprotect(NULL, &anon_vma, 0, PROT_READ | PROT_EXEC, 0) == -EPERM);
    assert(hearth_mmap(NULL, NULL, 0, PROT_WRITE | PROT_EXEC, 0, 0) == -EPERM);
    // Browser-only grant allows anonymous RX, denies anonymous RWX and mixed grants.
    policy.grants[0].rights = SCOPE_BIT(BROWSER);
    assert(!hearth_mmap(NULL, NULL, 0, PROT_READ | PROT_EXEC, 0, 0));
    assert(!hearth_mprotect(NULL, &anon_vma, 0, PROT_READ | PROT_EXEC, 0));
    assert(hearth_mmap(NULL, NULL, 0, PROT_WRITE | PROT_EXEC, 0, 0) == -EPERM);
    assert(hearth_mprotect(NULL, &anon_vma, 0, PROT_WRITE | PROT_EXEC, 0) == -EPERM);
    policy.grants[0].rights = SCOPE_BIT(BROWSER) | SCOPE_BIT(SSH);
    assert(hearth_mmap(NULL, NULL, 0, PROT_READ | PROT_EXEC, 0, 0) == -EPERM);
    policy = enrolled;
    program.i_ino = 8;
    backing.i_uid.val = 1000;
    path = "/home/test/work/plugin.so";
    assert(hearth_mmap(NULL, &data, 0, PROT_EXEC, 0, 0) == -EPERM);
    assert(hearth_mprotect(NULL, &vma, 0, PROT_EXEC, 0) == -EPERM);
    assert(!hearth_mmap(NULL, &data, 0, PROT_READ, 0, 0));
    assert(!hearth_open(NULL, &data, 0));
}

static void managed_renames(void) {
    struct dentry leaf = {.d_parent = &parent, .d_name.name = (void *)"evil.sh"};
    struct dentry dst_leaf = {.d_parent = &parent, .d_name.name = (void *)"moved.sh"};
    dst_path = "/home/test/work";

    // Ordinary processes cannot rename quarantined files.
    path = "/home/test/.local/state/hearthav/quarantine/id";
    program.i_ino = 99;
    image_path = "/usr/bin/mv";
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 0, 0) == -EPERM);
    program.i_ino = 8;
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 0, 0) == -EPERM);

    // Only the pinned, untraced native launcher can restore a payload,
    // without replacement, to a destination allowed by the file policy.
    policy.restorer = (struct grant){42, 7, 0};
    leaf.d_name.name = (void *)"payload";
    image_path = "/usr/lib/hearthav-core/hearth-desk";
    program.i_ino = 99;
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 1, 0) == -EPERM);
    program.i_ino = 42;
    assert(!hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 1, 0));
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 0, 0) == -EPERM);
    current_task.ptrace = 1;
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 1, 0) == -EPERM);
    current_task.ptrace = 0;
    dst_path = "/home/test/Documents";
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 1, 0) == -EPERM);
    dst_path = "/home/test/Downloads";
    leaf.d_name.name = (void *)"info.json";
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 1, 0) == -EPERM);
    leaf.d_name.name = (void *)"evil.sh";
    // RENAME_EXCHANGE (flags=2) must never escape quarantine or smuggle Downloads scripts.
    path = "/home/test/work";
    dst_path = "/home/test/.local/state/hearthav/quarantine/id";
    dst_leaf.d_name.name = (void *)"payload";
    program.i_ino = 99;
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 2, 0) == -EPERM);
    program.i_ino = 42; // Even the pinned restorer cannot RENAME_EXCHANGE quarantine payloads.
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 2, 0) == -EPERM);
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 3, 0) == -EPERM);
    dst_path = "/home/test/Downloads";
    dst_leaf.d_name.name = (void *)"stage2.py";
    program.i_ino = 8; // python3.14 interpreter smuggling via RENAME_EXCHANGE
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 2, 0) == -EPERM);
    dst_leaf.d_name.name = (void *)"moved.sh";
    // Quarantine child unlink and file_truncate are blocked for ungranted callers.
    path = "/home/test/.local/state/hearthav/quarantine/id";
    program.i_ino = 99;
    assert(hearth_unlink(NULL, &src_dir_path, &leaf, 0) == -EPERM);
    parent.d_name.name = (void *)"quarantine";
    assert(hearth_file_truncate(NULL, &data, 0) == -EPERM);
    parent.d_name.name = (void *)"work";
    assert(!hearth_file_truncate(NULL, &data, 0));
    policy = enrolled;

    // Moving a file INTO quarantine, writing info.json, and cleaning up after restore
    // work for the pinned restorer (RESTORE_PAYLOAD) without granting GATE_STARTUP,
    // while ungranted callers are blocked on all quarantine mutations.
    path = "/home/test/Downloads";
    dst_path = "/home/test/.local/state/hearthav/quarantine/id";
    program.i_ino = 99;
    image_path = "/usr/bin/hearth-ui";
    assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 0, 0) == -EPERM);
    policy.grants[0] = (struct grant){42, 7, RESTORE_PAYLOAD};
    program.i_ino = 42;
    assert(!hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 0, 0));
    path = "/home/test/.local/state/hearthav/quarantine/id/info.json";
    data.f_mode = FMODE_WRITE;
    assert(!hearth_open(NULL, &data, 0));
    data.f_mode = FMODE_READ;
    path = "/home/test/.local/state/hearthav/quarantine/id";
    assert(!hearth_unlink(NULL, &src_dir_path, &leaf, 0));
    assert(!hearth_rmdir(NULL, &src_dir_path, &leaf, 0));
    policy = enrolled;

    // Enrolled interpreters cannot smuggle files out of Downloads, Desktop or media.
    dst_path = "/home/test/work";
    const char *held_dirs[] = {
        "/home/test/Downloads", "/home/test/Desktop", "/media/usb", "/run/media/test/usb"
    };
    for (size_t i = 0; i < sizeof(held_dirs)/sizeof(*held_dirs); i++) {
        path = held_dirs[i];
        program.i_ino = 8; // python3.14
        assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 0, 0) == -EPERM);
        program.i_ino = 1; // bash
        assert(hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 0, 0) == -EPERM);
        // Non-interpreter file managers can still move normal user files out of Downloads/Desktop.
        program.i_ino = 99;
        image_path = "/usr/bin/mv";
        assert(!hearth_rename(NULL, &src_dir_path, &leaf, &dst_dir_path, &dst_leaf, 0, 0));
    }

    // Hardlinks from quarantine, Downloads, Desktop and media are all blocked.
    const char *link_parents[] = {"Downloads", "Desktop", "quarantine", "media"};
    path = "/home/test/work";
    for (size_t i = 0; i < sizeof(link_parents)/sizeof(*link_parents); i++) {
        parent.d_name.name = (void *)link_parents[i];
        assert(hearth_link(NULL, &target, &dst_dir_path, &dst_leaf, 0) == -EPERM);
    }
#ifdef STATE_SECRET_COMPONENT
    // RC-03: Hardlinks and file_truncate of ~/.local/state/hearthav/** secrets are blocked,
    // while ~/dev/hearthav/status.json stays allowed.
    struct dentry s_local = {.d_parent = &root, .d_name.name = (void *)".local"};
    struct dentry s_state = {.d_parent = &s_local, .d_name.name = (void *)"state"};
    struct dentry s_hav = {.d_parent = &s_state, .d_name.name = (void *)"hearthav"};
    struct dentry s_imm = {.d_parent = &s_hav, .d_name.name = (void *)"immune"};
    const char *state_sec[] = {"deception.key", "decoy-inodes.key", "decoy-inodes.json", "status.json", "immune.key"};
    for (size_t i = 0; i < sizeof(state_sec)/sizeof(*state_sec); i++) {
        struct dentry sf = {.d_parent = (i == 4) ? &s_imm : &s_hav, .d_name.name = (void *)state_sec[i]};
        assert(hearth_link(NULL, &sf, &dst_dir_path, &dst_leaf, 0) == -EPERM);
        struct file ft = {.f_inode = &backing, .f_path.dentry = &sf, .f_mode = FMODE_WRITE};
        assert(hearth_file_truncate(NULL, &ft, 0) == -EPERM);
    }
    struct dentry b_dev = {.d_parent = &root, .d_name.name = (void *)"dev"};
    struct dentry b_hav = {.d_parent = &b_dev, .d_name.name = (void *)"hearthav"};
    struct dentry b_st = {.d_parent = &b_hav, .d_name.name = (void *)"status.json"};
    assert(!hearth_link(NULL, &b_st, &dst_dir_path, &dst_leaf, 0));
    struct file bt = {.f_inode = &backing, .f_path.dentry = &b_st, .f_mode = FMODE_WRITE};
    assert(!hearth_file_truncate(NULL, &bt, 0));
#endif
    parent.d_name.name = (void *)"work";
    program.i_ino = 8;
    image_path = "/usr/bin/alternative";
}

static void scope_grants(void) {
    static const struct { const char *path; unsigned scope, mode; } cases[] = {
        {"/home/test/.ssh/config", SSH, FMODE_READ},
        {"/home/test/.gnupg/key", GNUPG, FMODE_READ},
        {"/home/test/.aws/keys", CLOUD, FMODE_READ},
        {"/home/test/.mozilla/firefox/profile", BROWSER, FMODE_READ},
        {"/home/test/snap/firefox/common/.mozilla/firefox/a/key4.db", BROWSER, FMODE_READ},
        {"/home/test/snap/chromium/common/chromium/Default/Cookies", BROWSER, FMODE_READ},
        {"/home/test/.var/app/org.mozilla.firefox/profile/key4.db", BROWSER, FMODE_READ},
        {"/home/test/.var/app/com.google.Chrome/Default/Cookies", BROWSER, FMODE_READ},
        {"/home/test/.var/app/com.brave.Browser/Default/Cookies", BROWSER, FMODE_READ},
        {"/home/test/.config/vivaldi/Default/Cookies", BROWSER, FMODE_READ},
        {"/home/test/.config/microsoft-edge/Default/Cookies", BROWSER, FMODE_READ},
        {"/home/test/.librewolf/default/key4.db", BROWSER, FMODE_READ},
        {"/home/test/Documents/item", DOCUMENTS, FMODE_WRITE},
        {"/home/test/.netrc", DEVELOPER, FMODE_READ},
        {"/home/test/.local/share/systemd/user/a", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.config/systemd/user/a.service", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.config/autostart/a.desktop", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.config/environment.d/99.conf", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/bin/helper", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.bashrc", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.zshrc", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.config/fish/config.fish", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.cursor/mcp.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.config/Code/User/mcp.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.config/Code/User/settings.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.mcp.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.codex/config.toml", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.gemini/settings.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/decoy-inodes.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/decoy-inodes.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/decoy-inodes.key", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/decoy-inodes.key", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/decoy-pred.sock", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/deception.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/deception.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/deception.key", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/deception.key", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/deception.ack", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/status.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/history.sqlite", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/history.sqlite-wal", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/history.sqlite-shm", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/history.sqlite-journal", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/preferences.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/immune/ledger.db", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/baseline-v1.key", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/baseline-v1.key", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/baseline-v1.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/baseline-v1.mac", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/relay.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/responder.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/startup.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/monitor.lock", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/immune.key", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/ledger.db", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/thaw.gen", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/authority.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/authority.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/authority-state.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav/authority-state.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/authority.lock", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav-desktop/authority.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav-desktop/status.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav-desktop/deception.json", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav-desktop/immune/immune.sock", GATE_STARTUP, FMODE_READ},
        {"/home/test/.local/state/hearthav-desktop/preferences.json", GATE_STARTUP, FMODE_WRITE},
    };
    program.i_ino = 99;
    for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); i++) {
        path = cases[i].path;
        data.f_mode = cases[i].mode;
        // The last grant tests the larger reader table's ABI boundary.
        policy.grants[MAX_GRANTS - 1] = (struct grant){99, 7, 0};
        assert(hearth_open(NULL, &data, 0) == -EPERM);
        policy.grants[MAX_GRANTS - 1].rights = SCOPE_BIT(cases[i].scope);
        assert(!hearth_open(NULL, &data, 0));
        current_task.ptrace = 1;
        assert(hearth_open(NULL, &data, 0) == -EPERM);
        current_task.ptrace = 0;
    }
    policy = enrolled;
    data.f_mode = FMODE_READ;
    static char deep[PATH_BYTES + 2];
    memset(deep, 'x', sizeof(deep) - 1);
    path = deep;
    parent.d_name.name = (void *)".aws";
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    parent.d_name.name = (void *)"systemd";
    assert(!hearth_open(NULL, &data, 0));
    data.f_mode = FMODE_WRITE;
    assert(hearth_open(NULL, &data, 0) == -EPERM);
}

static void btrfs_and_userns_bypass(void) {
    // V2-035 / RV-B-03: Btrfs subvolume anon_dev via CO-RE and runtime btrfs_layout map.
    struct super_block btrfs_sb = {.s_dev = 10, .s_magic = BTRFS_SUPER_MAGIC, .s_root = &root};
    struct btrfs_root___hearth subvol = {.anon_dev = 91};
    struct btrfs_inode___hearth bi = {
        .root = &subvol,
        .vfs_inode = {.i_ino = 55, .i_sb = &btrfs_sb, .i_mode = 0100755},
    };
    btrfs_cfg = (struct btrfs_layout){0};
    assert(inode_dev_id(&bi.vfs_inode) == 91);

    struct custom_btrfs_root { char pad[64]; __u32 anon_dev; };
    struct custom_btrfs_inode { char pad1[24]; struct custom_btrfs_root *root; char pad2[72]; struct inode vfs_inode; };
    struct custom_btrfs_root csubvol = {.anon_dev = 144};
    struct custom_btrfs_inode cbi = {
        .root = &csubvol,
        .vfs_inode = {.i_ino = 55, .i_sb = &btrfs_sb, .i_mode = 0100755},
    };
    btrfs_cfg = (struct btrfs_layout){
        .vfs_inode_off = __builtin_offsetof(struct custom_btrfs_inode, vfs_inode),
        .root_off = __builtin_offsetof(struct custom_btrfs_inode, root),
        .anon_dev_off = __builtin_offsetof(struct custom_btrfs_root, anon_dev),
        .valid = 1,
    };
    assert(inode_dev_id(&cbi.vfs_inode) == 144);
    btrfs_cfg = (struct btrfs_layout){0};

    struct file btrfs_img = {.f_inode = &bi.vfs_inode};
    struct mm_struct btrfs_mm = {.exe_file = &btrfs_img};
    struct mm_struct *saved_mm = current_task.mm;
    current_task.mm = &btrfs_mm;
    policy = enrolled;
    policy.grants[0] = (struct grant){.ino = 55, .dev = 91, .rights = SCOPE_BIT(SSH)};
    path = "/home/test/.ssh/id_rsa";
    data.f_mode = FMODE_READ;
    assert(!hearth_open(NULL, &data, 0));
    policy.grants[0].dev = 10; // s_dev mismatch must fail
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    current_task.mm = saved_mm;
    policy = enrolled;

    // Build anchored dentry tree: / -> home -> test (ino=500, dev=7) -> ...
    struct super_block ext_sb = {.s_dev = 7, .s_root = &root};
    struct inode root_dir_inode = {.i_ino = 2, .i_uid.val = 0, .i_sb = &ext_sb};
    struct inode home_inode = {.i_ino = 500, .i_uid.val = 1000, .i_sb = &ext_sb};
    struct inode user_dir_inode = {.i_ino = 600, .i_uid.val = 1000, .i_sb = &ext_sb};
    struct inode bind_inode = {.i_ino = 700, .i_mode = 0100755, .i_uid.val = 0, .i_nlink = 1, .i_sb = &ext_sb};
    root.d_inode = &root_dir_inode;
    struct dentry home_parent = {.d_parent = &root, .d_name.name = (void *)"home", .d_inode = &root_dir_inode};
    struct dentry test_home = {.d_parent = &home_parent, .d_name.name = (void *)"test", .d_inode = &home_inode};
    struct dentry ssh_dir = {.d_parent = &test_home, .d_name.name = (void *)".ssh", .d_inode = &user_dir_inode};
    struct dentry ssh_key = {.d_parent = &ssh_dir, .d_name.name = (void *)"id_rsa", .d_inode = &bind_inode};
    struct dentry docs_dir = {.d_parent = &test_home, .d_name.name = (void *)"Documents", .d_inode = &user_dir_inode};
    struct dentry doc_leaf = {.d_parent = &docs_dir, .d_name.name = (void *)"secret.doc", .d_inode = &bind_inode};
    struct dentry dl_dir = {.d_parent = &test_home, .d_name.name = (void *)"Downloads", .d_inode = &user_dir_inode};
    struct dentry dl_bin = {.d_parent = &dl_dir, .d_name.name = (void *)"payload", .d_inode = &bind_inode};
    struct dentry desk_dir = {.d_parent = &test_home, .d_name.name = (void *)"Desktop", .d_inode = &user_dir_inode};
    struct dentry desk_bin = {.d_parent = &desk_dir, .d_name.name = (void *)"drop", .d_inode = &bind_inode};
    struct dentry work_dir = {.d_parent = &test_home, .d_name.name = (void *)"work", .d_inode = &user_dir_inode};

    // RV-B-01: Child userns allows benign sandbox mounts (tmpfs, proc, fuse*, MS_PRIVATE,
    // benign MS_BIND including /tmp/.X11-unix) and denies overlay + protected MS_BIND/move_mount!
    struct user_namespace init_uns = {.level = 0};
    struct user_namespace child_uns = {.level = 1};
    struct mnt_namespace init_mns = {.user_ns = &init_uns};
    struct mnt_namespace child_mns = {.user_ns = &child_uns};
    struct nsproxy nsp = {.mnt_ns = &init_mns};
    struct cred cred = {.uid.val = 1000, .user_ns = &init_uns};
    current_task.cred = &cred;
    current_task.real_cred = &cred;
    current_task.nsproxy = &nsp;

    assert(!hearth_sb_mount(NULL, "overlay", NULL, "overlay", 0, NULL, 0));
    assert(!hearth_sb_mount(NULL, "portal", NULL, "fuse.portal", 0, NULL, 0));
    cred.user_ns = &child_uns;
    assert(!hearth_sb_mount(NULL, "tmpfs", NULL, "tmpfs", 0, NULL, 0));
    assert(!hearth_sb_mount(NULL, "proc", NULL, "proc", 0, NULL, 0));
    assert(!hearth_sb_mount(NULL, "devpts", NULL, "devpts", 0, NULL, 0));
    assert(!hearth_sb_mount(NULL, "/run/user/1000/doc", NULL, NULL, MS_BIND, NULL, 0));
    assert(hearth_sb_mount(NULL, "fuse", NULL, "fuse", 0, NULL, 0) == -EPERM);
    assert(hearth_sb_mount(NULL, "portal", NULL, "fuse.portal", 0, NULL, 0) == -EPERM);
    assert(hearth_sb_mount(NULL, "fuseovl", NULL, "fuse.overlayfs", 0, NULL, 0) == -EPERM);
    assert(!hearth_sb_mount(NULL, NULL, NULL, NULL, MS_PRIVATE, NULL, 0));
    assert(!hearth_sb_mount(NULL, "/tmp/.X11-unix", NULL, NULL, MS_BIND, NULL, 0));
    assert(!hearth_sb_mount(NULL, "/home/test/work", NULL, NULL, MS_BIND, NULL, 0));
    assert(hearth_sb_mount(NULL, "overlay", NULL, "overlay", 0, NULL, 0) == -EPERM);
    assert(hearth_sb_mount(NULL, "/home/test/Downloads", NULL, NULL, MS_BIND, NULL, 0) == -EPERM);
    assert(hearth_sb_mount(NULL, "/home/test/.ssh", NULL, NULL, MS_BIND, NULL, 0) == -EPERM);
    assert(hearth_sb_mount(NULL, "/home/test/Desktop", NULL, NULL, MS_BIND, NULL, 0) == -EPERM);
    assert(hearth_sb_mount(NULL, "/home/test/work/../Downloads", NULL, NULL, MS_BIND, NULL, 0) == -EPERM);
    // move_mount checks
    struct super_block ovl_sb = {.s_dev = 9, .s_magic = OVERLAYFS_SUPER_MAGIC};
    struct inode ovl_inode = {.i_ino = 1, .i_sb = &ovl_sb};
    struct dentry ovl_root = {.d_name.name = (void *)"/", .d_inode = &ovl_inode};
    ovl_root.d_parent = &ovl_root;
    struct super_block tmp_sb = {.s_dev = 8, .s_magic = 0x01021994};
    struct inode tmp_inode = {.i_ino = 1, .i_sb = &tmp_sb};
    struct dentry tmp_root = {.d_name.name = (void *)"/", .d_inode = &tmp_inode};
    tmp_root.d_parent = &tmp_root;
    struct path from_tmp = {.dentry = &tmp_root};
    struct path from_ovl = {.dentry = &ovl_root};
    struct path from_dl = {.dentry = &dl_dir};
    struct path from_ssh = {.dentry = &ssh_dir};
    struct path from_work = {.dentry = &work_dir};
    struct super_block fuse_sb = {.s_dev = 11, .s_magic = FUSE_SUPER_MAGIC};
    struct inode fuse_inode = {.i_ino = 1, .i_sb = &fuse_sb};
    struct dentry fuse_root = {.d_name.name = (void *)"/", .d_inode = &fuse_inode};
    fuse_root.d_parent = &fuse_root;
    struct path from_fuse = {.dentry = &fuse_root};
    assert(!hearth_move_mount(NULL, &from_tmp, NULL, 0));
    assert(!hearth_move_mount(NULL, &from_work, NULL, 0));
    assert(hearth_move_mount(NULL, &from_ovl, NULL, 0) == -EPERM);
    assert(hearth_move_mount(NULL, &from_fuse, NULL, 0) == -EPERM);
    assert(hearth_move_mount(NULL, &from_dl, NULL, 0) == -EPERM);
    assert(hearth_move_mount(NULL, &from_ssh, NULL, 0) == -EPERM);
    cred.user_ns = &init_uns;
    nsp.mnt_ns = &child_mns;
    assert(hearth_sb_mount(NULL, "overlay", NULL, "overlay", 0, NULL, 0) == -EPERM);
    assert(!hearth_sb_mount(NULL, "tmpfs", NULL, "tmpfs", 0, NULL, 0));
    nsp.mnt_ns = &init_mns;

    // RV-B-02: Fedora Btrfs subvol=root and subvol=home MUST allow legitimate paths!
    program.i_ino = 99;
    image_path = "/usr/bin/cat";
    struct inode subvol_root_inode = {.i_ino = BTRFS_FIRST_FREE_OBJECTID, .i_uid.val = 0, .i_sb = &btrfs_sb};
    struct inode subvol_home_inode = {.i_ino = BTRFS_FIRST_FREE_OBJECTID, .i_uid.val = 1000, .i_sb = &btrfs_sb};
    struct dentry subvol_root_d = {.d_parent = &root, .d_name.name = (void *)"root", .d_inode = &subvol_root_inode};
    struct dentry usr_d = {.d_parent = &subvol_root_d, .d_name.name = (void *)"usr", .d_inode = &root_dir_inode};
    struct dentry lib64_d = {.d_parent = &usr_d, .d_name.name = (void *)"lib64", .d_inode = &root_dir_inode};
    struct dentry ff_d = {.d_parent = &lib64_d, .d_name.name = (void *)"firefox", .d_inode = &root_dir_inode};
    struct dentry libxul_d = {.d_parent = &ff_d, .d_name.name = (void *)"libxul.so"};
    struct dentry bin_d = {.d_parent = &usr_d, .d_name.name = (void *)"bin", .d_inode = &root_dir_inode};
    struct dentry gh_d = {.d_parent = &bin_d, .d_name.name = (void *)"gh"};
    struct inode sys_lib_inode = {.i_ino = 800, .i_mode = 0100755, .i_uid.val = 0, .i_nlink = 1, .i_sb = &btrfs_sb};
    libxul_d.d_inode = &sys_lib_inode;
    gh_d.d_inode = &sys_lib_inode;
    struct vfsmount btrfs_root_mnt = {.mnt_root = &subvol_root_d};
    struct file ff_file = {.f_mode = FMODE_READ, .f_inode = &sys_lib_inode, .f_path = {.mnt = &btrfs_root_mnt, .dentry = &libxul_d}};
    struct file gh_file = {.f_mode = FMODE_READ, .f_inode = &sys_lib_inode, .f_path = {.mnt = &btrfs_root_mnt, .dentry = &gh_d}};
    assert(is_subtree_bind(&ff_file.f_path, &sys_lib_inode, 1000) == 0);
    path = "/usr/lib64/firefox/libxul.so";
    assert(!hearth_open(NULL, &ff_file, 0));
    cred.user_ns = &child_uns;
    assert(!hearth_open(NULL, &ff_file, 0));
    path = "/usr/bin/gh";
    assert(!hearth_open(NULL, &gh_file, 0));
    cred.user_ns = &init_uns;
    assert(!hearth_open(NULL, &gh_file, 0));

    // subvol=home ~/src/systemd/unit.c and ~/src/Documents/notes.md MUST be ALLOWED!
    struct dentry subvol_home_d = {.d_parent = &root, .d_name.name = (void *)"home", .d_inode = &subvol_home_inode};
    struct vfsmount btrfs_home_mnt = {.mnt_root = &subvol_home_d};
    struct dentry src_d = {.d_parent = &test_home, .d_name.name = (void *)"src", .d_inode = &user_dir_inode};
    struct dentry src_systemd_d = {.d_parent = &src_d, .d_name.name = (void *)"systemd", .d_inode = &user_dir_inode};
    struct dentry unit_c = {.d_parent = &src_systemd_d, .d_name.name = (void *)"unit.c", .d_inode = &bind_inode};
    struct dentry src_docs_d = {.d_parent = &src_d, .d_name.name = (void *)"Documents", .d_inode = &user_dir_inode};
    struct dentry notes_md = {.d_parent = &src_docs_d, .d_name.name = (void *)"notes.md", .d_inode = &bind_inode};
    struct file src_unit_file = {.f_mode = FMODE_WRITE, .f_inode = &bind_inode, .f_path = {.mnt = &btrfs_home_mnt, .dentry = &unit_c}};
    struct file src_notes_file = {.f_mode = FMODE_WRITE, .f_inode = &bind_inode, .f_path = {.mnt = &btrfs_home_mnt, .dentry = &notes_md}};
    assert(is_subtree_bind(&src_unit_file.f_path, &sys_lib_inode, 1000) == 0);
    path = "/home/test/src/systemd/unit.c";
    assert(!hearth_open(NULL, &src_unit_file, 0));
    cred.user_ns = &child_uns;
    assert(!hearth_open(NULL, &src_unit_file, 0));
    path = "/home/test/src/Documents/notes.md";
    assert(!hearth_open(NULL, &src_notes_file, 0));
    cred.user_ns = &init_uns;
    assert(!hearth_open(NULL, &src_notes_file, 0));

    // User subtree bind mount (mnt_root != s_root, mnt_uid == uid, ino != 256) STILL blocks protected scopes!
    struct vfsmount bind_mnt = {.mnt_root = &ssh_dir};
    struct file bind_file = {
        .f_inode = &bind_inode,
        .f_path = {.mnt = &bind_mnt, .dentry = &ssh_key},
        .f_mode = FMODE_READ,
    };
    assert(is_subtree_bind(&bind_file.f_path, &bind_inode, 1000) == 1);
    path = "/tmp/exfil/id_rsa";
    assert(hearth_open(NULL, &bind_file, 0) == -EPERM);
    bind_mnt.mnt_root = &docs_dir;
    bind_file.f_path.dentry = &doc_leaf;
    bind_file.f_mode = FMODE_WRITE;
    assert(hearth_open(NULL, &bind_file, 0) == -EPERM);
    struct path bind_docs_path = {.mnt = &bind_mnt, .dentry = &docs_dir};
    assert(hearth_unlink(NULL, &bind_docs_path, &doc_leaf, 0) == -EPERM);
    bind_mnt.mnt_root = &dl_dir;
    bind_file.f_path.dentry = &dl_bin;
    bind_file.f_mode = FMODE_READ;
    struct linux_binprm bind_bprm = {.file = &bind_file};
    assert(hearth_exec(NULL, &bind_bprm, 0) == -EPERM);
    bind_mnt.mnt_root = &desk_dir;
    bind_file.f_path.dentry = &desk_bin;
    assert(hearth_exec(NULL, &bind_bprm, 0) == -EPERM);
    // Child userns with whole-fs mount (mnt_root == s_root) ALSO catches .ssh read.
    struct vfsmount whole_mnt = {.mnt_root = &root};
    bind_file.f_path = (struct path){.mnt = &whole_mnt, .dentry = &ssh_key};
    cred.user_ns = &child_uns;
    assert(hearth_open(NULL, &bind_file, 0) == -EPERM);
    cred.user_ns = &init_uns;

    // C3: Bind-mounted symlink/file under an overlong (>4096 B) mountpoint MUST fail closed
    // via resolve_home_alias() before ancestry_cross_mount() jumps across mnt_mountpoint.
    static char overlong_mp[4200];
    memset(overlong_mp, 'b', sizeof(overlong_mp) - 1);
    overlong_mp[0] = '/';
    overlong_mp[sizeof(overlong_mp) - 1] = '\0';
    struct dentry outer_root = {.d_name.name = (void *)"/"};
    outer_root.d_parent = &outer_root;
    struct mount outer_m = {.mnt = {.mnt_root = &outer_root}, .mnt_mountpoint = &outer_root};
    outer_m.mnt_parent = &outer_m;
    struct dentry deep_mp = {.d_parent = &outer_root, .d_name.name = (void *)"innocent"};
    struct inode user_ssh_inode = {.i_ino = 701, .i_mode = 0100644, .i_uid.val = 1000, .i_nlink = 1, .i_sb = &ext_sb};
    struct dentry user_ssh_key = {.d_parent = &ssh_dir, .d_name.name = (void *)"id_rsa", .d_inode = &user_ssh_inode};
    struct mount bind_m = {
        .mnt = {.mnt_root = &user_ssh_key},
        .mnt_mountpoint = &deep_mp,
        .mnt_parent = &outer_m,
    };
    struct fs_struct *saved_fs = current_task.fs;
    struct fs_struct overlong_fs = {.root = {.mnt = &outer_m.mnt, .dentry = &outer_root}};
    current_task.fs = &overlong_fs;
    struct file overlong_ssh = {
        .f_inode = &user_ssh_inode,
        .f_path = {.mnt = &bind_m.mnt, .dentry = &user_ssh_key},
        .f_mode = FMODE_READ,
    };
    path = overlong_mp;
    assert(hearth_open(NULL, &overlong_ssh, 0) == -EPERM);
    assert(hearth_file_truncate(NULL, &overlong_ssh, 0) == -EPERM);
    // Also verify child userns catches root-owned single-file bind mount under overlong path.
    struct mount root_bind_m = {
        .mnt = {.mnt_root = &ssh_key},
        .mnt_mountpoint = &deep_mp,
        .mnt_parent = &outer_m,
    };
    struct file root_overlong_ssh = {
        .f_inode = &bind_inode,
        .f_path = {.mnt = &root_bind_m.mnt, .dentry = &ssh_key},
        .f_mode = FMODE_READ,
    };
    cred.user_ns = &child_uns;
    assert(hearth_open(NULL, &root_overlong_ssh, 0) == -EPERM);
    assert(hearth_file_truncate(NULL, &root_overlong_ssh, 0) == -EPERM);
    cred.user_ns = &init_uns;
    bind_m.mnt.mnt_root = &ssh_dir;
    struct path overlong_dir = {.mnt = &bind_m.mnt, .dentry = &ssh_dir};
    assert(hearth_unlink(NULL, &overlong_dir, &user_ssh_key, 0) == -EPERM);
    current_task.fs = saved_fs;
    current_task.cred = NULL;
    current_task.real_cred = NULL;
    current_task.nsproxy = NULL;
    root.d_inode = NULL;
    program.i_ino = 8;
    image_path = "/usr/bin/alternative";
}

static void expanded_startup_and_nmh_gates(void) {
    policy = enrolled;
    // Grant BROWSER (not STARTUP) to our test program (ino=8, dev=7)
    policy.grants[0] = (struct grant){.ino = 8, .dev = 7, .rights = SCOPE_BIT(BROWSER)};
    program.i_ino = 8;
    data.f_mode = FMODE_WRITE;

    // Browser-granted app CAN write ordinary Chromium profile data
    path = "/home/test/.config/chromium/Default/Cookies";
    assert(!hearth_open(NULL, &data, 0));

    // Browser-granted app CANNOT write NativeMessagingHosts (STARTUP checked before BROWSER!)
    path = "/home/test/.config/chromium/NativeMessagingHosts/evil.json";
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    path = "/home/test/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/evil.json";
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    path = "/home/test/.librewolf/native-messaging-hosts/evil.json";
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    // Reading NativeMessagingHosts remains permitted for a browser-granted app
    data.f_mode = FMODE_READ;
    path = "/home/test/.config/chromium/NativeMessagingHosts/host.json";
    assert(!hearth_open(NULL, &data, 0));

    // Surgical Python site-packages: block .pth & sitecustomize.py, allow normal pip .py/.so
    data.f_mode = FMODE_WRITE;
    path = "/home/test/.local/lib/python3.12/site-packages/evil.pth";
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    path = "/home/test/.local/lib/python3.12/site-packages/sitecustomize.py";
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    path = "/home/test/.local/lib/python3.12/site-packages/requests.py";
    assert(!hearth_open(NULL, &data, 0));

    // GNOME Shell extensions, Podman Quadlets, and dconf writes blocked without STARTUP grant
    path = "/home/test/.local/share/gnome-shell/extensions/evil@x/extension.js";
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    path = "/home/test/.config/containers/systemd/evil.container";
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    path = "/home/test/.config/dconf/user";
    assert(hearth_open(NULL, &data, 0) == -EPERM);
    data.f_mode = FMODE_READ;
    assert(!hearth_open(NULL, &data, 0));
    policy = enrolled;
}

int main(void) {
    struct mm_struct mm = {.exe_file = &image};
    struct fs_struct fs = {.root.dentry = &root};
    current_task.mm = &mm;
    current_task.fs = &fs;
    policy = enrolled;
    held_files();
    aliases();
    temporary_files();
    managed_renames();
    scope_grants();
    btrfs_and_userns_bypass();
    expanded_startup_and_nmh_gates();
    assert(hits.count[DOWNLOADS] && hits.count[MAPPING] && hits.count[HARDLINK]);
    return 0;
}
