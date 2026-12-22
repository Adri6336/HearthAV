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
#include "../core/bpf/include/core_types.h"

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
#define bpf_probe_read_kernel(buf,n,p) (memcpy((buf),(p),(n)),0)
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
#include "../core/bpf/gate.bpf.c"
#pragma GCC diagnostic pop

static const struct policy enrolled = {
    .uid = 1000, .core = 1, .home = "/home/test/", .home_len = 11,
    .readers = {
        [0] = {1, 7, "/usr/bin/bash"},
        [7] = {8, 7, "/usr/bin/python3.14"},
    },
};
static struct policy policy;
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
        {"/home/test/.mcp.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.codex/config.toml", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.gemini/settings.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/decoy-inodes.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/decoy-inodes.key", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/deception.json", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/deception.key", GATE_STARTUP, FMODE_WRITE},
        {"/home/test/.local/state/hearthav/baseline-v1.key", GATE_STARTUP, FMODE_WRITE},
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
    // V2-035: Btrfs subvolume anon_dev matches stat.st_dev rather than i_sb->s_dev.
    struct super_block btrfs_sb = {.s_dev = 10, .s_magic = BTRFS_SUPER_MAGIC, .s_root = &root};
    struct btrfs_root___hearth subvol = {.anon_dev = 91};
    struct btrfs_inode___hearth bi = {
        .root = &subvol,
        .vfs_inode = {.i_ino = 55, .i_sb = &btrfs_sb, .i_mode = 0100755},
    };
    assert(inode_dev_id(&bi.vfs_inode) == 91);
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

    // V2-036: Non-init userns mount operations are blocked for enrolled core users.
    struct user_namespace init_uns = {.level = 0};
    struct user_namespace child_uns = {.level = 1};
    struct mnt_namespace init_mns = {.user_ns = &init_uns};
    struct mnt_namespace child_mns = {.user_ns = &child_uns};
    struct nsproxy nsp = {.mnt_ns = &init_mns};
    struct cred cred = {.uid.val = 1000, .user_ns = &init_uns};
    current_task.cred = &cred;
    current_task.real_cred = &cred;
    current_task.nsproxy = &nsp;

    assert(!hearth_sb_mount(NULL, NULL, NULL, NULL, 0, NULL, 0));
    assert(!hearth_move_mount(NULL, NULL, NULL, 0));
    cred.user_ns = &child_uns;
    assert(hearth_sb_mount(NULL, NULL, NULL, NULL, 0, NULL, 0) == -EPERM);
    assert(hearth_move_mount(NULL, NULL, NULL, 0) == -EPERM);
    cred.user_ns = &init_uns;
    nsp.mnt_ns = &child_mns;
    assert(hearth_sb_mount(NULL, NULL, NULL, NULL, 0, NULL, 0) == -EPERM);
    nsp.mnt_ns = &init_mns;

    // V2-036: Subtree bind mount (mnt_root != s_root) cannot bypass READ/WRITE/EXEC/UNLINK
    // even for non-interpreter processes (program.i_ino = 99, image_path = /usr/bin/cat).
    program.i_ino = 99;
    image_path = "/usr/bin/cat";
    struct super_block ext_sb = {.s_dev = 7, .s_root = &root};
    struct dentry ssh_dir = {.d_parent = &root, .d_name.name = (void *)".ssh"};
    struct dentry ssh_key = {.d_parent = &ssh_dir, .d_name.name = (void *)"id_rsa"};
    struct dentry docs_dir = {.d_parent = &root, .d_name.name = (void *)"Documents"};
    struct dentry doc_leaf = {.d_parent = &docs_dir, .d_name.name = (void *)"secret.doc"};
    struct dentry dl_dir = {.d_parent = &root, .d_name.name = (void *)"Downloads"};
    struct dentry dl_bin = {.d_parent = &dl_dir, .d_name.name = (void *)"payload"};
    struct dentry desk_dir = {.d_parent = &root, .d_name.name = (void *)"Desktop"};
    struct dentry desk_bin = {.d_parent = &desk_dir, .d_name.name = (void *)"drop"};
    struct inode bind_inode = {.i_mode = 0100755, .i_uid.val = 0, .i_nlink = 1, .i_sb = &ext_sb};
    ssh_dir.d_inode = &bind_inode;
    docs_dir.d_inode = &bind_inode;
    dl_dir.d_inode = &bind_inode;
    desk_dir.d_inode = &bind_inode;
    struct vfsmount bind_mnt = {.mnt_root = &ssh_dir};
    struct file bind_file = {
        .f_inode = &bind_inode,
        .f_path = {.mnt = &bind_mnt, .dentry = &ssh_key},
        .f_mode = FMODE_READ,
    };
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
    current_task.cred = NULL;
    current_task.real_cred = NULL;
    current_task.nsproxy = NULL;
    program.i_ino = 8;
    image_path = "/usr/bin/alternative";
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
    assert(hits.count[DOWNLOADS] && hits.count[MAPPING] && hits.count[HARDLINK]);
    return 0;
}
