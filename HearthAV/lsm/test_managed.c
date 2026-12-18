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
#define bpf_strncmp(s,n,prefix) strncmp((s), (prefix), (n))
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

static long bpf_probe_read_kernel_str(void *out, unsigned size, const void *text) {
    if (!text) return -EFAULT;
    size_t n = strlen(text) + 1;
    if (n > size) return -ENAMETOOLONG;
    memcpy(out, text, n);
    return n;
}

static long bpf_d_path(const struct path *p, char *out, unsigned size) {
    return bpf_probe_read_kernel_str(out, size, p == &image.f_path ? image_path : path);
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
        {".aws", CLOUD}, {"systemd", GATE_STARTUP},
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
        assert(!hearth_open(NULL, &data, 0));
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
    assert(!hearth_mmap(NULL, NULL, 0, PROT_EXEC, 0, 0));
    backing.i_uid.val = 1000;
    path = "/home/test/work/plugin.so";
    assert(hearth_mmap(NULL, &data, 0, PROT_EXEC, 0, 0) == -EPERM);
    assert(hearth_mprotect(NULL, &vma, 0, PROT_EXEC, 0) == -EPERM);
    assert(!hearth_mmap(NULL, &data, 0, PROT_READ, 0, 0));
    assert(!hearth_open(NULL, &data, 0));
}

static void scope_grants(void) {
    static const struct { const char *path; unsigned scope, mode; } cases[] = {
        {"/home/test/.ssh/config", SSH, FMODE_READ},
        {"/home/test/.gnupg/key", GNUPG, FMODE_READ},
        {"/home/test/.aws/keys", CLOUD, FMODE_READ},
        {"/home/test/.mozilla/firefox/profile", BROWSER, FMODE_READ},
        {"/home/test/Documents/item", DOCUMENTS, FMODE_WRITE},
        {"/home/test/.netrc", DEVELOPER, FMODE_READ},
        {"/home/test/.local/share/systemd/user/a", GATE_STARTUP, FMODE_WRITE},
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

int main(void) {
    struct mm_struct mm = {.exe_file = &image};
    struct fs_struct fs = {.root.dentry = &root};
    current_task.mm = &mm;
    current_task.fs = &fs;
    policy = enrolled;
    held_files();
    aliases();
    temporary_files();
    scope_grants();
    assert(hits.count[DOWNLOADS] && hits.count[MAPPING] && hits.count[HARDLINK]);
    return 0;
}
