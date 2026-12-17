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
static int writable, foreign;

static int metadata(int fd, struct stat *st) {
    if (fstat(fd, st)) return -1;
    if (st->st_dev == home.st_dev && st->st_ino == home.st_ino)
        st->st_uid = account.pw_uid;
    else
        st->st_uid = S_ISREG(st->st_mode) && foreign ? 99 : 0;
    if (writable && S_ISDIR(st->st_mode)) st->st_mode |= 0020;
    return 0;
}
#define fstat metadata
#define getpwuid(id) ((id) == account.pw_uid ? &account : NULL)
#include "config.c"
#undef fstat
#undef getpwuid

// Run the actual hook bodies using ordinary memory and scripted helpers.
#define HEARTH_GATE_TEST
#define SEC(section)
#define __uint(name, value) int name
#define __type(name, type) type name
#define BPF_PROG(name, ...) name(void *ctx, __VA_ARGS__)
#define bpf_strncmp(a, size, b) strncmp((a), (b), (size))
static __u64 uid = 1200, pid = 12;
static struct task_struct *task_ptr;
#define bpf_get_current_uid_gid() uid
#define bpf_get_current_pid_tgid() (pid << 32)
#define bpf_get_current_task_btf() task_ptr
struct path;
static long bpf_d_path(const struct path *source, char *buf, unsigned size);
static long bpf_probe_read_kernel_str(char *buf, unsigned size, const void *str);
static void *bpf_map_lookup_elem(void *map, const __u32 *key);
#include "gate.bpf.c"

static struct policy rule = {.uid=1200, .loader=42, .core=1, .home="/data/test/", .home_len=11};
static struct buffer scratch_buf;
static __u32 seen;

static long bpf_probe_read_kernel_str(char *buf, unsigned size, const void *str) {
    if (!str) return -ENOENT;
    size_t n = strlen(str) + 1;
    if (n > size) return -ENAMETOOLONG;
    memcpy(buf, str, n);
    return n;
}

static long bpf_d_path(const struct path *source, char *buf, unsigned size) {
    return bpf_probe_read_kernel_str(buf, size, source->dentry);
}

static void *bpf_map_lookup_elem(void *map, const __u32 *key) {
    assert(!*key);
    if (map == &rules) return &rule;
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
    char *bad[] = {"0", "1199", "01200", "+1200", "1200 ", "1200x", "60000"};
    for (size_t i=0; i<sizeof(bad)/sizeof(*bad); i++) {
        args[2] = bad[i];
        assert(configure(3, args, &p, fds));
    }
    args[2] = "1200";
    assert(!configure(3, args, &p, fds) && p.core && !p.grants[0].ino);
    assert(!configure(7, args, &p, fds));
    assert((fcntl(fds[0], F_GETFD) & FD_CLOEXEC) && p.grants[0].ino);
    assert(granted(&p, SSH, p.grants[0].dev, p.grants[0].ino));
    assert(granted(&p, CLOUD, p.grants[0].dev, p.grants[0].ino));
    assert(!granted(&p, GNUPG, p.grants[0].dev, p.grants[0].ino));
    assert(!changed(7, args, &p));
    p.grants[0].ino++;
    assert(changed(7, args, &p));
    close(fds[0]);
    close(fds[1]);
    writable = 1;
    assert(configure(5, args, &p, fds));
    writable = 0;
    foreign = 1;
    assert(configure(5, args, &p, fds));
    foreign = 0;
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
    rule.grants[0] = (struct grant){.scope=SSH, .dev=7, .ino=55};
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
    rule.grants[MAX_GRANTS-1] = (struct grant){.scope=DOCUMENTS, .dev=7, .ino=56};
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

int main(void) {
    grants();
    hooks();
    puts("LSM offline policy and loader configuration tests passed.");
}
