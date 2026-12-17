// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <limits.h>
#include <stdlib.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/un.h>
#include <unistd.h>
#include "gate.h"
#include "program.h"

static int readers(struct policy *p) {
    const char *const paths[] = {"/usr/bin/python3", "/usr/bin/bash", "/usr/bin/dash"};
    _Static_assert(sizeof(paths)/sizeof(*paths) == INTERPRETERS, "reader count");
    for (int i = 0; i < INTERPRETERS; i++) {
        struct stat st;
        char resolved[PATH_MAX];
        if (!realpath(paths[i], resolved) || strncmp(resolved, "/usr/bin/", 9) ||
            strlen(resolved) >= PREFIX_SIZE ||
            stat(resolved, &st) || !S_ISREG(st.st_mode) || st.st_uid ||
            (st.st_mode & 06022) || !(st.st_mode & 0111) || !st.st_ino) return -1;
        strcpy(p->readers[i].name, resolved);
        p->readers[i].ino = st.st_ino;
        // Linux kernel dev_t uses 20 minor bits, unlike glibc's st_dev.
        p->readers[i].dev = (major(st.st_dev) << 20) | minor(st.st_dev);
    }
    return 0;
}

static int configure(const char *user, struct policy *p) {
    if (!*user || strlen(user) > 31 || strspn(user,"abcdefghijklmnopqrstuvwxyz0123456789_-") != strlen(user)
        || !strchr("abcdefghijklmnopqrstuvwxyz_",user[0])) return -1;
    struct passwd *entry = getpwnam(user);
    char home[PREFIX_SIZE];
    snprintf(home, sizeof(home), "/home/%s", user);
    if (!entry || entry->pw_uid < 1000 || entry->pw_uid >= 60000 ||
        strcmp(entry->pw_name, user) || strcmp(entry->pw_dir, home)) return -1;
    p->uid = entry->pw_uid;
    p->loader = getpid();
    int n = snprintf(p->prefix, sizeof(p->prefix), "/home/%s/Downloads/", user);
    if (n < 1 || n >= (int)sizeof(p->prefix)) return -1;
    return readers(p);
}

static int drop_privileges(void) {
    struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct c[2] = {{0}};
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) ||
        syscall(SYS_capset, &h, c) || syscall(SYS_capget, &h, c)) return -1;
    for (int i=0; i<2; i++)
        if (c[i].effective || c[i].permitted || c[i].inheritable) return -1;
    return prctl(PR_SET_DUMPABLE, 0);
}

static int heartbeat(const char *msg) {
    struct sockaddr_un addr = {.sun_family=AF_UNIX, .sun_path="/run/systemd/notify"};
    int fd = socket(AF_UNIX, SOCK_DGRAM|SOCK_CLOEXEC, 0);
    if (fd == -1) return -1;
    ssize_t n = sendto(fd, msg, strlen(msg), MSG_NOSIGNAL, (struct sockaddr *)&addr, sizeof(addr));
    close(fd);
    return n == (ssize_t)strlen(msg) ? 0 : -1;
}

int main(int argc, char **argv) {
    struct policy p = {0};
    if (argc != 2 || !getuid() || getuid() != geteuid() ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0) ||
        configure(argv[1], &p)) {
        fputs("Invalid service identity, desktop account or system interpreter\n", stderr);
        return 1;
    }
    // No external bytecode path, user-supplied policy or persistent pins.
    struct bpf_object *obj = bpf_object__open_mem(program, sizeof(program), NULL);
    if (!obj || libbpf_get_error(obj) || bpf_object__load(obj)) {
        fputs("Cannot load HearthAV LSM. Check kernel BTF, BPF LSM and capabilities.\n", stderr);
        return 1;
    }
    int rules = bpf_object__find_map_fd_by_name(obj, "rules");
    unsigned int key = 0;
    if (rules < 0 || bpf_map_update_elem(rules, &key, &p, BPF_ANY) || bpf_map_freeze(rules)) {
        perror("Cannot freeze policy");
        return 1;
    }
    const char *const programs[] = {"hearth_exec", "hearth_open"};
    for (size_t i = 0; i < sizeof(programs)/sizeof(*programs); i++) {
        struct bpf_program *prog = bpf_object__find_program_by_name(obj, programs[i]);
        if (!prog) return 1;
        struct bpf_link *link = bpf_program__attach_lsm(prog);
        if (!link || libbpf_get_error(link)) {
            fputs("Cannot attach LSM\n", stderr);
            return 1;
        }
    }
    if (drop_privileges()) return 1;
    unsigned int seen = 0;
    int probe = open("/dev/null", O_RDONLY|O_CLOEXEC);
    if (probe < 0) return 1;
    close(probe);
    int observed = bpf_object__find_map_fd_by_name(obj, "observed");
    if (observed < 0 || bpf_map_lookup_elem(observed, &key, &seen) || seen != 1) {
        fputs("Cannot confirm BPF LSM hooks on this boot\n", stderr);
        return 1;
    }
    bpf_object__close(obj);
    if (heartbeat("READY=1\nSTATUS=Downloads exec and interpreter hooks active")) return 1;
    int changed = 0;
    for (;;) {
        sleep(1);
        struct policy now = {0};
        if (!changed && (readers(&now) || memcmp(now.readers, p.readers, sizeof(p.readers))))
            changed = 1;
        // Retain both links on update. A restart would also drop the
        // independent native execution barrier during a package transaction.
        if (heartbeat(changed ? "WATCHDOG=1\nSTATUS=Interpreter changed, review and reload"
                              : "WATCHDOG=1")) return 1;
    }
}
