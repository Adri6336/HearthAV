// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <unistd.h>
#include "config.h"
#include "program.h"
#include "report.h"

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
    int pins[MAX_GRANTS];  // Keep verified inodes alive until the policy detaches.
    if (!getuid() || getuid() != geteuid() ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0) ||
        configure(argc, argv, &p, pins) || p.uid == getuid()) {
        fputs("Invalid service identity, desktop account or policy grant\n", stderr);
        return 1;
    }
    // Only the embedded BPF object and the validated, frozen policy are loaded.
    struct bpf_object *obj = bpf_object__open_mem(program, sizeof(program), NULL);
    if (!obj || libbpf_get_error(obj)) return 1;
    // This single-account loader cannot consume the unified reader layout.
    struct bpf_map *policy_map = bpf_object__find_map_by_name(obj, "rules");
    if (!policy_map || libbpf_get_error(policy_map) ||
        bpf_map__key_size(policy_map) != sizeof(unsigned int) ||
        bpf_map__value_size(policy_map) != sizeof(p) || bpf_map__max_entries(policy_map) != 1) {
        fputs("Incompatible embedded file policy map\n", stderr);
        return 1;
    }
    const char *const programs[] = {"hearth_exec", "hearth_mmap", "hearth_open", "hearth_mprotect",
                                    "hearth_ptrace", "hearth_link",
                                    "hearth_truncate", "hearth_unlink", "hearth_rmdir", "hearth_rename"};
    const size_t count = sizeof(programs)/sizeof(*programs);
    const size_t active = p.core ? count : 4;
    // Legacy deployments need neither CONFIG_SECURITY_PATH nor mutation hooks.
    for (size_t i = active; i < count; i++) {
        struct bpf_program *prog = bpf_object__find_program_by_name(obj, programs[i]);
        if (!prog || bpf_program__set_autoload(prog, false)) return 1;
    }
    struct bpf_program *file_truncate = bpf_object__find_program_by_name(obj, "hearth_file_truncate");
    int has_file_truncate = 0;
    if (p.core && file_truncate) {
        struct btf *vmlinux = btf__load_vmlinux_btf();
        if (vmlinux && !libbpf_get_error(vmlinux)) {
            if (btf__find_by_name_kind(vmlinux, "bpf_lsm_file_truncate", BTF_KIND_FUNC) > 0) {
                if (bpf_program__set_autoload(file_truncate, true)) {
                    btf__free(vmlinux);
                    return 1;
                }
                has_file_truncate = 1;
            }
            btf__free(vmlinux);
        }
    }
    if (bpf_object__load(obj)) {
        fputs("Cannot load HearthAV LSM. Check kernel BTF, BPF LSM and capabilities.\n", stderr);
        return 1;
    }
    int rules = bpf_object__find_map_fd_by_name(obj, "rules");
    unsigned int key = 0;
    if (rules < 0 || bpf_map_update_elem(rules, &key, &p, BPF_ANY) || bpf_map_freeze(rules)) {
        perror("Cannot freeze policy");
        return 1;
    }
    int names = bpf_object__find_map_fd_by_name(obj, "names");
    if (names < 0) return 1;
    for (int i = 0; zones[i].scope; i++)
        if (bpf_map_update_elem(names, &zones[i].key, &zones[i].scope, BPF_NOEXIST)) return 1;
    if (bpf_map_freeze(names)) return 1;

    struct report out = {0};
    if (p.core) {
        int denials = bpf_object__find_map_fd_by_name(obj, "denials");
        if (denials < 0 || bpf_map_freeze(denials)) return 1;
        out.live = mmap(NULL, sizeof(*out.live), PROT_READ, MAP_SHARED, denials, 0);
        if (out.live == MAP_FAILED) return 1;
    }
    for (size_t i = 0; i < active; i++) {
        struct bpf_program *prog = bpf_object__find_program_by_name(obj, programs[i]);
        if (!prog) return 1;
        struct bpf_link *link = bpf_program__attach_lsm(prog);
        if (!link || libbpf_get_error(link)) {
            fputs("Cannot attach LSM\n", stderr);
            return 1;
        }
    }
    if (has_file_truncate) {
        struct bpf_link *link = bpf_program__attach_lsm(file_truncate);
        if (!link || libbpf_get_error(link)) {
            fputs("Cannot attach LSM\n", stderr);
            return 1;
        }
    }
    if (drop_privileges()) return 1;
    unsigned int seen = 0;
    int probe = open("/proc/self/exe", O_RDONLY|O_CLOEXEC);
    if (probe < 0) return 1;
    void *page = mmap(NULL, 4096, PROT_READ|PROT_EXEC, MAP_PRIVATE, probe, 0);
    close(probe);
    if (page == MAP_FAILED || munmap(page, 4096)) return 1;
    int observed = bpf_object__find_map_fd_by_name(obj, "observed");
    if (observed < 0 || bpf_map_lookup_elem(observed, &key, &seen) || seen != (OBSERVED_OPEN|OBSERVED_MMAP)) {
        fputs("Cannot confirm BPF LSM hooks on this boot\n", stderr);
        return 1;
    }
    bpf_object__close(obj);
    if (p.core && start_report(&out, p.uid)) {
        fputs("Cannot initialize private denial counters\n", stderr);
        return 1;
    }
    if (heartbeat(p.core ? "READY=1\nSTATUS=Core file and executable mapping policy active"
                         : "READY=1\nSTATUS=Downloads exec and interpreter hooks active")) return 1;
    int drift = 0;
    for (;;) {
        sleep(1);
        if (p.core) update_report(&out);
        // Retain all links on drift. Replacing a trusted executable never
        // grants access to the replacement until a controlled restart.
        if (!drift) drift = changed(argc, argv, &p);
        const char *warning = p.core ? "WATCHDOG=1\nSTATUS=Policy identity changed, review and reload"
                                     : "WATCHDOG=1\nSTATUS=Interpreter changed, review and reload";
        if (heartbeat(drift ? warning : "WATCHDOG=1")) return 1;
    }
}
