// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include "wire.h"
#include "program.h"

static int configure(struct bpf_object *obj, __u32 uid) {
    static const struct {
        struct component key;
        __u32 category;
    } labels[] = {
        {{".ssh"}, CREDENTIAL}, {{".aws"}, CREDENTIAL}, {{".gnupg"}, CREDENTIAL},
        {{".kube"}, CREDENTIAL}, {{"key4.db"}, CREDENTIAL}, {{"logins.json"}, CREDENTIAL},
        {{"cookies.sqlite"}, CREDENTIAL}, {{"Cookies"}, CREDENTIAL}, {{"Login Data"}, CREDENTIAL},
        {{"Login Data For Account"}, CREDENTIAL}, {{"Web Data"}, CREDENTIAL},
        {{"Documents"}, DOCUMENT}, {{"Downloads"}, DOWNLOAD},
        {{".bashrc"}, PERSISTENCE}, {{".bash_profile"}, PERSISTENCE},
        {{".bash_login"}, PERSISTENCE}, {{".profile"}, PERSISTENCE},
        {{".zshrc"}, PERSISTENCE}, {{".zprofile"}, PERSISTENCE}, {{".zshenv"}, PERSISTENCE},
        {{"config.fish"}, PERSISTENCE}, {{"ld.so.preload"}, PERSISTENCE},
        {{"autostart"}, PERSISTENCE}, {{"systemd"}, PERSISTENCE},
        {{"cron"}, PERSISTENCE}, {{"crontab"}, PERSISTENCE}, {{"cron.d"}, PERSISTENCE},
        {{"cron.daily"}, PERSISTENCE}, {{"cron.hourly"}, PERSISTENCE},
        {{"cron.weekly"}, PERSISTENCE}, {{"cron.monthly"}, PERSISTENCE},
        {{"mcp.json"}, PERSISTENCE}, {{".mcp.json"}, PERSISTENCE}
    };
    int target = bpf_object__find_map_fd_by_name(obj, "target");
    int categories = bpf_object__find_map_fd_by_name(obj, "categories");
    const __u32 key = 0;
    if (target < 0 || categories < 0 || bpf_map_update_elem(target, &key, &uid, BPF_ANY) ||
        bpf_map_freeze(target)) return -1;
    for (size_t i = 0; i < sizeof(labels)/sizeof(*labels); i++)
        if (bpf_map_update_elem(categories, &labels[i].key, &labels[i].category, BPF_NOEXIST))
            return -1;
    return bpf_map_freeze(categories);
}

static int relinquish(void) {
    struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct c[2] = {{0}};
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) ||
        syscall(SYS_capset, &h, c) || syscall(SYS_capget, &h, c)) return -1;
    for (int i = 0; i < 2; i++)
        if (c[i].effective || c[i].permitted || c[i].inheritable) return -1;
    return prctl(PR_SET_DUMPABLE, 0);
}

static void child_exit(int sig) {
    (void)sig;
    _exit(EXIT_FAILURE);
}

// Run only the fixed installed consumer after losing all capabilities.
// Its stdin is a private anonymous pipe. It cannot inherit maps or links.
static int launch(const char *uid) {
    int fds[2];
    pid_t owner = getpid();
    struct sigaction action = {.sa_handler=child_exit, .sa_flags=SA_NOCLDSTOP};
    if (sigaction(SIGCHLD, &action, NULL) || pipe2(fds, O_CLOEXEC)) return -1;
    pid_t child = fork();
    if (child < 0) return -1;
    if (!child) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != owner ||
            dup2(fds[0], STDIN_FILENO) < 0 || syscall(SYS_close_range, 3u, ~0u, 0))
            _exit(126);
        execl("/usr/bin/python3", "python3", "-IBS", "/usr/lib/hearthav-core/core.py", uid, NULL);
        _exit(127);
    }
    close(fds[0]);
    return fds[1];
}

struct context {
    int fd;
    __u32 uid;
    __u64 reported, next_report;
};

static int send_line(int fd, const char *line, int len) {
    if (len < 1) return -1;
    ssize_t written;
    do written = write(fd, line, len); while (written < 0 && errno == EINTR);
    return written == len ? 0 : -1;
}

// Signal the first observed loss immediately, coalesce continued overload
// for half a second, and tolerate cross-CPU delivery of older snapshots.
static int report_loss(struct context *out, __u64 total, __u64 ts) {
    if (total <= out->reported || ts < out->next_report) return 0;
    char line[LINE_SIZE];
    int n = encode_loss(line, out->uid, ts, total - out->reported);
    out->reported = total;
    out->next_report = ts + 500000000;
    return send_line(out->fd, line, n);
}

static int receive(void *ctx, void *data, size_t size) {
    struct context *out = ctx;
    const struct event *e = data;
    char line[LINE_SIZE];
    if (size != sizeof(*e) || report_loss(out, e->dropped, e->ts)) return -1;
    int n = encode(line, out->uid, e);
    return send_line(out->fd, line, n);
}

static int run(struct context *out, const __u64 *drops, struct ring_buffer *ring) {
    for (;;) {
        int n = ring_buffer__poll(ring, 500);
        if (n == -EINTR) continue;
        if (n < 0) return -1;
        if (n) continue;
        // A final failed submission might never be followed by another
        // event. The read-only mapping remains usable after dropping caps.
        __u64 total = __atomic_load_n(drops, __ATOMIC_RELAXED);
        if (total > out->reported) {
            struct timespec now;
            if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
            __u64 ts = now.tv_sec * 1000000000ULL + now.tv_nsec;
            if (report_loss(out, total, ts)) return -1;
        }
        // Only the private service pipe uses blank lines as idle heartbeats.
        // The diagnostic stdout stream contains JSON records exclusively.
        if (out->fd != STDOUT_FILENO && send_line(out->fd, "\n", 1)) return -1;
    }
}

int main(int argc, char **argv) {
    int service = argc == 3 && !strcmp(argv[1], "--service");
    if (argc != 2 && !service) {
        fputs("usage: hearth-sensor [--service] UID\n", stderr);
        return 2;
    }
    const char *user = argv[argc-1];
    if (!*user || user[0] == '0' || strlen(user) > 5 ||
        strspn(user, "0123456789") != strlen(user)) return 2;
    struct context out = {.uid=strtoul(user, NULL, 10), .fd=STDOUT_FILENO};
    if (out.uid < 1000 || out.uid >= 60000 || !getuid() || getuid() == out.uid ||
        getuid() != geteuid() || getgid() != getegid() || fcntl(0, F_GETFD) < 0 ||
        fcntl(1, F_GETFD) < 0 || fcntl(2, F_GETFD) < 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_DUMPABLE, 0)) {
        fputs("Invalid service or desktop UID or service setup\n", stderr);
        return 2;
    }
    struct bpf_object *obj = bpf_object__open_mem(program, sizeof(program), NULL);
    if (!obj || libbpf_get_error(obj) || bpf_object__load(obj) || configure(obj, out.uid)) {
        fputs("Cannot load or configure HearthAV telemetry\n", stderr);
        return 1;
    }
    int events = bpf_object__find_map_fd_by_name(obj, "events");
    int drops = bpf_object__find_map_fd_by_name(obj, "drops");
    if (events < 0 || drops < 0 || bpf_map_freeze(drops)) { perror("Cannot secure maps"); return 1; }
    const __u64 *counter = mmap(NULL, sizeof(*counter), PROT_READ, MAP_SHARED, drops, 0);
    if (counter == MAP_FAILED) { perror("Cannot map drop counter"); return 1; }
    struct ring_buffer *ring = ring_buffer__new(events, receive, &out, NULL);
    if (!ring || libbpf_get_error(ring)) { perror("Cannot map ring"); return 1; }
    struct bpf_program *prog;
    // No pins. All links are owned by this process and die on every exit path.
    bpf_object__for_each_program(prog, obj) {
        struct bpf_link *link = bpf_program__attach(prog);
        if (!link || libbpf_get_error(link)) {
            fputs("Cannot attach all HearthAV telemetry hooks\n", stderr);
            return 1;
        }
    }
    if (relinquish()) { perror("Cannot drop capabilities"); return 1; }
    if (service && (out.fd = launch(user)) < 0) return 1;
    if (run(&out, counter, ring)) {
        fputs("HearthAV telemetry stream failed\n", stderr);
        return 1;
    }
    return 0;
}
