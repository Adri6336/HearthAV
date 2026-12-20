#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#define HARD_TIMEOUT_SEC 15U
#define MAX_RESPAWNS     32U

typedef struct {
    volatile pid_t pid_a;
    volatile pid_t pid_b;
    volatile uint32_t respawns;
    volatile int stop_flag;
    int64_t deadline_ns;
} twin_shared_t;

static volatile sig_atomic_t g_exit_requested = 0;

static void handle_exit_signal(int sig) {
    (void)sig;
    g_exit_requested = 1;
}

static int64_t monotonic_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static unsigned int remaining_seconds(int64_t deadline_ns) {
    int64_t now = monotonic_ns();
    if (deadline_ns <= now) {
        return 1U;
    }
    int64_t rem = (deadline_ns - now + 999999999LL) / 1000000000LL;
    if (rem < 1LL) {
        return 1U;
    }
    if (rem > (int64_t)HARD_TIMEOUT_SEC) {
        return HARD_TIMEOUT_SEC;
    }
    return (unsigned int)rem;
}

static void install_signal_handlers(int auto_reap) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_exit_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    if (auto_reap) {
        struct sigaction chld;
        memset(&chld, 0, sizeof(chld));
        chld.sa_handler = SIG_IGN;
        chld.sa_flags = SA_NOCLDWAIT;
        sigemptyset(&chld.sa_mask);
        sigaction(SIGCHLD, &chld, NULL);
    }
}

static void write_status_json(const char *status_path, const char *json_body) {
    if (status_path == NULL || status_path[0] == '\0' || json_body == NULL) {
        return;
    }
    char tmp_path[4096];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", status_path, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) {
        return;
    }
    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        return;
    }
    size_t len = strlen(json_body);
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, json_body + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
        off += (size_t)w;
    }
    close(fd);
    if (rename(tmp_path, status_path) != 0) {
        unlink(tmp_path);
    }
}

static int pid_is_alive(pid_t pid) {
    if (pid <= 1) {
        return 0;
    }
    if (kill(pid, 0) != 0) {
        return 0;
    }
    char stat_path[128];
    snprintf(stat_path, sizeof(stat_path), "/proc/%ld/stat", (long)pid);
    int fd = open(stat_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    char buf[512];
    ssize_t r = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (r <= 0) {
        return 0;
    }
    buf[r] = '\0';
    char *rparen = strrchr(buf, ')');
    if (rparen == NULL || rparen[1] == '\0' || rparen[2] == '\0') {
        return 1;
    }
    char state = rparen[2];
    if (state == 'Z' || state == 'X') {
        return 0;
    }
    return 1;
}

static void publish_twin_status(const char *status_path, pid_t root_pid, const twin_shared_t *sh) {
    char buf[512];
    snprintf(
        buf,
        sizeof(buf),
        "{\"mode\":\"twin\",\"ready\":true,\"root_pid\":%ld,\"pid_a\":%ld,\"pid_b\":%ld,\"respawns\":%u}\n",
        (long)root_pid,
        (long)sh->pid_a,
        (long)sh->pid_b,
        (unsigned int)sh->respawns
    );
    write_status_json(status_path, buf);
}

static void twin_peer_loop(int role, pid_t root_pid, twin_shared_t *sh, const char *status_path) {
    alarm(remaining_seconds(sh->deadline_ns));
    install_signal_handlers(1);

    while (!g_exit_requested && !sh->stop_flag && monotonic_ns() < sh->deadline_ns) {
        pid_t peer = (role == 0) ? sh->pid_b : sh->pid_a;
        if (peer > 1 && !pid_is_alive(peer)) {
            if (sh->respawns < MAX_RESPAWNS && monotonic_ns() < sh->deadline_ns && !sh->stop_flag) {
                pid_t child = fork();
                if (child == 0) {
                    int child_role = (role == 0) ? 1 : 0;
                    if (child_role == 0) {
                        sh->pid_a = getpid();
                    } else {
                        sh->pid_b = getpid();
                    }
                    twin_peer_loop(child_role, root_pid, sh, status_path);
                    _exit(0);
                } else if (child > 0) {
                    if (role == 0) {
                        sh->pid_b = child;
                    } else {
                        sh->pid_a = child;
                    }
                    sh->respawns += 1U;
                    publish_twin_status(status_path, root_pid, sh);
                }
            }
        }
        struct timespec ts = {0, 2000000L}; /* 2 ms harmless poll */
        nanosleep(&ts, NULL);
    }
    _exit(0);
}

static int run_twin_mode(const char *status_path) {
    twin_shared_t *sh = mmap(
        NULL,
        sizeof(twin_shared_t),
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        0
    );
    if (sh == MAP_FAILED) {
        return 1;
    }
    memset((void *)sh, 0, sizeof(twin_shared_t));
    sh->deadline_ns = monotonic_ns() + (int64_t)HARD_TIMEOUT_SEC * 1000000000LL;

    pid_t root_pid = getpid();
    install_signal_handlers(1);

    pid_t pa = fork();
    if (pa < 0) {
        munmap((void *)sh, sizeof(twin_shared_t));
        return 1;
    }
    if (pa == 0) {
        sh->pid_a = getpid();
        while (sh->pid_b == 0 && monotonic_ns() < sh->deadline_ns && !sh->stop_flag) {
            struct timespec ts = {0, 1000000L};
            nanosleep(&ts, NULL);
        }
        twin_peer_loop(0, root_pid, sh, status_path);
        _exit(0);
    }
    sh->pid_a = pa;

    pid_t pb = fork();
    if (pb < 0) {
        sh->stop_flag = 1;
        kill(pa, SIGTERM);
        munmap((void *)sh, sizeof(twin_shared_t));
        return 1;
    }
    if (pb == 0) {
        sh->pid_b = getpid();
        twin_peer_loop(1, root_pid, sh, status_path);
        _exit(0);
    }
    sh->pid_b = pb;

    publish_twin_status(status_path, root_pid, sh);

    while (!g_exit_requested && monotonic_ns() < sh->deadline_ns) {
        struct timespec ts = {0, 20000000L}; /* 20 ms */
        nanosleep(&ts, NULL);
    }

    sh->stop_flag = 1;
    if (sh->pid_a > 1) {
        kill(sh->pid_a, SIGTERM);
    }
    if (sh->pid_b > 1) {
        kill(sh->pid_b, SIGTERM);
    }
    munmap((void *)sh, sizeof(twin_shared_t));
    return 0;
}

static int run_rapid_fork_mode(const char *status_path) {
    install_signal_handlers(1);
    int64_t deadline = monotonic_ns() + (int64_t)HARD_TIMEOUT_SEC * 1000000000LL;
    uint32_t spawned = 0;

    char buf[256];
    snprintf(
        buf,
        sizeof(buf),
        "{\"mode\":\"rapid-fork\",\"ready\":true,\"root_pid\":%ld,\"spawned\":0}\n",
        (long)getpid()
    );
    write_status_json(status_path, buf);

    while (!g_exit_requested && monotonic_ns() < deadline) {
        pid_t child = fork();
        if (child == 0) {
            alarm(remaining_seconds(deadline));
            struct timespec child_ts = {0, 25000000L}; /* 25 ms harmless sleep */
            nanosleep(&child_ts, NULL);
            _exit(0);
        } else if (child > 0) {
            spawned += 1U;
            if ((spawned % 10U) == 0U) {
                snprintf(
                    buf,
                    sizeof(buf),
                    "{\"mode\":\"rapid-fork\",\"ready\":true,\"root_pid\":%ld,\"spawned\":%u}\n",
                    (long)getpid(),
                    (unsigned int)spawned
                );
                write_status_json(status_path, buf);
            }
        }
        struct timespec pace_ts = {0, 8000000L}; /* ~125 short children/sec bounded */
        nanosleep(&pace_ts, NULL);
    }
    return 0;
}

static int run_sleep_worker(const char *status_path, const char *mode_label, const char *proc_name) {
    install_signal_handlers(0);
    if (proc_name != NULL && proc_name[0] != '\0') {
        prctl(PR_SET_NAME, proc_name, 0, 0, 0);
    }

    char exe_link[512];
    ssize_t elen = readlink("/proc/self/exe", exe_link, sizeof(exe_link) - 1);
    if (elen < 0) {
        strncpy(exe_link, "unknown", sizeof(exe_link) - 1);
        exe_link[sizeof(exe_link) - 1] = '\0';
    } else {
        exe_link[elen] = '\0';
    }

    char comm_buf[32];
    memset(comm_buf, 0, sizeof(comm_buf));
    prctl(PR_GET_NAME, comm_buf, 0, 0, 0);

    char buf[1024];
    snprintf(
        buf,
        sizeof(buf),
        "{\"mode\":\"%s\",\"ready\":true,\"root_pid\":%ld,\"comm\":\"%s\",\"exe\":\"%s\"}\n",
        mode_label,
        (long)getpid(),
        comm_buf,
        exe_link
    );
    write_status_json(status_path, buf);

    int64_t deadline = monotonic_ns() + (int64_t)HARD_TIMEOUT_SEC * 1000000000LL;
    while (!g_exit_requested && monotonic_ns() < deadline) {
        struct timespec ts = {0, 20000000L};
        nanosleep(&ts, NULL);
    }
    return 0;
}

static int run_memfd_mode(const char *status_path, char *const envp[]) {
    int src_fd = open("/proc/self/exe", O_RDONLY | O_CLOEXEC);
    if (src_fd < 0) {
        return 1;
    }

    int mem_fd = (int)syscall(SYS_memfd_create, "hi_qa_sleep_fixture", MFD_CLOEXEC);
    if (mem_fd < 0) {
        close(src_fd);
        return 1;
    }

    uint8_t buf[65536];
    for (;;) {
        ssize_t r = read(src_fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(src_fd);
            close(mem_fd);
            return 1;
        }
        if (r == 0) {
            break;
        }
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(mem_fd, buf + off, (size_t)r - off);
            if (w <= 0) {
                if (w < 0 && errno == EINTR) {
                    continue;
                }
                close(src_fd);
                close(mem_fd);
                return 1;
            }
            off += (size_t)w;
        }
    }
    close(src_fd);

    if (lseek(mem_fd, 0, SEEK_SET) < 0) {
        close(mem_fd);
        return 1;
    }

    char arg0[] = "hi_qa_memfd_worker";
    char arg1[] = "--mode";
    char arg2[] = "memfd-worker";
    char arg3[] = "--status";
    char *child_argv[6];
    child_argv[0] = arg0;
    child_argv[1] = arg1;
    child_argv[2] = arg2;
    if (status_path != NULL && status_path[0] != '\0') {
        child_argv[3] = arg3;
        child_argv[4] = (char *)status_path;
        child_argv[5] = NULL;
    } else {
        child_argv[3] = NULL;
    }

    fexecve(mem_fd, child_argv, envp);
    close(mem_fd);
    return 1;
}

int main(int argc, char *argv[], char *envp[]) {
    /* Mandatory 15-second self-termination safety guard */
    alarm(HARD_TIMEOUT_SEC);

    const char *mode = NULL;
    const char *status_path = NULL;
    const char *proc_name = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && (i + 1) < argc) {
            mode = argv[++i];
        } else if (strcmp(argv[i], "--status") == 0 && (i + 1) < argc) {
            status_path = argv[++i];
        } else if (strcmp(argv[i], "--name") == 0 && (i + 1) < argc) {
            proc_name = argv[++i];
        }
    }

    if (mode == NULL) {
        fprintf(stderr, "Usage: %s --mode <twin|rapid-fork|memfd|sleep> [--status <path>] [--name <comm>]\n", argv[0]);
        return 2;
    }

    if (strcmp(mode, "twin") == 0) {
        return run_twin_mode(status_path);
    }
    if (strcmp(mode, "rapid-fork") == 0) {
        return run_rapid_fork_mode(status_path);
    }
    if (strcmp(mode, "memfd") == 0) {
        return run_memfd_mode(status_path, envp);
    }
    if (strcmp(mode, "memfd-worker") == 0) {
        return run_sleep_worker(status_path, "memfd", proc_name);
    }
    if (strcmp(mode, "sleep") == 0) {
        return run_sleep_worker(status_path, "sleep", proc_name);
    }

    fprintf(stderr, "Unknown mode: %s\n", mode);
    return 2;
}
