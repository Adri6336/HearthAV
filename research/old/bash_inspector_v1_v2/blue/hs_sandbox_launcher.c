/* SPDX-License-Identifier: MIT
 *
 * HearthShell Pillar E — Native C11 Kernel Sandbox Launcher (H9, RS-11..RS-14)
 *
 * Mandatory Rings 2 & 3 (Phase-1) without requiring unprivileged user namespaces:
 *   - Session isolation (`setsid()`) to detach controlling terminal (blocks TIOCSTI/TIOCLINUX)
 *   - `PR_SET_PDEATHSIG(SIGKILL)` + `PR_SET_DUMPABLE(0)` + `PR_SET_NO_NEW_PRIVS(1)`
 *   - Atomic FD remapping (req_fd -> FD 3, resp_fd -> FD 4), FDs 0/1/2 -> /dev/null (RS-12)
 *   - Full FD scrub (`close_range(5, ~0U, 0)` + `/proc/self/fd` fallback)
 *   - Hard `RLIMIT`s: AS=384 MiB, FSIZE=0, CORE=0, NOFILE=64, CPU=5s, STACK=8 MiB, MEMLOCK=0
 *   - Ring 3 Phase-1 Landlock (ABI v1..v10): strictly read-only Python + stdlib + blue/ + HearthAV/
 *   - Sanitized minimal `envp` (zero inherited parent secrets)
 *   - Isolated Python launch (`python3 -I -B -S hearthshell_sandbox_worker.py ...`)
 *
 * Fail-closed: any error exits non-zero immediately; never falls back to unsandboxed exec.
 */

#define _GNU_SOURCE

#include "hs_confinement.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#define HS_DEFAULT_AS_MIB       384UL
#define HS_MAX_AS_MIB           512UL
#define HS_MIN_AS_MIB           64UL
#define HS_DEFAULT_CPU_SEC      5UL
#define HS_MAX_CPU_SEC          30UL
#define HS_DEFAULT_NOFILE       64UL
#define HS_MIN_NOFILE           16UL
#define HS_MAX_NOFILE           64UL
#define HS_DEFAULT_STACK_BYTES  (8UL * 1024UL * 1024UL)
#define HS_IPC_REQ_FD           3
#define HS_IPC_RESP_FD          4

static int parse_u64(const char *s, uint64_t *out) {
    if (s == NULL || s[0] == '\0' || s[0] == '-') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)val;
    return 0;
}

static int apply_clamped_rlimit(int resource, rlim_t target) {
    struct rlimit cur;
    if (getrlimit(resource, &cur) != 0) {
        return -errno;
    }
    struct rlimit next;
    if (cur.rlim_max != RLIM_INFINITY && target > cur.rlim_max) {
        next.rlim_cur = cur.rlim_max;
        next.rlim_max = cur.rlim_max;
    } else {
        next.rlim_cur = target;
        next.rlim_max = target;
    }
    if (setrlimit(resource, &next) != 0) {
        return -errno;
    }
    return 0;
}

static int remap_ipc_fds(int req_fd, int resp_fd) {
    if (req_fd < 0 || resp_fd < 0 || req_fd == resp_fd) {
        return -EINVAL;
    }

    struct stat st_req;
    struct stat st_resp;
    if (fstat(req_fd, &st_req) < 0 || fstat(resp_fd, &st_resp) < 0) {
        return -EBADF;
    }
    if (!S_ISFIFO(st_req.st_mode) || !S_ISFIFO(st_resp.st_mode)) {
        return -EINVAL;
    }

    /* Relocate out of {0,1,2,3,4} first so swaps/overlaps cannot clobber either FD */
    int tmp_req = fcntl(req_fd, F_DUPFD_CLOEXEC, 10);
    if (tmp_req < 0) {
        return -errno;
    }
    int tmp_resp = fcntl(resp_fd, F_DUPFD_CLOEXEC, 10);
    if (tmp_resp < 0) {
        int saved = errno;
        close(tmp_req);
        return -saved;
    }

    if (dup2(tmp_req, HS_IPC_REQ_FD) < 0) {
        int saved = errno;
        close(tmp_req);
        close(tmp_resp);
        return -saved;
    }
    if (dup2(tmp_resp, HS_IPC_RESP_FD) < 0) {
        int saved = errno;
        close(tmp_req);
        close(tmp_resp);
        return -saved;
    }

    close(tmp_req);
    close(tmp_resp);

    /* Ensure FDs 3 and 4 survive execve (clear FD_CLOEXEC) */
    int fl3 = fcntl(HS_IPC_REQ_FD, F_GETFD);
    int fl4 = fcntl(HS_IPC_RESP_FD, F_GETFD);
    if (fl3 < 0 || fl4 < 0) {
        return -errno;
    }
    if (fcntl(HS_IPC_REQ_FD, F_SETFD, fl3 & ~FD_CLOEXEC) < 0 ||
        fcntl(HS_IPC_RESP_FD, F_SETFD, fl4 & ~FD_CLOEXEC) < 0) {
        return -errno;
    }
    return 0;
}

static void scrub_fds_from_5(void) {
    long rc = syscall(HS_NR_close_range, 5U, ~0U, 0U);
    if (rc == 0) {
        return;
    }

    /* Fallback 1: scan /proc/self/fd */
    int dirfd = open("/proc/self/fd", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dirfd >= 0) {
        DIR *d = fdopendir(dirfd);
        if (d != NULL) {
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (ent->d_name[0] < '0' || ent->d_name[0] > '9') {
                    continue;
                }
                uint64_t val = 0;
                if (parse_u64(ent->d_name, &val) == 0 && val >= 5 && val <= INT_MAX) {
                    int fd = (int)val;
                    if (fd != dirfd) {
                        (void)close(fd);
                    }
                }
            }
            closedir(d);
            return;
        }
        close(dirfd);
    }

    /* Fallback 2: bounded sweep */
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 4096) {
        max_fd = 1024;
    }
    for (int fd = 5; fd < (int)max_fd; fd++) {
        (void)close(fd);
    }
}

static void fail_exit(int code, const char *msg) {
    if (msg != NULL) {
        /* Best-effort diagnostic only before FD 2 is redirected */
        size_t len = strlen(msg);
        ssize_t ignored = write(STDERR_FILENO, msg, len);
        (void)ignored;
    }
    _exit(code);
}

int main(int argc, char **argv) {
    const char *python_bin = "/usr/bin/python3";
    const char *worker_script = NULL;
    const char *blue_dir = NULL;
    const char *hearthav_dir = NULL;
    int req_fd = HS_IPC_REQ_FD;
    int resp_fd = HS_IPC_RESP_FD;
    pid_t expected_ppid = 0;
    uint64_t as_mib = HS_DEFAULT_AS_MIB;
    uint64_t cpu_sec = HS_DEFAULT_CPU_SEC;
    uint64_t nofile = HS_DEFAULT_NOFILE;
    uint64_t max_requests = 32;
    int enable_probe_ops = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--python") == 0 && i + 1 < argc) {
            python_bin = argv[++i];
        } else if (strcmp(argv[i], "--worker") == 0 && i + 1 < argc) {
            worker_script = argv[++i];
        } else if (strcmp(argv[i], "--blue-dir") == 0 && i + 1 < argc) {
            blue_dir = argv[++i];
        } else if (strcmp(argv[i], "--hearthav-dir") == 0 && i + 1 < argc) {
            hearthav_dir = argv[++i];
        } else if (strcmp(argv[i], "--req-fd") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (parse_u64(argv[++i], &v) != 0 || v > 1024) {
                fail_exit(64, "hs_sandbox_launcher: invalid --req-fd\n");
            }
            req_fd = (int)v;
        } else if (strcmp(argv[i], "--resp-fd") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (parse_u64(argv[++i], &v) != 0 || v > 1024) {
                fail_exit(64, "hs_sandbox_launcher: invalid --resp-fd\n");
            }
            resp_fd = (int)v;
        } else if (strcmp(argv[i], "--parent-pid") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (parse_u64(argv[++i], &v) != 0 || v == 0 || v > INT_MAX) {
                fail_exit(64, "hs_sandbox_launcher: invalid --parent-pid\n");
            }
            expected_ppid = (pid_t)v;
        } else if (strcmp(argv[i], "--as-mib") == 0 && i + 1 < argc) {
            if (parse_u64(argv[++i], &as_mib) != 0 || as_mib < HS_MIN_AS_MIB || as_mib > HS_MAX_AS_MIB) {
                fail_exit(64, "hs_sandbox_launcher: invalid --as-mib\n");
            }
        } else if (strcmp(argv[i], "--cpu-sec") == 0 && i + 1 < argc) {
            if (parse_u64(argv[++i], &cpu_sec) != 0 || cpu_sec < 1 || cpu_sec > HS_MAX_CPU_SEC) {
                fail_exit(64, "hs_sandbox_launcher: invalid --cpu-sec\n");
            }
        } else if (strcmp(argv[i], "--nofile") == 0 && i + 1 < argc) {
            if (parse_u64(argv[++i], &nofile) != 0 || nofile < HS_MIN_NOFILE || nofile > HS_MAX_NOFILE) {
                fail_exit(64, "hs_sandbox_launcher: invalid --nofile\n");
            }
        } else if (strcmp(argv[i], "--max-requests") == 0 && i + 1 < argc) {
            if (parse_u64(argv[++i], &max_requests) != 0 || max_requests < 1 || max_requests > 32) {
                fail_exit(64, "hs_sandbox_launcher: invalid --max-requests\n");
            }
        } else if (strcmp(argv[i], "--enable-probe-ops") == 0) {
            enable_probe_ops = 1;
        } else {
            fail_exit(64, "hs_sandbox_launcher: unknown or malformed argument\n");
        }
    }

    if (getuid() != geteuid() || getgid() != getegid()) {
        fail_exit(66, "hs_sandbox_launcher: refusing setuid/setgid execution\n");
    }

    if (worker_script == NULL || blue_dir == NULL) {
        fail_exit(64, "hs_sandbox_launcher: --worker and --blue-dir are required\n");
    }

    /* Canonicalize paths BEFORE Landlock Phase-1 locks down the filesystem */
    char python_real[PATH_MAX];
    char worker_real[PATH_MAX];
    char blue_real[PATH_MAX];
    char hearthav_real[PATH_MAX];
    int has_hearthav = 0;

    if (realpath(python_bin, python_real) == NULL) {
        fail_exit(65, "hs_sandbox_launcher: failed to resolve --python\n");
    }
    if (realpath(worker_script, worker_real) == NULL) {
        fail_exit(65, "hs_sandbox_launcher: failed to resolve --worker\n");
    }
    if (realpath(blue_dir, blue_real) == NULL) {
        fail_exit(65, "hs_sandbox_launcher: failed to resolve --blue-dir\n");
    }
    {
        struct stat st_py, st_wk, st_bl;
        if (stat(python_real, &st_py) != 0 || !S_ISREG(st_py.st_mode) ||
            stat(worker_real, &st_wk) != 0 || !S_ISREG(st_wk.st_mode) ||
            stat(blue_real, &st_bl) != 0 || !S_ISDIR(st_bl.st_mode)) {
            fail_exit(65, "hs_sandbox_launcher: invalid file type for --python/--worker/--blue-dir\n");
        }
    }
    if (hearthav_dir != NULL && hearthav_dir[0] != '\0') {
        if (realpath(hearthav_dir, hearthav_real) != NULL) {
            has_hearthav = 1;
        }
    }

    /* 1. Ring 2: Session isolation (detach CTTY so TIOCSTI/TIOCLINUX is impossible) */
    if (setsid() < 0) {
        if (errno != EPERM || getsid(0) != getpid()) {
            fail_exit(70, "hs_sandbox_launcher: setsid failed\n");
        }
    }

    /* 2. Ring 2: Parent-death SIGKILL (PR_SET_DUMPABLE=0 is locked after parent /proc/<pid>/fd attestation) */
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0) {
        fail_exit(71, "hs_sandbox_launcher: PR_SET_PDEATHSIG failed\n");
    }
    if (expected_ppid > 0 && getppid() != expected_ppid) {
        _exit(72);
    }

    /* 3. Ring 2: Remap IPC pipes to FDs 3/4, redirect FDs 0/1/2 -> /dev/null, scrub FDs >= 5 */
    if (remap_ipc_fds(req_fd, resp_fd) < 0) {
        fail_exit(74, "hs_sandbox_launcher: IPC pipe FD remap failed\n");
    }
    if (hs_redirect_fd_devnull(STDIN_FILENO, O_RDONLY) < 0 ||
        hs_redirect_fd_devnull(STDOUT_FILENO, O_WRONLY) < 0 ||
        hs_redirect_fd_devnull(STDERR_FILENO, O_WRONLY) < 0) {
        _exit(75);
    }
    scrub_fds_from_5();

    /* 4. Ring 2: Hard RLIMITs (core=0, fsize=0, memlock=0, stack=8M, cpu=5s, as=384M) */
    if (apply_clamped_rlimit(RLIMIT_CORE, 0) < 0 ||
        apply_clamped_rlimit(RLIMIT_FSIZE, 0) < 0 ||
        apply_clamped_rlimit(RLIMIT_MEMLOCK, 0) < 0 ||
        apply_clamped_rlimit(RLIMIT_STACK, (rlim_t)HS_DEFAULT_STACK_BYTES) < 0 ||
        apply_clamped_rlimit(RLIMIT_CPU, (rlim_t)cpu_sec) < 0 ||
        apply_clamped_rlimit(RLIMIT_AS, (rlim_t)(as_mib * 1024UL * 1024UL)) < 0) {
        _exit(76);
    }

    /* 5. Ring 3 Phase-1 Landlock (ABI v1..v10): strictly read-only runtime + blue/ + HearthAV/ */
    const char *ro_exec_paths[12];
    size_t n_ro_exec = 0;
    ro_exec_paths[n_ro_exec++] = python_bin;
    if (strcmp(python_real, python_bin) != 0) {
        ro_exec_paths[n_ro_exec++] = python_real;
    }
    ro_exec_paths[n_ro_exec++] = "/usr/lib";
    ro_exec_paths[n_ro_exec++] = "/usr/lib64";
    ro_exec_paths[n_ro_exec++] = "/lib";
    ro_exec_paths[n_ro_exec++] = "/lib64";
    ro_exec_paths[n_ro_exec++] = "/usr/local/lib";
    ro_exec_paths[n_ro_exec++] = blue_real;

    const char *ro_data_paths[8];
    size_t n_ro_data = 0;
    ro_data_paths[n_ro_data++] = "/etc/ld.so.cache";
    ro_data_paths[n_ro_data++] = "/etc/ld.so.conf";
    ro_data_paths[n_ro_data++] = "/etc/ld.so.conf.d";
    ro_data_paths[n_ro_data++] = worker_real;
    if (has_hearthav) {
        ro_data_paths[n_ro_data++] = hearthav_real;
    }

    int landlock_abi = 0;
    if (hs_apply_landlock_phase1(ro_exec_paths, n_ro_exec, ro_data_paths, n_ro_data, &landlock_abi) < 0) {
        /* Fail-closed: NEVER execute Python without mandatory Landlock confinement */
        _exit(77);
    }

    /* Apply RLIMIT_NOFILE now that Phase-1 Landlock has closed all temporary O_PATH FDs */
    if (apply_clamped_rlimit(RLIMIT_NOFILE, (rlim_t)nofile) < 0) {
        _exit(78);
    }

    /* 6. Sanitized minimal environment (zero inherited parent variables) */
    char abi_env[48];
    (void)snprintf(abi_env, sizeof(abi_env), "HS_LANDLOCK_ABI=%d", landlock_abi);

    char *clean_envp[] = {
        "LC_ALL=C",
        "LANG=C",
        "PYTHONDONTWRITEBYTECODE=1",
        "PYTHONHASHSEED=0",
        "PYTHONNOUSERSITE=1",
        "HS_SANDBOX_PHASE1=1",
        abi_env,
        NULL
    };

    /* 7. Launch isolated Python worker (`python3 -I -B -S`) */
    char max_req_buf[16];
    (void)snprintf(max_req_buf, sizeof(max_req_buf), "%llu", (unsigned long long)max_requests);

    char *child_argv[16];
    int ai = 0;
    child_argv[ai++] = python_real;
    child_argv[ai++] = "-I";
    child_argv[ai++] = "-B";
    child_argv[ai++] = "-S";
    child_argv[ai++] = worker_real;
    child_argv[ai++] = "--blue-dir";
    child_argv[ai++] = blue_real;
    child_argv[ai++] = "--max-requests";
    child_argv[ai++] = max_req_buf;
    if (has_hearthav) {
        child_argv[ai++] = "--hearthav-dir";
        child_argv[ai++] = hearthav_real;
    }
    if (enable_probe_ops) {
        child_argv[ai++] = "--enable-probe-ops";
    }
    child_argv[ai] = NULL;

    execve(python_real, child_argv, clean_envp);
    _exit(126);
}
