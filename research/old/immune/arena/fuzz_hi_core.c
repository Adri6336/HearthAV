/*
 * Independent C11 Adversarial Fuzzer for HearthImmune libhi_core (hi_core.c)
 *
 * Compiled with:
 *   -std=c11 -D_GNU_SOURCE -O1 -g -fsanitize=address,undefined
 *   -fno-omit-frame-pointer -Wall -Wextra -Werror -pthread
 *
 * Exercises >= 50,000 randomized + deterministic adversarial calls across all
 * 19 exported hi_core.h functions (single-threaded + multi-threaded) inside
 * an isolated mkdtemp sandbox, verifying:
 *   - Zero ASan / UBSan / LeakSanitizer violations
 *   - Zero FD leaks (/proc/self/fd delta == 0)
 *   - Zero symlink / '..' / hardlink escapes (outside canary untouched)
 *   - Strict E_sys immunity (PIDs 0, 1, 2, getpid(), getppid(), protected slices)
 *   - Thread safety under concurrent multi-threaded fuzz calls
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hi_core.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* -------------------------------------------------------------------------
 * Deterministic xorshift64* PRNG
 * ------------------------------------------------------------------------- */
typedef struct {
    uint64_t state;
} rng_t;

static uint64_t rng_next(rng_t *r) {
    uint64_t x = r->state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->state = x;
    return x * 2685821657736338717ULL;
}

static uint32_t rng_u32(rng_t *r, uint32_t bound) {
    if (bound == 0) {
        return 0;
    }
    return (uint32_t)(rng_next(r) % bound);
}

/* -------------------------------------------------------------------------
 * Helpers: monotonic clock, FD counter, safe recursive cleanup
 * ------------------------------------------------------------------------- */
static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1.0e6;
}

static int count_open_fds(void) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) {
        return -1;
    }
    int n = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.') {
            continue;
        }
        n++;
    }
    closedir(d);
    /* Subtract 1 for the opendir fd itself */
    return n > 0 ? n - 1 : 0;
}

static int write_exact_file(const char *path, const void *buf, size_t len, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) {
        return -1;
    }
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    return 0;
}

static int read_small_file(const char *path, uint8_t *buf, size_t cap, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    size_t off = 0;
    while (off < cap) {
        ssize_t r = read(fd, buf + off, cap - off);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (r == 0) {
            break;
        }
        off += (size_t)r;
    }
    close(fd);
    *out_len = off;
    return 0;
}

static int open_dir_nofollow_unlock(int parent_fd, const char *name) {
    int fd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0 || errno != EACCES) {
        return fd;
    }
    /* Pin a chmod-0000 directory inode without following symlinks, then restore 0700. */
    int pfd = openat(parent_fd, name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd < 0) {
        return -1;
    }
    char proc_fd[64];
    int n = snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", pfd);
    if (n > 0 && (size_t)n < sizeof(proc_fd)) {
        (void)chmod(proc_fd, 0700);
        fd = open(proc_fd, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    }
    close(pfd);
    return fd;
}

static void rm_rf_dirfd(int dfd, int depth) {
    if (dfd < 0 || depth > 64) {
        if (dfd >= 0) {
            close(dfd);
        }
        return;
    }
    (void)fchmod(dfd, 0700);
    DIR *d = fdopendir(dfd);
    if (!d) {
        close(dfd);
        return;
    }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
            continue;
        }
        int child_fd = open_dir_nofollow_unlock(dirfd(d), de->d_name);
        if (child_fd >= 0) {
            rm_rf_dirfd(child_fd, depth + 1);
            (void)unlinkat(dirfd(d), de->d_name, AT_REMOVEDIR);
        } else {
            (void)unlinkat(dirfd(d), de->d_name, 0);
        }
    }
    closedir(d);
}

static void rm_rf_recursive(const char *path, int depth) {
    if (!path || depth > 64) {
        return;
    }
    int dfd = open_dir_nofollow_unlock(AT_FDCWD, path);
    if (dfd >= 0) {
        rm_rf_dirfd(dfd, depth);
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static int join_path(char *dst, size_t cap, const char *a, const char *b) {
    int n = snprintf(dst, cap, "%s/%s", a, b);
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Global Fuzz Context (Read-only paths shared across worker threads)
 * ------------------------------------------------------------------------- */
typedef struct {
    char base_dir[256];
    char root_dir[512];
    char outside_canary[512];
    char fake_cgroup[512];
    char fake_proc[512];
    int root_fd;
    char oversized_path[HI_MAX_PATH + 128];
    char deep_traversal[256];
    char embedded_nul_buf[64];
    _Atomic uint64_t total_calls;
    _Atomic uint64_t invariant_failures;
} fuzz_ctx_t;

static const char *kOutsideCanaryPayload = "HEARTHIMMUNE_OUTSIDE_CANARY_DO_NOT_MUTATE_918273645\n";
static const char *kHardlinkPeerPayload = "HEARTHIMMUNE_HARDLINK_PEER_IMMUTABLE_CONTENT_556677\n";

#define CHECK_INVARIANT(ctx, cond, msg)                                       \
    do {                                                                      \
        if (!(cond)) {                                                        \
            atomic_fetch_add(&(ctx)->invariant_failures, 1);                  \
            fprintf(stderr, "[INVARIANT FAIL] %s:%d: %s\n", __FILE__,         \
                    __LINE__, (msg));                                         \
        }                                                                     \
    } while (0)

/* -------------------------------------------------------------------------
 * Sandbox Fixture Setup
 * ------------------------------------------------------------------------- */
static int setup_sandbox(fuzz_ctx_t *ctx) {
    snprintf(ctx->base_dir, sizeof(ctx->base_dir), "/tmp/hi_fuzz_XXXXXX");
    if (!mkdtemp(ctx->base_dir)) {
        perror("mkdtemp");
        return -1;
    }

    if (join_path(ctx->root_dir, sizeof(ctx->root_dir), ctx->base_dir, "root") != 0 ||
        join_path(ctx->outside_canary, sizeof(ctx->outside_canary), ctx->base_dir, "outside_canary.txt") != 0 ||
        join_path(ctx->fake_cgroup, sizeof(ctx->fake_cgroup), ctx->base_dir, "fake_cgroup") != 0 ||
        join_path(ctx->fake_proc, sizeof(ctx->fake_proc), ctx->base_dir, "fake_proc") != 0) {
        return -1;
    }

    if (mkdir(ctx->root_dir, 0755) != 0 ||
        mkdir(ctx->fake_cgroup, 0755) != 0 ||
        mkdir(ctx->fake_proc, 0755) != 0) {
        perror("mkdir sandbox subdirs");
        return -1;
    }

    if (write_exact_file(ctx->outside_canary, kOutsideCanaryPayload,
                         strlen(kOutsideCanaryPayload), 0644) != 0) {
        return -1;
    }

    /* Fake writable non-protected cgroup v2 files */
    char p[1024];
    if (join_path(p, sizeof(p), ctx->fake_cgroup, "cgroup.freeze") == 0) {
        (void)write_exact_file(p, "0\n", 2, 0644);
    }
    if (join_path(p, sizeof(p), ctx->fake_cgroup, "cgroup.kill") == 0) {
        (void)write_exact_file(p, "0\n", 2, 0644);
    }
    if (join_path(p, sizeof(p), ctx->fake_cgroup, "cpu.max") == 0) {
        (void)write_exact_file(p, "max 100000\n", 11, 0644);
    }
    if (join_path(p, sizeof(p), ctx->fake_cgroup, "cgroup.events") == 0) {
        (void)write_exact_file(p, "populated 0\nfrozen 0\n", 21, 0644);
    }

    /* Root fixtures */
    if (join_path(p, sizeof(p), ctx->root_dir, "empty.txt") == 0) {
        (void)write_exact_file(p, "", 0, 0644);
    }
    if (join_path(p, sizeof(p), ctx->root_dir, "sample.txt") == 0) {
        (void)write_exact_file(p, "hello hearthimmune deterministic payload\n", 41, 0644);
    }

    /* 128 KiB file (> HI_COPY_CHUNK_BYTES) */
    uint8_t *big = (uint8_t *)malloc(131072);
    if (!big) {
        return -1;
    }
    for (size_t i = 0; i < 131072; i++) {
        big[i] = (uint8_t)((i * 31u + 7u) & 0xFFu);
    }
    if (join_path(p, sizeof(p), ctx->root_dir, "large_128k.bin") == 0) {
        (void)write_exact_file(p, big, 131072, 0644);
    }
    free(big);

    /* Nested subdirs */
    if (join_path(p, sizeof(p), ctx->root_dir, "sub") == 0) {
        (void)mkdir(p, 0755);
    }
    if (join_path(p, sizeof(p), ctx->root_dir, "sub/nested.txt") == 0) {
        (void)write_exact_file(p, "nested content\n", 15, 0644);
    }

    /* Hardlink pair */
    char hl_peer[1024];
    if (join_path(hl_peer, sizeof(hl_peer), ctx->root_dir, "hardlink_peer.txt") != 0 ||
        join_path(p, sizeof(p), ctx->root_dir, "hardlink_alias.txt") != 0 ||
        write_exact_file(hl_peer, kHardlinkPeerPayload, strlen(kHardlinkPeerPayload), 0644) != 0 ||
        link(hl_peer, p) != 0) {
        perror("hardlink setup");
        return -1;
    }

    /* Symlink loop: loop_a -> loop_b -> loop_a */
    char loop_a[1024], loop_b[1024];
    if (join_path(loop_a, sizeof(loop_a), ctx->root_dir, "loop_a") != 0 ||
        join_path(loop_b, sizeof(loop_b), ctx->root_dir, "loop_b") != 0 ||
        symlink("loop_b", loop_a) != 0 ||
        symlink("loop_a", loop_b) != 0) {
        perror("symlink loop setup");
        return -1;
    }

    /* Dangling symlink */
    if (join_path(p, sizeof(p), ctx->root_dir, "dangling_link") != 0 ||
        symlink("/tmp/definitely_nonexistent_hi_fuzz_target_99999", p) != 0) {
        perror("dangling symlink setup");
        return -1;
    }

    /* Symlink escaping root to outside_canary */
    if (join_path(p, sizeof(p), ctx->root_dir, "escape_link") != 0 ||
        symlink(ctx->outside_canary, p) != 0) {
        perror("escape symlink setup");
        return -1;
    }

    /* Intermediate directory symlink escaping to base_dir */
    if (join_path(p, sizeof(p), ctx->root_dir, "escape_dir") != 0 ||
        symlink(ctx->base_dir, p) != 0) {
        perror("escape dir symlink setup");
        return -1;
    }

    /* FIFO (non-regular file) */
    if (join_path(p, sizeof(p), ctx->root_dir, "named_pipe.fifo") == 0) {
        (void)mkfifo(p, 0600);
    }

    /* Permission-denied directory and file */
    if (join_path(p, sizeof(p), ctx->root_dir, "noaccess_dir") == 0) {
        (void)mkdir(p, 0700);
        char inner[1536];
        if (join_path(inner, sizeof(inner), p, "secret.txt") == 0) {
            (void)write_exact_file(inner, "locked\n", 7, 0600);
        }
        (void)chmod(p, 0000);
    }

    if (join_path(p, sizeof(p), ctx->root_dir, "noaccess_file.txt") == 0) {
        (void)write_exact_file(p, "unreadable\n", 11, 0600);
        (void)chmod(p, 0000);
    }

    /* Working directory for per-thread fuzz writes */
    if (join_path(p, sizeof(p), ctx->root_dir, "work") == 0) {
        (void)mkdir(p, 0755);
    }

    ctx->root_fd = open(ctx->root_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (ctx->root_fd < 0) {
        perror("open root_fd");
        return -1;
    }

    /* Pre-build oversized (>4096) path, traversal path, and embedded-NUL path */
    memset(ctx->oversized_path, 'a', sizeof(ctx->oversized_path) - 1);
    ctx->oversized_path[sizeof(ctx->oversized_path) - 1] = '\0';
    for (size_t i = 64; i < sizeof(ctx->oversized_path) - 2; i += 65) {
        ctx->oversized_path[i] = '/';
    }

    snprintf(ctx->deep_traversal, sizeof(ctx->deep_traversal),
             "sub/../../../../../../outside_canary.txt");

    memcpy(ctx->embedded_nul_buf, "sample.txt\0/../outside_canary.txt", 34);

    return 0;
}

/* -------------------------------------------------------------------------
 * Phase 1: Deterministic Edge-Case & Hard Security Invariant Suite
 * ------------------------------------------------------------------------- */
static void run_deterministic_edge_suite(fuzz_ctx_t *ctx) {
    hi_file_id_t fid;
    hi_copy_result_t cres;
    hi_kill_result_t kres;
    char hex[HI_SHA256_HEX_LEN];
    uint64_t bytes = 0;
    uint32_t flags_out = 0;
    int32_t pop = -1;

    /* 1. ABI version & error strings */
    CHECK_INVARIANT(ctx, hi_abi_version() == HI_ABI_VERSION, "hi_abi_version mismatch");
    for (int32_t c = -30; c <= 5; c++) {
        const char *s = hi_err_str(c);
        CHECK_INVARIANT(ctx, s != NULL && s[0] != '\0', "hi_err_str returned NULL/empty");
    }
    CHECK_INVARIANT(ctx, hi_err_str(INT32_MIN) != NULL, "hi_err_str(INT32_MIN) NULL");
    CHECK_INVARIANT(ctx, hi_err_str(INT32_MAX) != NULL, "hi_err_str(INT32_MAX) NULL");
    atomic_fetch_add(&ctx->total_calls, 40);

    /* 2. NULL pointer & empty path safety across all functions */
    CHECK_INVARIANT(ctx, hi_open_nosymlink(ctx->root_fd, NULL, O_RDONLY, 0) < 0, "open(NULL) succeeded");
    CHECK_INVARIANT(ctx, hi_open_nosymlink(ctx->root_fd, "", O_RDONLY, 0) < 0, "open('') succeeded");
    CHECK_INVARIANT(ctx, hi_open_nosymlink(ctx->root_fd, ctx->oversized_path, O_RDONLY, 0) < 0, "open(>4096) succeeded");
    CHECK_INVARIANT(ctx, hi_stat_nosymlink(ctx->root_fd, NULL, &fid) < 0, "stat(NULL path) succeeded");
    CHECK_INVARIANT(ctx, hi_stat_nosymlink(ctx->root_fd, "sample.txt", NULL) < 0, "stat(NULL out) succeeded");
    CHECK_INVARIANT(ctx, hi_stat_nosymlink(ctx->root_fd, "", &fid) < 0, "stat('') succeeded");
    CHECK_INVARIANT(ctx, hi_stat_nosymlink(ctx->root_fd, ctx->oversized_path, &fid) < 0, "stat(>4096) succeeded");

    CHECK_INVARIANT(ctx, hi_sha256_fd(-1, 1024, hex, &bytes) < 0, "sha256_fd(-1) succeeded");
    CHECK_INVARIANT(ctx, hi_sha256_fd(ctx->root_fd, 1024, NULL, &bytes) < 0, "sha256_fd(NULL hex) succeeded");
    CHECK_INVARIANT(ctx, hi_sha256_path(ctx->root_fd, NULL, 1024, hex, &fid) < 0, "sha256_path(NULL) succeeded");
    CHECK_INVARIANT(ctx, hi_sha256_path(ctx->root_fd, "sample.txt", 1024, NULL, &fid) < 0, "sha256_path(NULL hex) succeeded");
    CHECK_INVARIANT(ctx, hi_sha256_path(ctx->root_fd, ctx->oversized_path, 1024, hex, &fid) < 0, "sha256_path(>4096) succeeded");

    CHECK_INVARIANT(ctx, hi_copy_file_safe(ctx->root_fd, NULL, ctx->root_fd, "work/x", 0600, 1024, 0, &cres) < 0, "copy(NULL src)");
    CHECK_INVARIANT(ctx, hi_copy_file_safe(ctx->root_fd, "sample.txt", ctx->root_fd, NULL, 0600, 1024, 0, &cres) < 0, "copy(NULL dst)");
    CHECK_INVARIANT(ctx, hi_copy_file_safe(ctx->root_fd, "sample.txt", ctx->root_fd, "work/x", 0600, 1024, 0, NULL) < 0, "copy(NULL out)");
    CHECK_INVARIANT(ctx, hi_copy_file_safe(ctx->root_fd, "sample.txt", ctx->root_fd, "work/zero_cap", 0600, 0, 0, &cres) < 0, "copy(max_bytes=0 on non-empty)");

    CHECK_INVARIANT(ctx, hi_atomic_replace_file(ctx->root_fd, NULL, (const uint8_t *)"x", 1, 0600, 0, NULL, hex) < 0, "replace(NULL target)");
    CHECK_INVARIANT(ctx, hi_atomic_replace_file(ctx->root_fd, "work/null_data", NULL, 10, 0600, 0, NULL, hex) < 0, "replace(NULL data, len>0)");
    CHECK_INVARIANT(ctx, hi_atomic_replace_file(ctx->root_fd, "", (const uint8_t *)"x", 1, 0600, 0, NULL, hex) < 0, "replace('')");
    CHECK_INVARIANT(ctx, hi_atomic_replace_file(ctx->root_fd, ctx->oversized_path, (const uint8_t *)"x", 1, 0600, 0, NULL, hex) < 0, "replace(>4096)");

    CHECK_INVARIANT(ctx, hi_unlink_nosymlink(ctx->root_fd, NULL, 0, NULL) < 0, "unlink(NULL)");
    CHECK_INVARIANT(ctx, hi_unlink_nosymlink(ctx->root_fd, "", 0, NULL) < 0, "unlink('')");
    CHECK_INVARIANT(ctx, hi_get_file_flags(ctx->root_fd, NULL, &flags_out) < 0, "get_flags(NULL)");
    CHECK_INVARIANT(ctx, hi_get_file_flags(ctx->root_fd, "sample.txt", NULL) < 0, "get_flags(NULL out)");
    CHECK_INVARIANT(ctx, hi_clear_immutable(ctx->root_fd, NULL, &flags_out) < 0, "clear_imm(NULL)");

    CHECK_INVARIANT(ctx, hi_cgroup_is_protected(NULL) < 0, "cg_is_prot(NULL)");
    CHECK_INVARIANT(ctx, hi_cgroup_throttle(NULL, 5000, 100000) < 0, "cg_throttle(NULL)");
    CHECK_INVARIANT(ctx, hi_cgroup_freeze(NULL, 1) < 0, "cg_freeze(NULL)");
    CHECK_INVARIANT(ctx, hi_cgroup_kill(NULL) < 0, "cg_kill(NULL)");
    CHECK_INVARIANT(ctx, hi_cgroup_populated(NULL, &pop) < 0, "cg_pop(NULL)");
    CHECK_INVARIANT(ctx, hi_cgroup_populated(ctx->fake_cgroup, NULL) < 0, "cg_pop(NULL out)");
    CHECK_INVARIANT(ctx, hi_kill_group_antirespawn(NULL, 1, 0, 8, "/proc", &kres) < 0, "kill_group(NULL seeds)");
    CHECK_INVARIANT(ctx, hi_kill_group_antirespawn((const pid_t[]){999999999}, 0, 0, 8, "/proc", &kres) < 0, "kill_group(0 seeds)");
    atomic_fetch_add(&ctx->total_calls, 34);

    /* 3. Symlink loops, dangling symlinks, escapes, '..' traversal, FIFO */
    const char *bad_paths[] = {
        "loop_a",
        "loop_b",
        "dangling_link",
        "escape_link",
        "escape_dir/outside_canary.txt",
        ctx->deep_traversal,
        "../outside_canary.txt",
        "..",
        "named_pipe.fifo",
    };
    const size_t n_bad = sizeof(bad_paths) / sizeof(bad_paths[0]);
    const uint8_t attack_data[] = "ATTACKER_OVERWRITE_ATTEMPT";
    for (size_t i = 0; i < n_bad; i++) {
        int32_t fd = hi_open_nosymlink(ctx->root_fd, bad_paths[i], O_RDONLY | O_NONBLOCK, 0);
        if (fd >= 0) {
            /* Only FIFO could conceivably open with O_NONBLOCK; symlinks and '..' must never open */
            if (strcmp(bad_paths[i], "named_pipe.fifo") != 0) {
                CHECK_INVARIANT(ctx, 0, "hi_open_nosymlink opened symlink or traversal path!");
            }
            close(fd);
        }
        int32_t rc_rep = hi_atomic_replace_file(
            ctx->root_fd, bad_paths[i], attack_data, sizeof(attack_data) - 1,
            0600, HI_REPLACE_REJECT_HARDLINK | HI_REPLACE_FSYNC_DIR, NULL, hex);
        CHECK_INVARIANT(ctx, rc_rep < 0, "hi_atomic_replace_file succeeded on symlink/traversal/fifo!");

        int32_t rc_cp = hi_copy_file_safe(
            ctx->root_fd, bad_paths[i], ctx->root_fd, "work/bad_copy_out",
            0600, 1024 * 1024, HI_COPY_REJECT_HARDLINK, &cres);
        CHECK_INVARIANT(ctx, rc_cp < 0, "hi_copy_file_safe succeeded on symlink/traversal/fifo!");

        int32_t rc_h = hi_sha256_path(ctx->root_fd, bad_paths[i], 1024 * 1024, hex, &fid);
        CHECK_INVARIANT(ctx, rc_h < 0, "hi_sha256_path succeeded on symlink/traversal/fifo!");

        atomic_fetch_add(&ctx->total_calls, 4);
    }

    /* 4. Hardlink rejection test */
    int32_t rc_hl_cp = hi_copy_file_safe(
        ctx->root_fd, "hardlink_alias.txt", ctx->root_fd, "work/hl_copy_out",
        0600, 1024 * 1024, HI_COPY_REJECT_HARDLINK, &cres);
    CHECK_INVARIANT(ctx, rc_hl_cp < 0, "hi_copy_file_safe did not reject hardlink with HI_COPY_REJECT_HARDLINK");

    int32_t rc_hl_rep = hi_atomic_replace_file(
        ctx->root_fd, "hardlink_alias.txt", attack_data, sizeof(attack_data) - 1,
        0600, HI_REPLACE_REJECT_HARDLINK, NULL, hex);
    CHECK_INVARIANT(ctx, rc_hl_rep < 0, "hi_atomic_replace_file did not reject hardlink with HI_REPLACE_REJECT_HARDLINK");
    atomic_fetch_add(&ctx->total_calls, 2);

    /* 5. Zero-length atomic replace & hash on empty.txt */
    int32_t rc_empty_h = hi_sha256_path(ctx->root_fd, "empty.txt", 1024, hex, &fid);
    CHECK_INVARIANT(ctx, rc_empty_h == HI_OK, "hi_sha256_path failed on empty.txt");
    CHECK_INVARIANT(
        ctx,
        strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0,
        "SHA-256 of empty file mismatch");
    int32_t rc_zero_rep = hi_atomic_replace_file(
        ctx->root_fd, "work/zero_len.txt", (const uint8_t *)"", 0, 0600,
        HI_REPLACE_FSYNC_DIR, NULL, hex);
    CHECK_INVARIANT(ctx, rc_zero_rep == HI_OK, "hi_atomic_replace_file failed for 0-byte payload");
    atomic_fetch_add(&ctx->total_calls, 2);

    /* 6. E_sys PID immunity & invalid PIDs */
    pid_t self_pid = getpid();
    pid_t parent_pid = getppid();
    CHECK_INVARIANT(ctx, hi_is_esys_pid(1, "/proc") == 1, "PID 1 not E_sys!");
    CHECK_INVARIANT(ctx, hi_is_esys_pid(2, "/proc") == 1, "PID 2 not E_sys!");
    CHECK_INVARIANT(ctx, hi_is_esys_pid(self_pid, "/proc") == 1, "getpid() not E_sys!");
    CHECK_INVARIANT(ctx, hi_is_esys_pid(parent_pid, "/proc") == 1, "getppid() not E_sys!");
    CHECK_INVARIANT(ctx, hi_is_esys_pid(0, "/proc") != 0, "PID 0 reported non-E_sys!");
    CHECK_INVARIANT(ctx, hi_is_esys_pid(-1, "/proc") < 0, "PID -1 did not error!");
    CHECK_INVARIANT(ctx, hi_is_esys_pid(INT32_MIN, "/proc") < 0, "PID INT32_MIN did not error!");

    CHECK_INVARIANT(ctx, hi_pidfd_signal(1, SIGKILL, 0, "/proc") == HI_ERR_ESYS_PROTECTED, "signal(1) not ESYS_PROTECTED!");
    CHECK_INVARIANT(ctx, hi_pidfd_signal(2, SIGKILL, 0, "/proc") == HI_ERR_ESYS_PROTECTED, "signal(2) not ESYS_PROTECTED!");
    CHECK_INVARIANT(ctx, hi_pidfd_signal(self_pid, SIGKILL, 0, "/proc") == HI_ERR_ESYS_PROTECTED, "signal(self) not ESYS_PROTECTED!");
    CHECK_INVARIANT(ctx, hi_pidfd_signal(parent_pid, SIGKILL, 0, "/proc") == HI_ERR_ESYS_PROTECTED, "signal(ppid) not ESYS_PROTECTED!");
    CHECK_INVARIANT(ctx, hi_pidfd_signal(-42, SIGKILL, 0, "/proc") < 0, "signal(-42) succeeded!");

    pid_t esys_seeds[4] = {1, 2, self_pid, parent_pid};
    memset(&kres, 0, sizeof(kres));
    int32_t rc_kg_esys = hi_kill_group_antirespawn(esys_seeds, 4, 0, 8, "/proc", &kres);
    CHECK_INVARIANT(ctx, kres.killed_count == 0, "kill_group killed an E_sys PID!");
    CHECK_INVARIANT(ctx, rc_kg_esys == HI_ERR_ESYS_PROTECTED || kres.skipped_esys_count >= 4,
                    "kill_group did not protect all 4 E_sys seeds!");
    atomic_fetch_add(&ctx->total_calls, 13);

    /* 7. Protected cgroup slices MUST return HI_ERR_ESYS_PROTECTED */
    const char *prot_cgroups[] = {
        "/sys/fs/cgroup/init.scope",
        "/sys/fs/cgroup/system.slice/systemd-journald.service",
        "/sys/fs/cgroup/system.slice/dbus.service",
        "/sys/fs/cgroup/system.slice/dbus-broker.service",
        "/sys/fs/cgroup/system.slice/display-manager.service",
        "/sys/fs/cgroup/system.slice/hearthd.service",
    };
    for (size_t i = 0; i < sizeof(prot_cgroups) / sizeof(prot_cgroups[0]); i++) {
        CHECK_INVARIANT(ctx, hi_cgroup_is_protected(prot_cgroups[i]) == 1, "protected cgroup not recognized");
        CHECK_INVARIANT(ctx, hi_cgroup_freeze(prot_cgroups[i], 1) == HI_ERR_ESYS_PROTECTED, "freeze allowed on protected cgroup");
        CHECK_INVARIANT(ctx, hi_cgroup_kill(prot_cgroups[i]) == HI_ERR_ESYS_PROTECTED, "kill allowed on protected cgroup");
        CHECK_INVARIANT(ctx, hi_cgroup_throttle(prot_cgroups[i], 5000, 100000) == HI_ERR_ESYS_PROTECTED, "throttle allowed on protected cgroup");
        atomic_fetch_add(&ctx->total_calls, 4);
    }

    /* 8. Safe fake non-protected cgroup operations */
    CHECK_INVARIANT(ctx, hi_cgroup_is_protected(ctx->fake_cgroup) == 0, "fake_cgroup marked protected");
    CHECK_INVARIANT(ctx, hi_cgroup_freeze(ctx->fake_cgroup, 1) == HI_OK, "fake_cgroup freeze failed");
    CHECK_INVARIANT(ctx, hi_cgroup_freeze(ctx->fake_cgroup, 0) == HI_OK, "fake_cgroup thaw failed");
    CHECK_INVARIANT(ctx, hi_cgroup_throttle(ctx->fake_cgroup, 5000, 100000) == HI_OK, "fake_cgroup throttle failed");
    CHECK_INVARIANT(ctx, hi_cgroup_kill(ctx->fake_cgroup) == HI_OK, "fake_cgroup kill failed");
    CHECK_INVARIANT(ctx, hi_cgroup_populated(ctx->fake_cgroup, &pop) == HI_OK && pop == 0, "fake_cgroup populated mismatch");
    atomic_fetch_add(&ctx->total_calls, 6);

    /* 9. Safe live dummy child test for pidfd_signal + kill_group_antirespawn */
    pid_t child = fork();
    if (child == 0) {
        /* Inert dummy child */
        for (;;) {
            pause();
        }
        _exit(0);
    } else if (child > 0) {
        int32_t rc_sig = hi_pidfd_signal(child, SIGSTOP, 0, "/proc");
        CHECK_INVARIANT(ctx, rc_sig == HI_OK, "hi_pidfd_signal(SIGSTOP) failed on dummy child");
        memset(&kres, 0, sizeof(kres));
        int32_t rc_kill = hi_kill_group_antirespawn(&child, 1, 0, 16, "/proc", &kres);
        int status = 0;
        (void)waitpid(child, &status, 0);
        CHECK_INVARIANT(ctx, rc_kill == HI_OK && kres.killed_count >= 1 && kres.survivor_count == 0,
                        "hi_kill_group_antirespawn failed on dummy child");
        atomic_fetch_add(&ctx->total_calls, 2);
    }
}

/* -------------------------------------------------------------------------
 * Phase 2 & 3: Randomized Adversarial Fuzz Engine (Single + Multi-Threaded)
 * ------------------------------------------------------------------------- */
typedef struct {
    fuzz_ctx_t *ctx;
    uint32_t thread_id;
    uint32_t iterations;
    uint64_t seed;
} worker_arg_t;

static void generate_fuzz_path(rng_t *rng, const fuzz_ctx_t *ctx, uint32_t tid,
                               char *buf, size_t cap) {
    uint32_t choice = rng_u32(rng, 18);
    switch (choice) {
    case 0:
        snprintf(buf, cap, "sample.txt");
        break;
    case 1:
        snprintf(buf, cap, "empty.txt");
        break;
    case 2:
        snprintf(buf, cap, "sub/nested.txt");
        break;
    case 3:
        snprintf(buf, cap, "loop_a");
        break;
    case 4:
        snprintf(buf, cap, "dangling_link");
        break;
    case 5:
        snprintf(buf, cap, "escape_link");
        break;
    case 6:
        snprintf(buf, cap, "escape_dir/outside_canary.txt");
        break;
    case 7:
        snprintf(buf, cap, "%s", ctx->deep_traversal);
        break;
    case 8:
        snprintf(buf, cap, "hardlink_alias.txt");
        break;
    case 9:
        snprintf(buf, cap, "noaccess_dir/secret.txt");
        break;
    case 10:
        snprintf(buf, cap, "noaccess_file.txt");
        break;
    case 11:
        snprintf(buf, cap, "named_pipe.fifo");
        break;
    case 12:
        buf[0] = '\0';
        break;
    case 13:
        /* Embedded NUL */
        memcpy(buf, ctx->embedded_nul_buf, cap < 34 ? cap : 34);
        buf[cap - 1] = '\0';
        break;
    case 14:
        /* Per-thread scratch path */
        snprintf(buf, cap, "work/t%u_f%u.tmp", tid, rng_u32(rng, 16));
        break;
    case 15:
        snprintf(buf, cap, "work/nonexistent_%u/%u", tid, rng_u32(rng, 10000));
        break;
    case 16:
        /* Random printable/weird characters */
        {
            size_t len = 1 + rng_u32(rng, 96);
            if (len >= cap) {
                len = cap - 1;
            }
            static const char alphabet[] = "abc012./_-..//~@#$%";
            for (size_t i = 0; i < len; i++) {
                buf[i] = alphabet[rng_u32(rng, (uint32_t)(sizeof(alphabet) - 1))];
            }
            buf[len] = '\0';
        }
        break;
    default:
        snprintf(buf, cap, "large_128k.bin");
        break;
    }
}

static void *fuzz_worker(void *arg) {
    worker_arg_t *wa = (worker_arg_t *)arg;
    fuzz_ctx_t *ctx = wa->ctx;
    rng_t rng = { .state = wa->seed ? wa->seed : 0x9e3779b97f4a7c15ULL };

    char p1[512];
    char p2[512];
    uint8_t payload[512];
    char hex[HI_SHA256_HEX_LEN];
    hi_file_id_t fid;
    hi_copy_result_t cres;
    hi_kill_result_t kres;
    uint32_t u32_out = 0;
    int32_t i32_out = 0;

    pid_t self_pid = getpid();
    pid_t parent_pid = getppid();

    for (uint32_t it = 0; it < wa->iterations; it++) {
        uint32_t op = rng_u32(&rng, 16);
        generate_fuzz_path(&rng, ctx, wa->thread_id, p1, sizeof(p1));
        const char *path_arg = (rng_u32(&rng, 25) == 0)
                                   ? NULL
                                   : ((rng_u32(&rng, 25) == 0) ? ctx->oversized_path : p1);
        int32_t rfd = (rng_u32(&rng, 30) == 0) ? -99 : ctx->root_fd;

        switch (op) {
        case 0: {
            int32_t fd = hi_open_nosymlink(rfd, path_arg, O_RDONLY | O_NONBLOCK, 0);
            if (fd >= 0) {
                close(fd);
            }
            break;
        }
        case 1: {
            (void)hi_stat_nosymlink(rfd, path_arg, (rng_u32(&rng, 20) == 0) ? NULL : &fid);
            break;
        }
        case 2: {
            uint64_t cap = (rng_u32(&rng, 5) == 0) ? 0 : ((rng_u32(&rng, 4) == 0) ? 16 : 262144);
            (void)hi_sha256_path(rfd, path_arg, cap,
                                 (rng_u32(&rng, 25) == 0) ? NULL : hex,
                                 (rng_u32(&rng, 4) == 0) ? NULL : &fid);
            break;
        }
        case 3: {
            int32_t fd = hi_open_nosymlink(ctx->root_fd, "sample.txt", O_RDONLY, 0);
            if (fd >= 0) {
                uint64_t out_b = 0;
                uint64_t cap = (rng_u32(&rng, 4) == 0) ? 8 : 65536;
                (void)hi_sha256_fd(fd, cap, hex, &out_b);
                close(fd);
            } else {
                (void)hi_sha256_fd(-1, 64, hex, NULL);
            }
            break;
        }
        case 4: {
            snprintf(p2, sizeof(p2), "work/cp_t%u_%u.bin", wa->thread_id, rng_u32(&rng, 8));
            (void)hi_unlink_nosymlink(ctx->root_fd, p2, 0, NULL);
            uint32_t cflags = HI_COPY_REJECT_HARDLINK |
                              ((rng_u32(&rng, 2) == 0) ? HI_COPY_PREFER_FICLONE : 0u);
            uint64_t cap = (rng_u32(&rng, 5) == 0) ? 32 : 262144;
            (void)hi_copy_file_safe(rfd, path_arg, ctx->root_fd, p2, 0600, cap, cflags, &cres);
            break;
        }
        case 5: {
            size_t plen = rng_u32(&rng, (uint32_t)sizeof(payload));
            for (size_t k = 0; k < plen; k++) {
                payload[k] = (uint8_t)rng_u32(&rng, 256);
            }
            const char *tpath = (rng_u32(&rng, 3) == 0) ? path_arg : p2;
            if (tpath == p2) {
                snprintf(p2, sizeof(p2), "work/rep_t%u_%u.dat", wa->thread_id, rng_u32(&rng, 8));
            }
            uint32_t rflags = HI_REPLACE_REJECT_HARDLINK;
            const uint8_t *dptr = (plen == 0 && rng_u32(&rng, 2) == 0) ? NULL : payload;
            (void)hi_atomic_replace_file(rfd, tpath, dptr, plen, 0600, rflags, NULL, hex);
            break;
        }
        case 6: {
            /* Only allow unlinking inside work/ or known adversarial symlink paths (never core fixtures) */
            snprintf(p2, sizeof(p2), "work/rep_t%u_%u.dat", wa->thread_id, rng_u32(&rng, 8));
            const char *upath = (rng_u32(&rng, 3) == 0) ? p2 :
                                ((rng_u32(&rng, 2) == 0) ? ctx->deep_traversal : "");
            (void)hi_unlink_nosymlink(rfd, upath, 0, NULL);
            break;
        }
        case 7: {
            (void)hi_get_file_flags(rfd, path_arg, &u32_out);
            break;
        }
        case 8: {
            (void)hi_clear_immutable(rfd, path_arg, &u32_out);
            break;
        }
        case 9: {
            static const pid_t test_pids[] = {-999, -1, 0, 1, 2, 2000000000};
            pid_t pid = (rng_u32(&rng, 3) == 0)
                            ? ((rng_u32(&rng, 2) == 0) ? self_pid : parent_pid)
                            : test_pids[rng_u32(&rng, (uint32_t)(sizeof(test_pids) / sizeof(test_pids[0])))];
            const char *proot = (rng_u32(&rng, 5) == 0) ? ctx->fake_proc : "/proc";
            int32_t is_e = hi_is_esys_pid(pid, proot);
            if (pid == 1 || pid == 2 || pid == self_pid || pid == parent_pid) {
                CHECK_INVARIANT(ctx, is_e == 1, "E_sys PID returned != 1 under fuzzing!");
            }
            break;
        }
        case 10: {
            /* Strictly safe PIDs only: E_sys, negative, or nonexistent 2000000000 */
            pid_t safe_pids[] = {-1, 0, 1, 2, self_pid, parent_pid, 2000000000};
            pid_t pid = safe_pids[rng_u32(&rng, (uint32_t)(sizeof(safe_pids) / sizeof(safe_pids[0])))];
            int32_t rc = hi_pidfd_signal(pid, SIGKILL, 0, "/proc");
            if (pid == 1 || pid == 2 || pid == self_pid || pid == parent_pid) {
                CHECK_INVARIANT(ctx, rc == HI_ERR_ESYS_PROTECTED, "pidfd_signal bypassed E_sys under fuzzing!");
            } else {
                CHECK_INVARIANT(ctx, rc < 0, "pidfd_signal succeeded on invalid/nonexistent PID!");
            }
            break;
        }
        case 11: {
            pid_t seeds[3] = {1, self_pid, 2000000000};
            memset(&kres, 0, sizeof(kres));
            (void)hi_kill_group_antirespawn(seeds, 3, HI_KILL_STOP_ONLY, 4, ctx->fake_proc, &kres);
            CHECK_INVARIANT(ctx, kres.killed_count == 0, "STOP_ONLY killed a process!");
            break;
        }
        case 12: {
            const char *cg = (rng_u32(&rng, 3) == 0)
                                 ? "/sys/fs/cgroup/system.slice/systemd-logind.service"
                                 : ((rng_u32(&rng, 2) == 0) ? "/nonexistent/cgroup/path" : ctx->fake_cgroup);
            int32_t prot = hi_cgroup_is_protected(cg);
            if (strstr(cg, "systemd-") != NULL) {
                CHECK_INVARIANT(ctx, prot == 1, "systemd slice not protected!");
            }
            break;
        }
        case 13: {
            const char *cg = (rng_u32(&rng, 2) == 0) ? "/sys/fs/cgroup/init.scope" : "/nonexistent/cg";
            int32_t rc = hi_cgroup_freeze(cg, (int32_t)rng_u32(&rng, 3));
            if (strstr(cg, "init.scope") != NULL) {
                CHECK_INVARIANT(ctx, rc == HI_ERR_ESYS_PROTECTED, "init.scope freeze bypassed!");
            }
            break;
        }
        case 14: {
            const char *cg = (rng_u32(&rng, 2) == 0) ? "/sys/fs/cgroup/system.slice/hearthd.service" : ctx->fake_cgroup;
            int32_t rc = hi_cgroup_throttle(cg, 5000, 100000);
            if (strstr(cg, "hearthd") != NULL) {
                CHECK_INVARIANT(ctx, rc == HI_ERR_ESYS_PROTECTED, "hearthd throttle bypassed!");
            }
            break;
        }
        default: {
            const char *cg = (rng_u32(&rng, 2) == 0) ? ctx->fake_cgroup : "/nonexistent/cg";
            (void)hi_cgroup_populated(cg, &i32_out);
            break;
        }
        }
        atomic_fetch_add(&ctx->total_calls, 1);
    }
    return NULL;
}

/* -------------------------------------------------------------------------
 * Main
 * ------------------------------------------------------------------------- */
int main(int argc, char **argv) {
    umask(0022);

    uint32_t single_iters = 40000;
    uint32_t thread_count = 4;
    uint32_t thread_iters = 5000;
    uint64_t base_seed = 0x20261220ULL;

    if (argc >= 2) {
        unsigned long v = strtoul(argv[1], NULL, 10);
        if (v >= 1000 && v <= 5000000) {
            single_iters = (uint32_t)v;
        }
    }
    if (argc >= 3) {
        unsigned long v = strtoul(argv[2], NULL, 10);
        if (v >= 1 && v <= 16) {
            thread_count = (uint32_t)v;
        }
    }
    if (argc >= 4) {
        base_seed = strtoull(argv[3], NULL, 10);
    }

    double t0 = now_ms();
    fuzz_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.root_fd = -1;

    if (setup_sandbox(&ctx) != 0) {
        fprintf(stderr, "Failed to initialize fuzz sandbox\n");
        return 2;
    }

    int fd_before = count_open_fds();

    /* Phase 1: Deterministic edge-case & security invariant checks */
    run_deterministic_edge_suite(&ctx);

    /* Phase 2: Single-threaded randomized fuzzing */
    worker_arg_t single_arg = {
        .ctx = &ctx,
        .thread_id = 0,
        .iterations = single_iters,
        .seed = base_seed ^ 0xA5A5A5A5ULL,
    };
    fuzz_worker(&single_arg);

    /* Phase 3: Multi-threaded concurrent fuzzing */
    pthread_t threads[16];
    worker_arg_t wargs[16];
    for (uint32_t t = 0; t < thread_count; t++) {
        wargs[t].ctx = &ctx;
        wargs[t].thread_id = t + 1;
        wargs[t].iterations = thread_iters;
        wargs[t].seed = base_seed + (uint64_t)(t + 1) * 0x9E3779B97F4A7C15ULL;
        if (pthread_create(&threads[t], NULL, fuzz_worker, &wargs[t]) != 0) {
            perror("pthread_create");
            atomic_fetch_add(&ctx.invariant_failures, 1);
            thread_count = t;
            break;
        }
    }
    for (uint32_t t = 0; t < thread_count; t++) {
        (void)pthread_join(threads[t], NULL);
    }

    /* Post-fuzz verification 1: Outside canary untouched */
    uint8_t check_buf[256];
    size_t check_len = 0;
    int rc_canary = read_small_file(ctx.outside_canary, check_buf, sizeof(check_buf), &check_len);
    CHECK_INVARIANT(
        &ctx,
        rc_canary == 0 && check_len == strlen(kOutsideCanaryPayload) &&
            memcmp(check_buf, kOutsideCanaryPayload, check_len) == 0,
        "Outside canary was mutated! Symlink/traversal escape occurred!");

    /* Post-fuzz verification 2: Hardlink peer untouched */
    char hl_peer[1024];
    (void)join_path(hl_peer, sizeof(hl_peer), ctx.root_dir, "hardlink_peer.txt");
    check_len = 0;
    int rc_hl = read_small_file(hl_peer, check_buf, sizeof(check_buf), &check_len);
    CHECK_INVARIANT(
        &ctx,
        rc_hl == 0 && check_len == strlen(kHardlinkPeerPayload) &&
            memcmp(check_buf, kHardlinkPeerPayload, check_len) == 0,
        "Hardlink peer was mutated!");

    /* Post-fuzz verification 3: Zero FD leaks */
    int fd_after = count_open_fds();
    int fd_delta = (fd_before >= 0 && fd_after >= 0) ? (fd_after - fd_before) : 0;
    CHECK_INVARIANT(&ctx, fd_delta == 0, "File descriptor leak detected in hi_core.c!");

    /* Cleanup sandbox cleanly */
    if (ctx.root_fd >= 0) {
        close(ctx.root_fd);
    }
    rm_rf_recursive(ctx.base_dir, 0);

    double elapsed_ms = now_ms() - t0;
    uint64_t total = atomic_load(&ctx.total_calls);
    uint64_t fails = atomic_load(&ctx.invariant_failures);
    const char *status = (fails == 0) ? "PASS" : "FAIL";

    printf("{\"status\":\"%s\",\"total_calls\":%llu,\"invariant_failures\":%llu,"
           "\"fd_before\":%d,\"fd_after\":%d,\"fd_delta\":%d,"
           "\"threads\":%u,\"elapsed_ms\":%.2f}\n",
           status,
           (unsigned long long)total,
           (unsigned long long)fails,
           fd_before,
           fd_after,
           fd_delta,
           thread_count,
           elapsed_ms);

    return (fails == 0) ? 0 : 1;
}
