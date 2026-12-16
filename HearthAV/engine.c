// SPDX-License-Identifier: GPL-2.0-only
// One libclamav worker. The supervisor supplies only open, read-only file
// descriptors on a private SOCK_SEQPACKET pair. No listening socket or shell.
#define _GNU_SOURCE
#include <clamav.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#define MB (1024LL * 1024)
#define CHANNEL STDIN_FILENO

static void fail(const char *message) {
    dprintf(STDERR_FILENO, "HearthAV worker: %s\n", message);
    exit(2);
}
static void check(cl_error_t err) {
    if (err != CL_SUCCESS) fail(cl_strerror(err));
}

// Restrict new filesystem opens after loading the official signatures.
// Rights bits 0..14 cover all filesystem rights up to Landlock ABI 3.
static int restrict_files(const char *dir) {
    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 3) fail("Landlock ABI 3 or later required");
    struct landlock_ruleset_attr rules = { .handled_access_fs = (1ULL << 15) - 1 };
    int set = syscall(SYS_landlock_create_ruleset, &rules, sizeof(rules), 0);
    if (set == -1) fail("cannot create Landlock ruleset");
    int tmp = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (tmp == -1) fail("cannot open work directory");
    struct landlock_path_beneath_attr allow = {
        .parent_fd = tmp,
        .allowed_access = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
            LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_DIR |
            LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
            LANDLOCK_ACCESS_FS_WRITE_FILE | (1ULL << 14)
    };
    if (syscall(SYS_landlock_add_rule, set, LANDLOCK_RULE_PATH_BENEATH, &allow, 0) ||
        syscall(SYS_landlock_restrict_self, set, 0)) fail("cannot apply Landlock rules");
    close(tmp);
    close(set);
    int probe = open("/etc/passwd", O_RDONLY | O_CLOEXEC);
    if (probe != -1 || errno != EACCES) fail("filesystem restriction failed self-check");
    return abi;
}

static int next_file(void) {
    char marker;
    struct iovec iov = { &marker, 1 };
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } control;
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.data, .msg_controllen = sizeof(control.data)
    };
    ssize_t n;
    do { n = recvmsg(CHANNEL, &msg, MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);
    if (n == 0) return -1;
    if (n != 1 || marker != 'S' || (msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC))) fail("bad request");
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
        c->cmsg_len != CMSG_LEN(sizeof(int))) fail("missing file descriptor");
    int fd;
    memcpy(&fd, CMSG_DATA(c), sizeof(fd));
    struct stat info;
    if (fstat(fd, &info) || !S_ISREG(info.st_mode) ||
        (fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDONLY) fail("invalid scan target");
    return fd;
}

static void reply(const char *text) {
    if (write(CHANNEL, text, strlen(text)) < 0) fail(strerror(errno));
}

int main(int argc, char **argv) {
    if (argc != 2 || geteuid() == 0) fail("run via hearthav as a desktop user");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) fail("no_new_privs");
    umask(0077);
    check(cl_init(CL_INIT_DEFAULT));
    struct cl_engine *engine = cl_engine_new();
    if (!engine) fail("no engine");
    check(cl_engine_set_str(engine, CL_ENGINE_TMPDIR, argv[1]));
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_FILESIZE, 256 * MB));
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_SCANSIZE, 768 * MB));
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_RECURSION, 25));
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_FILES, 20000));
    check(cl_engine_set_num(engine, CL_ENGINE_MAX_SCANTIME, 60000));
    unsigned int sigs = 0;
    check(cl_load(cl_retdbdir(), engine, &sigs, CL_DB_STDOPT | CL_DB_OFFICIAL_ONLY));
    check(cl_engine_compile(engine));
    long long version = cl_engine_get_num(engine, CL_ENGINE_DB_VERSION, NULL);
    long long timestamp = cl_engine_get_num(engine, CL_ENGINE_DB_TIME, NULL);
    if (!sigs || version <= 0 || timestamp <= 0) fail("incomplete ClamAV database");
    int abi = restrict_files(argv[1]);
    char buf[768];
    snprintf(buf, sizeof(buf), "READY %s %u %lld %lld %d", cl_retver(), sigs, version, timestamp, abi);
    reply(buf);
    for (;;) {
        int fd = next_file();
        if (fd < 0) break;
        struct cl_scan_options opts = {
            .general = CL_SCAN_GENERAL_HEURISTICS,
            .parse = ~0U,
            .heuristic = CL_SCAN_HEURISTIC_EXCEEDS_MAX | CL_SCAN_HEURISTIC_ENCRYPTED_ARCHIVE |
                CL_SCAN_HEURISTIC_ENCRYPTED_DOC | CL_SCAN_HEURISTIC_MACROS |
                CL_SCAN_HEURISTIC_PHISHING_CLOAK | CL_SCAN_HEURISTIC_PARTITION_INTXN
        };
        cl_verdict_t verdict = CL_VERDICT_NOTHING_FOUND;
        const char *alert = NULL;
        uint64_t scanned = 0;
        cl_error_t result = cl_scandesc_ex(fd, NULL, &verdict, &alert, &scanned,
                                            engine, &opts, NULL, NULL, NULL, NULL, NULL, NULL);
        close(fd);
        if (result == CL_VIRUS) { verdict = CL_VERDICT_STRONG_INDICATOR; result = CL_SUCCESS; }
        if (verdict == CL_VERDICT_STRONG_INDICATOR || verdict == CL_VERDICT_POTENTIALLY_UNWANTED) {
            snprintf(buf, sizeof(buf), "HIT %.450s%s%.200s", alert ? alert : "Unknown indicator",
                result ? " / incomplete: " : "", result ? cl_strerror(result) : "");
            reply(buf);
        } else if (result != CL_SUCCESS) {
            snprintf(buf, sizeof(buf), "ERR %.500s", cl_strerror(result));
            reply(buf);
        } else if (verdict == CL_VERDICT_NOTHING_FOUND || verdict == CL_VERDICT_TRUSTED) {
            reply("OK");
        } else reply("ERR Unknown verdict");
    }
    cl_engine_free(engine);
    return 0;
}
