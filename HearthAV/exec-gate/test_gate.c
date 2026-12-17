// SPDX-License-Identifier: GPL-2.0-only
// Offline only. A local socketpair simulates the kernel permission queue.
// No calls to fanotify_init, fanotify_mark or the service entry point.
#define _GNU_SOURCE
#include <assert.h>
#include <sys/wait.h>
#define main unused_service_main
#include "gate.c"
#undef main

static void paths(void) {
    const char *yes[] = {
        "/home/alex/Downloads/example", "/home/_qa-user2/Downloads/folder/native",
        "/home/a/Downloads/.hidden", "/home/a/Downloads/file (deleted)",
        "/home/abcdefghijklmnopqrstuvwxyz12345/Downloads/test",
        "/home/alex/Downloads/x\nSTATUS=spoof"
    };
    const char *no[] = {
        "", "/home", "/home/alex", "home/alex/Downloads/test",
        "/home/Alex/Downloads/test", "/home/a.b/Downloads/test",
        "/home/1/Downloads/test", "/home/-/Downloads/test", "/home//Downloads/test",
        "/home/abcdefghijklmnopqrstuvwxyz123456/Downloads/test",
        "/home/alex/Downloads", "/home/alex/Downloads-sibling/test",
        "/home/alex/downloads/test", "/home/alex/docs/Downloads/test",
        "/other/home/alex/Downloads/test", "/usr/bin/program"
    };
    for (size_t i=0; i<sizeof(yes)/sizeof(*yes); ++i) assert(blocked(yes[i]));
    for (size_t i=0; i<sizeof(no)/sizeof(*no); ++i) assert(!blocked(no[i]));
}

static int table(const char *data) {
    FILE *file = fmemopen((void *)data, strlen(data), "r");
    assert(file);
    int ok = layout(file);
    fclose(file);
    return ok;
}

static void mounts(void) {
    assert(table("34 12 1:1 / / rw - ext4 /dev/node rw\n"
                 "35 34 1:2 / /home rw - xfs /dev/other rw\n"
                 "36 35 1:3 / /home/alex/Documents rw - tmpfs tmpfs rw\n"));
    assert(!table("1 2 3:4 / /home/alex rw - ext4 /dev/d rw\n"));
    assert(!table("1 2 3:4 / /home/alex/Downloads rw - ext4 /dev/d rw\n"));
    assert(!table("1 2 3:4 / /home/_user/Downloads/new\\040dir rw - ext4 /dev/d rw\n"));
    assert(table("1 2 3:4 / /home/alex/Downloads-extra rw - ext4 /dev/d rw\n"));
    assert(!table("1 2 3:4 / /home/alex/Downloads rw"));
    assert(!table(""));
    assert(!table("malformed\n"));
}

static struct fanotify_event_metadata permission(int fd) {
    struct fanotify_event_metadata event = {.event_len=sizeof(event),
        .metadata_len=sizeof(event), .vers=FANOTIFY_METADATA_VERSION,
        .mask=FAN_OPEN_EXEC_PERM, .fd=fd};
    return event;
}

static int canned_link(int base, const char *target) {
    int fd = dup(base);
    assert(fd >= 0);
    if (target) {
        char key[24];
        snprintf(key, sizeof(key), "%d", fd);
        assert(!symlinkat(target, links, key));
    }
    return fd;
}

static void remove_link(int fd) {
    char key[24];
    snprintf(key, sizeof(key), "%d", fd);
    assert(!unlinkat(links, key, 0));
}

static void events(int peer) {
    const char *long_name = "/home/qa_user/Downloads/one/two/three/four/five/"
                            "six/seven/eight/nine/ten/eleven/twelve/thirteen/fourteen/program";
    struct fanotify_event_metadata batch[] = {
        permission(canned_link(root, long_name)),
        permission(canned_link(root, "/home/qa_user/Downloads-outside/program")),
        permission(canned_link(root, NULL)),
        permission(FAN_NOFD)
    };
    batch[3].mask = FAN_Q_OVERFLOW;
    assert(write(peer, batch, sizeof(batch)) == sizeof(batch));
    answer();
    assert(denied == 1 && allowed == 2 && unknown == 1 && overflow == 1);
    for (size_t i=0; i<3; ++i) {
        struct fanotify_response reply;
        assert(read(peer, &reply, sizeof(reply)) == sizeof(reply));
        assert(reply.fd == batch[i].fd && reply.response == (i ? FAN_ALLOW : FAN_DENY));
        assert(fcntl(reply.fd, F_GETFD) == -1 && errno == EBADF);
        if (i < 2) remove_link(reply.fd);
    }
}

static void sandbox(int peer, int reporter) {
    int fd = canned_link(root, "/home/qa/Downloads/test");
    struct fanotify_event_metadata event = permission(fd);
    assert(write(peer, &event, sizeof(event)) == sizeof(event));
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        close(peer);
        close(reporter);
        drop();
        confine();
        arm();
        if (close(gate) != -1 || errno != EPERM || close(manager) != -1 || errno != EPERM ||
            close(links) != -1 || errno != EPERM || close(root) != -1 || errno != EPERM)
            _exit(10);
        if (read(fd, NULL, 0) != -1 || errno != EPERM ||
            write(fd, "", 0) != -1 || errno != EPERM ||
            open("/", O_PATH) != -1 || errno != EPERM) _exit(11);
        struct statx st;
        if (statx(root, "home", STAT_FLAGS, STAT_MASK, &st)) _exit(12);
        struct pollfd p = {gate, POLLIN, 0};
        if (poll(&p, 1, 100) != 1 || p.revents != POLLIN) _exit(13);
        answer();
        report();
        _exit(0);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && status == 0);
    struct fanotify_response reply;
    assert(read(peer, &reply, sizeof(reply)) == sizeof(reply));
    assert(reply.fd == fd && reply.response == FAN_DENY);
    char msg[192] = {0};
    assert(read(reporter, msg, sizeof(msg)-1) > 0);
    assert(!strcmp(msg, "READY=1\nWATCHDOG=1\nSTATUS=denied=2 allowed=2 unknown=1 overflow=1"));
    remove_link(fd);
    close(fd);
}

static void invalid_event(int peer) {
    struct fanotify_event_metadata event = permission(FAN_NOFD);
    event.metadata_len = 0;
    assert(write(peer, &event, sizeof(event)) == sizeof(event));
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        answer();
        _exit(0);
    }
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 1);
}

int main(void) {
    assert(getuid() && getuid() == geteuid());
    paths();
    mounts();
    char path[] = "/tmp/hearth-gate-test.XXXXXX";
    assert(mkdtemp(path));
    root = open(path, O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    assert(root >= 0 && mkdirat(root, "home", 0700) == 0);
    links = open("/proc/self/fd", O_PATH|O_CLOEXEC|O_DIRECTORY);
    char target[96];
    assert(links >= 0 && descriptor_path(root, target) > 0 && !strcmp(path, target));
    close(links);
    links = dup(root);
    int pair[2], status[2];
    assert(links >= 0 && !socketpair(AF_UNIX, SOCK_SEQPACKET|SOCK_NONBLOCK, 0, pair));
    assert(!socketpair(AF_UNIX, SOCK_DGRAM|SOCK_NONBLOCK, 0, status));
    gate = pair[0];
    manager = status[0];
    events(pair[1]);
    sandbox(pair[1], status[1]);
    invalid_event(pair[1]);
    assert(!unlinkat(root, "home", AT_REMOVEDIR));
    close(links);
    close(root);
    assert(!rmdir(path));
    puts("Passed path, mount, descriptor, permission protocol, seccomp and status checks");
    return 0;
}
