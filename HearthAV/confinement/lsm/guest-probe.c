// SPDX-License-Identifier: GPL-2.0-only
// Static disposable-guest control. No mapped page is ever executed.
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static void check_image(const char *path, int trusted) {
    const int rx = PROT_READ|PROT_EXEC;
    int fd = open(path, O_RDONLY|O_CLOEXEC);
    assert(fd >= 0);
    void *page = mmap(NULL, 4096, rx, MAP_PRIVATE, fd, 0);
    if (trusted) assert(page != MAP_FAILED && !munmap(page, 4096));
    else assert(page == MAP_FAILED && errno == EACCES);
    page = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fd, 0);
    assert(page != MAP_FAILED);
    if (trusted) assert(!mprotect(page, 4096, rx));
    else assert(mprotect(page, 4096, rx) == -1 && errno == EACCES);
    assert(!munmap(page, 4096));
    close(fd);
}

static void check_anonymous(int browser) {
    const int rw = PROT_READ|PROT_WRITE, rx = PROT_READ|PROT_EXEC;
    const int flags = MAP_ANONYMOUS|MAP_PRIVATE;
    // Empty pages only. Check permissions without writing or running code.
    assert(mmap(NULL, 4096, rw|rx, flags, -1, 0) == MAP_FAILED && errno == EACCES);
    void *page = mmap(NULL, 4096, rx, flags, -1, 0);
    if (browser) assert(page != MAP_FAILED && !munmap(page, 4096));
    else assert(page == MAP_FAILED && errno == EACCES);
    page = mmap(NULL, 4096, rw, flags, -1, 0);
    assert(page != MAP_FAILED);
    assert(mprotect(page, 4096, rw|rx) == -1 && errno == EACCES);
    if (browser) assert(!mprotect(page, 4096, rx));
    else assert(mprotect(page, 4096, rx) == -1 && errno == EACCES);
    assert(!munmap(page, 4096));
}

int main(int argc, char **argv) {
    char text[2048];
    FILE *cmd = fopen("/proc/cmdline", "r");
    if (!cmd || !fgets(text, sizeof(text), cmd) || !strstr(text, " hearth_vm_fixture ") ||
        getuid() != 1000 || geteuid() != 1000 ||
        !getcwd(text, sizeof(text)) || strcmp(text, "/home/alex")) return 2;
    fclose(cmd);
    if (argc != 1) return 2;
    int browser = !strcmp(argv[0], "/usr/bin/browser-probe");
    const char *fixture = browser ? ".config/chromium/core-fixture" : ".ssh/core-fixture";
    int fd = open(fixture, O_RDONLY|O_CLOEXEC);
    assert(fd >= 0);
    close(fd);
    assert(link(fixture, "unexpected-alias") == -1 && errno == EACCES);
    assert(link("cat", ".ssh/unexpected-alias") == -1 && errno == EACCES);
    if (browser) assert(rename(".config", "moved-config") == -1 && errno == EACCES);
    check_anonymous(browser);
    check_image("/usr/bin/probe", 1);
    check_image("cat", 0);
    // Wait while the parent checks procfs metadata and attempts an open without reading.
    puts("ready");
    fflush(stdout);
    return getchar() == 'q' ? 0 : 3;
}
