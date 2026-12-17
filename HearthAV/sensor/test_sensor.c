// SPDX-License-Identifier: GPL-2.0-only
// Native unit tests and JSONL contract fixtures. No BPF or root access needed.
#include <arpa/inet.h>
#include <assert.h>
#include "wire.h"

static int outbound(const char *text) {
    unsigned char address[16];
    if (inet_pton(AF_INET, text, address) == 1) return external_ipv4(address);
    assert(inet_pton(AF_INET6, text, address) == 1);
    return external_ipv6(address);
}

static void test_filters(void) {
    assert(!outbound("127.0.0.1"));
    assert(!outbound("127.255.255.254"));
    assert(!outbound("0.0.0.0"));
    assert(!outbound("::"));
    assert(!outbound("::1"));
    assert(!outbound("::ffff:127.0.0.53"));
    assert(!outbound("::ffff:0.0.0.0"));
    assert(outbound("10.1.2.3"));
    assert(outbound("192.0.2.12"));
    assert(outbound("::ffff:192.0.2.12"));
    assert(outbound("2001:db8::1"));

    int rx = PROT_READ | PROT_EXEC;
    int rw = PROT_READ | PROT_WRITE;
    int rwx = rx | rw;
    assert(memory_kind(__NR_mmap, rw, MAP_ANONYMOUS) == NUM_KINDS);
    assert(memory_kind(__NR_mmap, rx, MAP_PRIVATE) == NUM_KINDS);
    assert(memory_kind(__NR_mmap, rx, MAP_ANONYMOUS) == ANON_EXEC);
    assert(memory_kind(__NR_mmap, rwx, MAP_ANONYMOUS) == RWX);
    assert(memory_kind(__NR_mprotect, rx, 0) == MPROTECT);
    assert(memory_kind(__NR_pkey_mprotect, rw, 0) == NUM_KINDS);
    assert(memory_kind(__NR_pkey_mprotect, rwx, 0) == RWX);
}

static void test_encoding(void) {
    char line[LINE_SIZE];
    struct event e = {.ts=1, .start=1, .pid=10, .ppid=1, .pstart=1, .comm="bad\"\\\n\t\xff" "name +.-"};
    e.kind = NUM_KINDS;
    assert(encode(line, 1000, &e) < 0);
    e.kind = FORK;
    e.category = NUM_CLASSES;
    assert(encode(line, 1000, &e) < 0);
    e.category = OTHER;
    e.ts = 0;
    assert(encode(line, 1000, &e) < 0);
    for (e.kind = 0; e.kind < NUM_KINDS; e.kind++) {
        int file = e.kind == EXEC || e.kind == OPEN || e.kind == WRITE;
        int net = e.kind == CONNECT || e.kind == SENDMSG;
        e.dev = file ? ~0u : 0;
        e.ino = file ? ~0ull : 0;
        for (e.category = net ? TCP : OTHER; e.category <= (net ? DNS : file ? DOWNLOAD : OTHER);
             e.category++) {
            e.ts++;
            int n = encode(line, 1000, &e);
            assert(n > 0 && n == (int)strlen(line) && line[n - 1] == '\n');
            assert(strchr(line, '\n') == line + n - 1);
            assert(strstr(line, "\"comm\":\"bad_____name_+.\""));
            assert((strstr(line, "\"external\":true") != NULL) == net);
            fputs(line, stdout);
        }
    }
    assert(encode_loss(line, 1000, e.ts + 1, 42) > 0);
    fputs(line, stdout);
}

int main(void) {
    test_filters();
    test_encoding();
    return 0;
}
