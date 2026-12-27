// SPDX-License-Identifier: GPL-2.0-only
// Native unit tests and JSONL contract fixtures. No BPF or root access needed.
#include <arpa/inet.h>
#include <assert.h>
#include "policy.h"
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

static void test_resolver(void) {
    unsigned char a[16];
    assert(inet_pton(AF_INET, "127.0.0.53", a) == 1);
    assert(socket_class(0, a, 53, 0) == LOCAL_DNS);
    assert(socket_class(0, a, 53, 1) == LOCAL_DNS);
    assert(socket_class(0, a, 443, 1) == OTHER);
    assert(inet_pton(AF_INET, "192.0.2.1", a) == 1);
    assert(socket_class(0, a, 53, 1) == DNS);
    assert(socket_class(0, a, 8443, 0) == UDP);
    assert(socket_class(0, a, 8443, 1) == TCP);
    assert(inet_pton(AF_INET6, "::1", a) == 1);
    assert(socket_class(1, a, 53, 0) == LOCAL_DNS);
    assert(socket_class(1, a, 22, 1) == OTHER);
    assert(inet_pton(AF_INET6, "::ffff:127.0.0.53", a) == 1);
    assert(socket_class(1, a, 53, 0) == LOCAL_DNS);
    assert(inet_pton(AF_INET6, "::", a) == 1);
    assert(socket_class(1, a, 53, 1) == OTHER);
}

static void test_classification(void) {
    assert(home_class(UNKNOWN, DOCS, UNKNOWN, 0) == OTHER);
    assert(home_class(UNKNOWN, SECRET, DATABASE, 0) == OTHER);
    assert(home_class(UNKNOWN, SYSTEMD, UNKNOWN, 0) == OTHER);
    assert(home_class(DOCS, INBOX, DATABASE, 0) == DOCUMENT);
    assert(home_class(INBOX, DOCS, STARTUP, 0) == DOWNLOAD);
    assert(home_class(SECRET, UNKNOWN, UNKNOWN, 0) == CREDENTIAL);
    assert(home_class(STARTUP, STARTUP, STARTUP, 1) == PERSISTENCE);
    assert(home_class(CONFIG, CHROMIUM, DATABASE, 0) == CREDENTIAL);
    assert(home_class(CONFIG, CHROMIUM, UNKNOWN, 0) == CACHE_DATA);
    assert(home_class(MOZILLA, FIREFOX, DATABASE, 0) == CREDENTIAL);
    assert(home_class(MOZILLA, UNKNOWN, DATABASE, 0) == OTHER);
    assert(home_class(CONFIG, SYSTEMD, UNKNOWN, 3) == SENSITIVE_PERSISTENCE);
    assert(home_class(CONFIG, CONFIGURED_TOOL, MCP, 0) == PERSISTENCE);
    assert(etc_class(PRELOAD, 1) == PERSISTENCE);
    assert(etc_class(PRELOAD, 0) == OTHER);
    assert(etc_class(CRON, 0) == PERSISTENCE);
    assert(image_class(OTHER, 0, 0755) == OTHER);
    assert(image_class(OTHER, 0, 0775) == USER_EXEC);
    assert(image_class(OTHER, 0, 0757) == USER_EXEC);
    assert(image_class(OTHER, 1000, 0700) == USER_EXEC);
    assert(image_class(DOWNLOAD, 1000, 0700) == DOWNLOAD);
    assert(memfd_name("memfd:fixture"));
    assert(!memfd_name("memfd.fixture"));
    assert(home_class(CREDENTIAL_FILE, UNKNOWN, CREDENTIAL_FILE, 1) == CREDENTIAL);
    assert(home_class(CREDENTIAL_FILE, UNKNOWN, CREDENTIAL_FILE, 2) == OTHER);
    assert(home_class(SSH_DIR, AUTHORIZED, AUTHORIZED, 2) == AUTHORIZED_KEY);
    assert(home_class(SSH_DIR, UNKNOWN, AUTHORIZED, 3) == CREDENTIAL);
    assert(read_class(AUTHORIZED_KEY) == CREDENTIAL);
    assert(change_class(AUTHORIZED_KEY) == SENSITIVE_PERSISTENCE);
    assert(read_class(SENSITIVE_PERSISTENCE) == PERSISTENCE);
    assert(change_class(SENSITIVE_PERSISTENCE) == SENSITIVE_PERSISTENCE);
    assert(home_class(DOCKER_DIR, DOCKER_CONFIG, DOCKER_CONFIG, 2) == CREDENTIAL);
    assert(home_class(DOCKER_DIR, UNKNOWN, DOCKER_CONFIG, 3) == OTHER);
    assert(home_class(CONFIG, CLOUD_DIR, UNKNOWN, 3) == CREDENTIAL);
    assert(home_class(CLAUDE_DIR, CLAUDE_SETTINGS, CLAUDE_SETTINGS, 2) == SENSITIVE_PERSISTENCE);
    assert(local_class(SYSTEMD, USER_DIR) == SENSITIVE_PERSISTENCE);
    assert(local_class(SYSTEMD, USER_GENERATORS) == SENSITIVE_PERSISTENCE);
    assert(local_class(DBUS_DIR, SERVICES_DIR) == SENSITIVE_PERSISTENCE);
    assert(local_class(APPLICATIONS, UNKNOWN) == SENSITIVE_PERSISTENCE);
    assert(local_class(GNOME_SHELL, EXTENSIONS_DIR) == SENSITIVE_PERSISTENCE);
    assert(local_class(GNOME_SHELL, UNKNOWN) == OTHER);
    assert(local_class(SYSTEMD, SERVICES_DIR) == OTHER);
    // Session 10 expanded home_class_ex coverage (NMH before browser, Quadlets, dconf, tool RCs)
    assert(home_class_ex(MOZILLA, NMH_DIR, UNKNOWN, UNKNOWN, UNKNOWN, 3) == SENSITIVE_PERSISTENCE);
    assert(home_class_ex(LIBREWOLF, NMH_DIR, UNKNOWN, UNKNOWN, UNKNOWN, 3) == SENSITIVE_PERSISTENCE);
    assert(home_class_ex(LIBREWOLF, UNKNOWN, UNKNOWN, UNKNOWN, DATABASE, 3) == CREDENTIAL);
    assert(home_class_ex(CONFIG, CHROMIUM, NMH_DIR, UNKNOWN, UNKNOWN, 3) == SENSITIVE_PERSISTENCE);
    assert(home_class_ex(CONFIG, CHROMIUM, UNKNOWN, NMH_DIR, UNKNOWN, 3) == SENSITIVE_PERSISTENCE);
    assert(home_class_ex(CONFIG, MIMEAPPS, UNKNOWN, UNKNOWN, MIMEAPPS, 2) == SENSITIVE_PERSISTENCE);
    assert(home_class_ex(CONFIG, CONTAINERS_DIR, SYSTEMD, UNKNOWN, UNKNOWN, 3) == SENSITIVE_PERSISTENCE);
    assert(home_class_ex(CONFIG, CONTAINERS_DIR, UNKNOWN, UNKNOWN, UNKNOWN, 3) == OTHER);
    assert(home_class_ex(CONFIG, DCONF_DIR, UNKNOWN, UNKNOWN, UNKNOWN, 3) == SENSITIVE_PERSISTENCE);
    assert(home_class_ex(CONFIG, FISH, FISH_DIR, UNKNOWN, UNKNOWN, 3) == PERSISTENCE);
    assert(home_class_ex(CONFIG, CONFIGURED_TOOL, UNKNOWN, UNKNOWN, TASKS_JSON, 3) == PERSISTENCE);
    assert(home_class_ex(CONFIG, CONFIGURED_TOOL, UNKNOWN, UNKNOWN, CLAUDE_SETTINGS, 3) == PERSISTENCE);
    assert(home_class_ex(CONFIG, ENV_DIR, UNKNOWN, UNKNOWN, UNKNOWN, 3) == SENSITIVE_PERSISTENCE);
    assert(home_class_ex(LOCAL_DIR, LOCAL_BIN, UNKNOWN, UNKNOWN, UNKNOWN, 3) == SENSITIVE_PERSISTENCE);
    assert(home_class_ex(LOCAL_DIR, SHARE_DIR, UNKNOWN, UNKNOWN, UNKNOWN, 3) == OTHER);
    assert(home_class_ex(AGENT_DIR, UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, 2) == SENSITIVE_PERSISTENCE);
    assert(home_class_ex(CONFIG, PIP_DIR, UNKNOWN, UNKNOWN, PIP_CONFIG, 3) == PERSISTENCE);
    assert(home_class_ex(CONFIG, UV_DIR, UNKNOWN, UNKNOWN, UV_CONFIG, 3) == PERSISTENCE);
    assert(home_class_ex(CONFIG, SOURCE, UNKNOWN, UNKNOWN, TOOL_CONFIG, 3) == PERSISTENCE);
    assert(home_class_ex(CARGO_DIR, CARGO_CRED, UNKNOWN, UNKNOWN, CARGO_CRED, 2) == CREDENTIAL);
    assert(home_class_ex(CARGO_DIR, TOOL_CONFIG, UNKNOWN, UNKNOWN, TOOL_CONFIG, 2) == PERSISTENCE);
    assert(home_class_ex(CARGO_DIR, UNKNOWN, UNKNOWN, UNKNOWN, UNKNOWN, 3) == OTHER);
    assert(home_class_ex(PIP_DIR, PIP_CONFIG, UNKNOWN, UNKNOWN, PIP_CONFIG, 2) == PERSISTENCE);
    assert(versioned_interpreter(&(struct component){"python3.12"}));
    assert(versioned_interpreter(&(struct component){"python3.14t"}));
    assert(versioned_interpreter(&(struct component){"python"}));
    assert(versioned_interpreter(&(struct component){"perl"}));
    assert(versioned_interpreter(&(struct component){"ruby3.1"}));
    assert(!versioned_interpreter(&(struct component){"python-config"}));
    assert(!versioned_interpreter(&(struct component){"python3.10-doc"}));
    assert(!versioned_interpreter(&(struct component){"python3."}));
}

static void fixture(int binary, const struct event *frame) {
    char line[LINE_SIZE];
    if (frame->kind != HEARTBEAT) {
        int n = encode(line, frame);
        assert(n > 0 && n == (int)strlen(line) && line[n - 1] == '\n');
        assert(strchr(line, '\n') == line + n - 1);
        assert((strstr(line, "\"external\":false") != NULL) == (frame->category == LOCAL_DNS));
        assert((strstr(line, "\"external\":true") != NULL) ==
               (frame->category >= TCP && frame->category <= DNS));
        if (!binary) fputs(line, stdout);
    }
    if (binary) assert(fwrite(frame, sizeof(*frame), 1, stdout) == 1);
}

static void test_encoding(int binary) {
    struct event e = {.ts=1, .start=1, .pid=10, .ppid=1, .pstart=1, .cgroup=42,
                      .dropped=27, .comm="bad\"\\\n\t\xff" "name +.-"};
    struct event frame;
    e.kind = NUM_KINDS;
    assert(prepare(&frame, 1000, &e) < 0);
    e.kind = FORK;
    e.category = NUM_CLASSES;
    assert(prepare(&frame, 1000, &e) < 0);
    e.category = OTHER;
    e.ts = 0;
    assert(prepare(&frame, 1000, &e) < 0);
    for (e.kind = 0; e.kind < LOSS; e.kind++) {
        int file = e.kind == EXEC || e.kind == OPEN || e.kind == WRITE || e.kind >= RENAME;
        int net = e.kind == CONNECT || e.kind == SENDMSG;
        e.dev = file ? ~0u : 0;
        e.ino = file ? ~0ull : 0;
        for (e.category = 0; e.category < NUM_CLASSES; e.category++) {
            if (e.category == SENSITIVE_PERSISTENCE) {
                if (e.kind != WRITE && e.kind < RENAME) continue;
            } else if (e.category >= MEMFD_EXEC) {
                if (e.kind != EXEC) continue;
            } else if (net) {
                if (e.category < TCP) continue;
            } else if (e.category > (file ? DOWNLOAD : OTHER)) continue;
            e.ts++;
            assert(!prepare(&frame, 1000, &e));
            assert(!strcmp(frame.comm, "bad_____name_+.") && !frame.dropped);
            fixture(binary, &frame);
        }
    }
    e = (struct event){.ts=e.ts+1, .kind=EXIT, .pid=10, .start=1, .comm="ok\0hidden"};
    assert(!prepare(&frame, 1000, &e));
    assert(!memcmp(frame.comm, (char[16]){"ok"}, 16));
    fixture(binary, &frame);
    fixture(binary, &(struct event){.ts=e.ts+1, .kind=LOSS, .uid=1000, .dropped=42});
    fixture(binary, &(struct event){.kind=HEARTBEAT, .uid=1000});
}

int main(int argc, char **argv) {
    if (argc > 2 || (argc == 2 && strcmp(argv[1], "--binary"))) return 2;
    test_filters();
    test_resolver();
    test_classification();
    test_encoding(argc == 2);
    return 0;
}
