// SPDX-License-Identifier: GPL-2.0-only
#ifndef HEARTH_GATE_H
#define HEARTH_GATE_H

#define PREFIX_SIZE 64
#define HOME_SIZE 128
#define INTERPRETERS 3
#define MAX_GRANTS 16
#define OBSERVED_OPEN 1
#define OBSERVED_MMAP 2

enum scope { OTHER, DOWNLOADS, SSH, GNUPG, CLOUD, BROWSER, DOCUMENTS,
             DEVELOPER, STARTUP, HARDLINK, MAPPING, PTRACE, UNRESOLVED,
             SCOPE_COUNT, CONFIG_PARENT };

#define SCOPE_BIT(scope) (1u << (scope))

struct totals { __u64 count[SCOPE_COUNT]; };
struct component { char name[24]; };

struct identity {
    __u64 ino;
    __u32 dev;
    char name[PREFIX_SIZE];
};
struct grant {
    __u64 ino;
    __u32 dev;
    __u32 rights;
};
struct policy {
    __u32 uid;
    __u32 loader;
    __u32 core;
    __u32 home_len;
    char home[HOME_SIZE];   // includes the trailing slash
    struct identity readers[INTERPRETERS];   // legacy readers or enrolled native shells
    struct grant grants[MAX_GRANTS];         // core mode only
};

#endif
