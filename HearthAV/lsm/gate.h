// SPDX-License-Identifier: GPL-2.0-only
#define PREFIX_SIZE 64
#define INTERPRETERS 3
struct identity {
    __u64 ino;
    __u32 dev;
    char name[PREFIX_SIZE];
};
struct policy {
    __u32 uid;
    __u32 loader;
    char prefix[PREFIX_SIZE];
    struct identity readers[INTERPRETERS];
};
