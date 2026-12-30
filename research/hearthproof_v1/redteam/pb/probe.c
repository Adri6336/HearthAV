// SPDX-License-Identifier: GPL-2.0-only
// Offline synthetic values against the unmodified header. No objects are opened.
#include <errno.h>
#include <linux/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "policy.h"

static unsigned number(const char *s, unsigned limit) {
    char *end;
    errno = 0;
    unsigned long value = strtoul(s, &end, 0);
    if (errno || !*s || *end || value > limit) exit(2);
    return (unsigned)value;
}

static void fill(char *dest, size_t size, const char *src) {
    size_t n = strlen(src);
    if (n >= size) exit(2);
    memcpy(dest, src, n + 1);
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    char path[4096] = {0}, literal[4096] = {0};
    struct policy rule = {.core = 1};
    const char *fn = argv[1];
    int result;
    if (!strcmp(fn, "hearth_streq") && argc == 5) {
        fill(path, sizeof(path), argv[2]);
        fill(literal, sizeof(literal), argv[3]);
        result = hearth_streq(path, literal, number(argv[4], sizeof(path)));
    } else if (!strcmp(fn, "unsafe_managed_image") && argc == 5) {
        result = unsafe_managed_image(number(argv[2], 65535), number(argv[3], 0177777),
                                      number(argv[4], 1));
    } else if (!strcmp(fn, "is_python_site_persist") && argc == 3) {
        fill(path, sizeof(path), argv[2]);
        result = is_python_site_persist(path);
    } else if ((!strcmp(fn, "home_prefix_match") || !strcmp(fn, "is_quarantine_path")) && argc == 4) {
        fill(rule.home, HOME_SIZE, argv[2]);
        rule.home_len = strlen(rule.home);
        fill(path, sizeof(path), argv[3]);
        result = !strcmp(fn, "home_prefix_match") ? home_prefix_match(&rule, path, rule.home_len)
                                                   : is_quarantine_path(&rule, path);
    } else if (!strcmp(fn, "classify_access") && argc == 6) {
        fill(rule.home, HOME_SIZE, "/home/user/");
        rule.home_len = strlen(rule.home);
        fill(path, sizeof(path), rule.home);
        fill(path + rule.home_len, sizeof(path) - rule.home_len, argv[2]);
        result = classify_access(&rule, path, number(argv[3], 1), number(argv[4], 1),
                                 number(argv[5], 1));
        switch (result) {
        case OTHER: puts("OTHER"); return 0;
        case DOCUMENTS: puts("DOCUMENTS"); return 0;
        case STARTUP: puts("STARTUP"); return 0;
        case DOWNLOADS: puts("DOWNLOADS"); return 0;
        default: return 3;
        }
    } else {
        return 2;
    }
    printf("%d\n", result);
    return 0;
}
