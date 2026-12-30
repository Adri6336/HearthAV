// SPDX-License-Identifier: GPL-2.0-only
// Additional direct H2 checks. Only bounded byte arrays are read.
#include <limits.h>
#include <linux/types.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "policy.h"
#include "spec.h"

static unsigned int observations;
static void check(const char *tag, int expected, int policy, int spec) {
    ++observations;
    if (policy != expected || spec != expected) {
        fprintf(stderr, "%s expected %d policy %d spec %d\n", tag, expected, policy, spec);
        exit(1);
    }
}

#define EXPECT(tag, expected, operation, oracle, ...) \
    check((tag), (expected), operation(__VA_ARGS__), oracle(__VA_ARGS__))

static void byte_pairs(void) {
    char a[4096] = {0}, b[4096] = {0};
    a[4095] = (char)0xff;
    EXPECT("01a", 0, hearth_streq, spec_compare, a, b, 4096);
    b[4095] = (char)0xff;
    EXPECT("01b", 1, hearth_streq, spec_compare, a, b, 4096);
    a[106] = (char)0x80;
    EXPECT("02a", 0, hearth_streq, spec_compare, a, b, 107);
    EXPECT("02b", 1, hearth_streq, spec_compare, a, b, 106);

    struct policy rule = {0};
    char path[4096] = {0};
    path[127] = 'Z';
    EXPECT("03a", 0, home_prefix_match, spec_home, &rule, path, 128);
    EXPECT("03b", 1, home_prefix_match, spec_home, &rule, path, 127);
    memset(rule.home, 0x93, sizeof rule.home);
    memset(path, 0x93, sizeof rule.home);
    EXPECT("04a", 1, home_prefix_match, spec_home, &rule, path, UINT_MAX);
    path[95] = 0;
    EXPECT("04b", 0, home_prefix_match, spec_home, &rule, path, UINT_MAX);
}

static void image_pairs(void) {
    const __u32 mode = 0x80000000u | 0104755u;
    EXPECT("05a", 1, unsafe_managed_image, spec_unsafe, 0x80000000u, mode, 0);
    EXPECT("05b", 0, unsafe_managed_image, spec_unsafe, 0, mode, 0);
    EXPECT("06a", 0, unsafe_managed_image, spec_unsafe, 0, 0100000u, 0);
    EXPECT("06b", 1, unsafe_managed_image, spec_unsafe, 0, 0100000u, 1);
}

static void quarantine_pairs(void) {
    struct policy rule = {.home_len = 127};
    char path[4096] = {0};
    memset(rule.home, 'h', 127);
    rule.home[0] = rule.home[126] = '/';
    memcpy(path, rule.home, 127);
    memcpy(path + 127, ".local/state/hearthav/quarantine/", 33);
    EXPECT("07a", 1, is_quarantine_path, spec_quarantine, &rule, path);
    rule.home_len = 128;
    EXPECT("07b", 0, is_quarantine_path, spec_quarantine, &rule, path);

    struct policy root = {.home_len = 1, .home = "/"};
    char second[4096] = "/.local/state/hearthav/quarantine/";
    EXPECT("08a", 1, is_quarantine_path, spec_quarantine, &root, second);
    root.home_len = 0;
    EXPECT("08b", 0, is_quarantine_path, spec_quarantine, &root, second);
}

static void suffix_pairs(void) {
    char p[4096] = "3.14.1t/site-packages/.pth";
    char q[4096] = "3.14.11t/site-packages/.pth";
    EXPECT("09a", 1, is_python_site_persist, spec_python, p);
    EXPECT("09b", 0, is_python_site_persist, spec_python, q);
    char suffix[4096] = "/site-packages/";
    memset(suffix + 15, 'L', 256);
    EXPECT("10a", 1, is_python_site_persist, spec_python, suffix);
    suffix[15 + 255] = 0;
    EXPECT("10b", 0, is_python_site_persist, spec_python, suffix);
}

static void scope_pairs(void) {
    struct policy rule = {.home_len = UINT_MAX, .core = 1};
    rule.readers[0].ino = 1ull << 63;
    char media[4096] = "/run/media/disk/notes";
    EXPECT("11a", DOWNLOADS, classify_access, spec_classify, &rule, media, 0, 1, 1);
    EXPECT("11b", OTHER, classify_access, spec_classify, &rule, media, 0, 1, 0);
    char profile[4096] = "/u/.config/microsoft-edge/NativeMessagingHosts/sample";
    rule.home_len = 3;
    memcpy(rule.home, "/u/", 3);
    EXPECT("12a", STARTUP, classify_access, spec_classify, &rule, profile, 0, 1, 1);
    EXPECT("12b", BROWSER, classify_access, spec_classify, &rule, profile, 0, 0, 1);
}

static void length_sweep(void) {
    char a[4096], b[4096];
    for (unsigned int k = 0; k < sizeof a; ++k)
        a[k] = b[k] = (char)(k % 256u);
    EXPECT("empty", 1, hearth_streq, spec_compare, a, b, 0);
    for (unsigned int n = 1; n <= sizeof a; ++n) {
        EXPECT("equal", 1, hearth_streq, spec_compare, a, b, n);
        b[n - 1] = (char)((unsigned char)a[n - 1] ^ 0x80u);
        EXPECT("unequal", 0, hearth_streq, spec_compare, a, b, n);
        b[n - 1] = a[n - 1];
    }
}

int main(void) {
    byte_pairs();
    image_pairs();
    quarantine_pairs();
    suffix_pairs();
    scope_pairs();
    if (observations != 24) return 2;
    length_sweep();
    printf("pairs=12 sweep=%u observations=%u\n", observations - 24, observations);
    return observations == 8217 ? 0 : 3;
}
