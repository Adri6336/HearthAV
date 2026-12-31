// SPDX-License-Identifier: GPL-2.0-only
// Standalone native reply tests. Build with the same headers and library as engine.c.
#define main engine_main
#include "../../native/scanner/engine.c"
#undef main
#include <assert.h>

// libclamav rewinds a temporary file before inspecting an archive member.
// Exercise the platform libc with the worker filters active, on a private
// descriptor created before the test process enters the sandbox.
static void test_archive_seek(void) {
    int fd = memfd_create("hearth-seek-test", MFD_CLOEXEC);
    if (fd < 0 || write(fd, "a", 1) != 1 || lseek(fd, 0, SEEK_CUR) != 1)
        fail("prepare archive seek test");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) fail("test no_new_privs");
    isolate();
    scan_filter();
    char byte = 0;
    if (lseek(fd, 0, SEEK_SET) != 0 || read(fd, &byte, 1) != 1 || byte != 'a')
        fail("libc cannot rewind an archive member under scan confinement");
    close(fd);
}

#if CLAMAV_VERSION_NUM >= 0x010500
static void expect(const char *prefix, int pattern, cl_error_t result,
                   cl_verdict_t verdict, const char *alert, struct review review) {
    char buf[768];
    const char *text = scan_result(buf, sizeof(buf), pattern, result, verdict, alert, &review);
    assert(!strncmp(text, prefix, strlen(prefix)));
}

// A potentially unwanted indicator is never an actionable match. Both
// accepted statuses yield the same review for a complete single raw layer.
// Missing, additional and partial pattern layers must still be errors.
static void test_pua_replies(void) {
    const char *alerts[] = {"Inert.Test", "PUA.Inert", "", NULL};
    const struct {
        struct review review;
        const char *pattern_reply;
    } cases[] = {
        {{.layers = 1}, "REVIEW "},
        {{0}, "ERR "},
        {{.layers = 2}, "ERR "},
        {{.layers = 1, .partial = 1}, "ERR "},
    };
    const cl_verdict_t pua = CL_VERDICT_POTENTIALLY_UNWANTED;
    for (int pattern = 0; pattern <= 1; ++pattern) {
        for (size_t j = 0; j < sizeof(alerts) / sizeof(*alerts); ++j) {
            for (size_t k = 0; k < sizeof(cases) / sizeof(*cases); ++k) {
                const char *prefix = pattern ? cases[k].pattern_reply : "REVIEW ";
                expect(prefix, pattern, CL_SUCCESS, pua, alerts[j], cases[k].review);
                expect(prefix, pattern, CL_VIRUS, pua, alerts[j], cases[k].review);
                expect(pattern ? "ERR " : "REVIEW ", pattern, CL_ESTAT, pua, alerts[j], cases[k].review);
            }
        }
    }
}

int main(void) {
    test_pua_replies();
    const char *name = "Inert.Test";
    struct review single = {.layers = 1};
    for (int pattern = 0; pattern <= 1; ++pattern) {
        // Full and HSB workers share the non-pattern reply path. A plain
        // name must never make a weak or missing verdict actionable.
        expect("HIT Inert.Test", pattern, CL_SUCCESS, CL_VERDICT_STRONG_INDICATOR, name, single);
        expect("HIT Inert.Test", pattern, CL_VIRUS, CL_VERDICT_STRONG_INDICATOR, name, single);
        expect("REVIEW ", pattern, CL_VIRUS, CL_VERDICT_STRONG_INDICATOR, NULL, single);
        expect("REVIEW ", pattern, CL_SUCCESS, CL_VERDICT_STRONG_INDICATOR, "", single);
        expect(pattern ? "ERR " : "REVIEW ", pattern, CL_ESTAT,
               CL_VERDICT_STRONG_INDICATOR, name, single);
        expect("ERR ", pattern, CL_VIRUS, CL_VERDICT_NOTHING_FOUND, name, single);
        expect("ERR ", pattern, CL_VIRUS, CL_VERDICT_TRUSTED, name, single);
        expect("OK", pattern, CL_SUCCESS, CL_VERDICT_NOTHING_FOUND, NULL, single);
        expect("OK", pattern, CL_SUCCESS, CL_VERDICT_TRUSTED, NULL, single);
    }
    expect("ERR ", 1, CL_VIRUS, CL_VERDICT_STRONG_INDICATOR, name, (struct review){0});
    expect("ERR ", 1, CL_VIRUS, CL_VERDICT_STRONG_INDICATOR, name, (struct review){.layers = 2});
    single.partial = 1;
    expect("ERR ", 1, CL_SUCCESS, CL_VERDICT_STRONG_INDICATOR, name, single);
    expect("LAYER PARTIAL", 0, CL_SUCCESS, CL_VERDICT_NOTHING_FOUND, NULL, single);
    test_archive_seek();
    return 0;
}
#else
int main(void) {
    test_archive_seek();
    puts("Skipped on the LTS API without explicit verdicts.");
    return 77;
}
#endif
