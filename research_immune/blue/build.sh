#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

echo "[build.sh] Compiling libhi_core.so (hardened C11 production build)..."
gcc -std=c11 -D_GNU_SOURCE -O2 -fPIC -shared \
    -Wall -Wextra -Werror -Wformat=2 -Wshadow -Wconversion -Wno-sign-conversion \
    -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fno-strict-aliasing \
    -Wl,-z,relro,-z,now -Wl,-z,noexecstack \
    hi_core.c -o libhi_core.so
chmod 0755 libhi_core.so

echo "[build.sh] Verifying ASan + UBSan build and C11 memory-safety smoke test..."
TMP_ASAN_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_ASAN_DIR"' EXIT

cat > "$TMP_ASAN_DIR/asan_smoke.c" << 'EOF'
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "hi_core.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    assert(hi_abi_version() == HI_ABI_VERSION);
    assert(strcmp(hi_err_str(HI_OK), "HI_OK") == 0);
    assert(hi_is_esys_pid(1, "/proc") == 1);
    assert(hi_is_esys_pid(2, "/proc") == 1);
    assert(hi_is_esys_pid(getpid(), "/proc") == 1);
    assert(hi_is_esys_pid(getppid(), "/proc") == 1);
    assert(hi_is_esys_pid(-5, "/proc") == HI_ERR_EINVAL);
    assert(hi_cgroup_is_protected("/init.scope") == 1);
    assert(hi_cgroup_is_protected("/system.slice/systemd-journald.service") == 1);
    assert(hi_cgroup_is_protected("/sys/fs/cgroup/user.slice/sandbox_test") == 0);

    char tmpl[] = "/tmp/hi_asan_XXXXXX";
    char *dir = mkdtemp(tmpl);
    assert(dir != NULL);
    int root_fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    assert(root_fd >= 0);

    /* Atomic replace & SHA-256 verify ("abc") */
    const uint8_t msg[] = "abc";
    char sha[HI_SHA256_HEX_LEN];
    int32_t rc = hi_atomic_replace_file(root_fd, "abc.txt", msg, 3, 0600,
                                        HI_REPLACE_FSYNC_DIR | HI_REPLACE_REJECT_HARDLINK,
                                        NULL, sha);
    assert(rc == HI_OK);
    assert(strcmp(sha, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    /* Path traversal rejected */
    assert(hi_open_nosymlink(root_fd, "../etc/passwd", O_RDONLY, 0) == HI_ERR_BOUNDARY);
    assert(hi_open_nosymlink(root_fd, "/etc/passwd", O_RDONLY, 0) == HI_ERR_BOUNDARY);

    /* Symlink rejected */
    assert(symlinkat("abc.txt", root_fd, "sym.txt") == 0);
    assert(hi_open_nosymlink(root_fd, "sym.txt", O_RDONLY, 0) == HI_ERR_SYMLINK);
    hi_file_id_t fid;
    assert(hi_stat_nosymlink(root_fd, "sym.txt", &fid) == HI_ERR_SYMLINK);
    assert(hi_atomic_replace_file(root_fd, "sym.txt", msg, 3, 0600, 0, NULL, sha) == HI_ERR_SYMLINK);

    /* Safe copy + SHA-256 */
    hi_copy_result_t cres;
    rc = hi_copy_file_safe(root_fd, "abc.txt", root_fd, "copy.txt", 0400, 1024,
                           HI_COPY_PREFER_FICLONE | HI_COPY_FSYNC, &cres);
    assert(rc == HI_OK);
    assert(cres.bytes_copied == 3);
    assert(strcmp(cres.sha256_hex, sha) == 0);

    /* Safe unlink */
    assert(hi_unlink_nosymlink(root_fd, "sym.txt", 0, NULL) == HI_ERR_SYMLINK);
    assert(hi_unlink_nosymlink(root_fd, "sym.txt", 1, NULL) == HI_OK);
    assert(hi_unlink_nosymlink(root_fd, "copy.txt", 0, NULL) == HI_OK);
    assert(hi_unlink_nosymlink(root_fd, "abc.txt", 0, NULL) == HI_OK);

    /* Fake cgroup test */
    assert(mkdirat(root_fd, "cg", 0700) == 0);
    char cg_path[512];
    snprintf(cg_path, sizeof(cg_path), "%s/cg", dir);
    int ev = openat(root_fd, "cg/cgroup.events", O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    assert(ev >= 0);
    assert(write(ev, "populated 0\nfrozen 1\n", 21) == 21);
    close(ev);
    int32_t pop = -1;
    assert(hi_cgroup_populated(cg_path, &pop) == HI_OK && pop == 0);
    assert(hi_cgroup_is_empty(cg_path) == 1);
    assert(hi_unlink_nosymlink(root_fd, "cg/cgroup.events", 0, NULL) == HI_OK);
    assert(unlinkat(root_fd, "cg", AT_REMOVEDIR) == 0);

    close(root_fd);
    assert(rmdir(dir) == 0);
    printf("[asan_smoke] ALL C11 ASan+UBSan assertions PASSED.\n");
    return 0;
}
EOF

gcc -std=c11 -D_GNU_SOURCE -O1 -g -fPIC \
    -Wall -Wextra -Werror -Wformat=2 -Wshadow -Wconversion -Wno-sign-conversion \
    -fsanitize=address,undefined -fno-omit-frame-pointer \
    -I"$SCRIPT_DIR" hi_core.c "$TMP_ASAN_DIR/asan_smoke.c" -o "$TMP_ASAN_DIR/asan_smoke"

ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
    "$TMP_ASAN_DIR/asan_smoke"

echo "[build.sh] Verifying exported ABI symbols..."
nm -D --defined-only libhi_core.so | awk '$2 == "T" {print $3}' | sort

echo "[build.sh] Build succeeded cleanly."
