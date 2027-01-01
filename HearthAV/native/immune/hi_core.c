#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "hi_core.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <linux/openat2.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef CGROUP2_SUPER_MAGIC
#define CGROUP2_SUPER_MAGIC 0x63677270UL
#endif

/* -------------------------------------------------------------------------
 * Syscall numbers & constants (read-only)
 * ------------------------------------------------------------------------- */
#ifndef SYS_openat2
#ifdef __NR_openat2
#define SYS_openat2 __NR_openat2
#endif
#endif

#ifndef SYS_pidfd_open
#ifdef __NR_pidfd_open
#define SYS_pidfd_open __NR_pidfd_open
#else
#define SYS_pidfd_open 434
#endif
#endif

#ifndef SYS_pidfd_send_signal
#ifdef __NR_pidfd_send_signal
#define SYS_pidfd_send_signal __NR_pidfd_send_signal
#else
#define SYS_pidfd_send_signal 424
#endif
#endif

#ifndef FICLONE
#define FICLONE _IOW(0x94, 9, int)
#endif

static const char HI_HEX_DIGITS[17] = "0123456789abcdef";

static const uint32_t HI_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

/* -------------------------------------------------------------------------
 * 1. ABI Introspection & Error Mapping
 * ------------------------------------------------------------------------- */
uint32_t hi_abi_version(void) {
    return HI_ABI_VERSION;
}

const char *hi_err_str(int32_t code) {
    switch (code) {
        case HI_OK:                 return "HI_OK";
        case HI_ERR_EINVAL:         return "HI_ERR_EINVAL";
        case HI_ERR_ESYS_PROTECTED: return "HI_ERR_ESYS_PROTECTED";
        case HI_ERR_SYMLINK:        return "HI_ERR_SYMLINK";
        case HI_ERR_TOCTOU:         return "HI_ERR_TOCTOU";
        case HI_ERR_NOENT:          return "HI_ERR_NOENT";
        case HI_ERR_PERM:           return "HI_ERR_PERM";
        case HI_ERR_IO:             return "HI_ERR_IO";
        case HI_ERR_QUOTA:          return "HI_ERR_QUOTA";
        case HI_ERR_NOMEM:          return "HI_ERR_NOMEM";
        case HI_ERR_NOSUPP:         return "HI_ERR_NOSUPP";
        case HI_ERR_CORRUPT:        return "HI_ERR_CORRUPT";
        case HI_ERR_EXISTS:         return "HI_ERR_EXISTS";
        case HI_ERR_BUSY:           return "HI_ERR_BUSY";
        case HI_ERR_BOUNDARY:       return "HI_ERR_BOUNDARY";
        default:                    return "HI_ERR_UNKNOWN";
    }
}

static int32_t map_errno(int err) {
    switch (err) {
        case 0:          return HI_OK;
        case EINVAL:     return HI_ERR_EINVAL;
        case ENAMETOOLONG: return HI_ERR_EINVAL;
        case ELOOP:      return HI_ERR_SYMLINK;
        case EXDEV:      return HI_ERR_BOUNDARY;
        case ENOENT:
        case ESRCH:      return HI_ERR_NOENT;
        case EACCES:
        case EPERM:
        case EROFS:      return HI_ERR_PERM;
        case ENOSPC:
        case EDQUOT:
        case EFBIG:      return HI_ERR_QUOTA;
        case ENOMEM:     return HI_ERR_NOMEM;
        case ENOSYS:
        case EOPNOTSUPP:
        case ENOTTY:     return HI_ERR_NOSUPP;
        case EEXIST:     return HI_ERR_EXISTS;
        case EBUSY:
        case ETXTBSY:    return HI_ERR_BUSY;
        case ENOTDIR:
        case EISDIR:     return HI_ERR_CORRUPT;
        default:         return HI_ERR_IO;
    }
}

static void fill_file_id(const struct stat *st, hi_file_id_t *out_id) {
    memset(out_id, 0, sizeof(*out_id));
    out_id->dev        = (uint64_t)st->st_dev;
    out_id->ino        = (uint64_t)st->st_ino;
    out_id->size       = (uint64_t)(st->st_size >= 0 ? st->st_size : 0);
    out_id->ctime_sec  = (int64_t)st->st_ctim.tv_sec;
    out_id->ctime_nsec = (int64_t)st->st_ctim.tv_nsec;
    out_id->mtime_sec  = (int64_t)st->st_mtim.tv_sec;
    out_id->mtime_nsec = (int64_t)st->st_mtim.tv_nsec;
    out_id->mode       = (uint32_t)st->st_mode;
    out_id->uid        = (uint32_t)st->st_uid;
    out_id->gid        = (uint32_t)st->st_gid;
    out_id->nlink      = (uint32_t)st->st_nlink;
}

static bool same_stat_identity(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev &&
           a->st_ino == b->st_ino &&
           a->st_size == b->st_size &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
           a->st_mtim.tv_nsec == b->st_mtim.tv_nsec;
}

static bool matches_expected_id(const struct stat *st, const hi_file_id_t *exp) {
    if ((uint64_t)st->st_dev != exp->dev || (uint64_t)st->st_ino != exp->ino) {
        return false;
    }
    if (exp->size != 0 && (uint64_t)st->st_size != exp->size) {
        return false;
    }
    if (exp->ctime_sec != 0 &&
        ((int64_t)st->st_ctim.tv_sec != exp->ctime_sec ||
         (int64_t)st->st_ctim.tv_nsec != exp->ctime_nsec)) {
        return false;
    }
    return true;
}

/* -------------------------------------------------------------------------
 * Pure C11 FIPS 180-4 SHA-256 (zero global mutable state)
 * ------------------------------------------------------------------------- */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} hi_sha256_ctx_t;

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(hi_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (uint32_t i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4u] << 24) |
               ((uint32_t)block[i * 4u + 1u] << 16) |
               ((uint32_t)block[i * 4u + 2u] << 8) |
               ((uint32_t)block[i * 4u + 3u]);
    }
    for (uint32_t i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (uint32_t i = 0; i < 64; ++i) {
        uint32_t s1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + HI_SHA256_K[i] + w[i];
        uint32_t s0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(hi_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0;
    ctx->buflen = 0;
    memset(ctx->buf, 0, sizeof(ctx->buf));
}

static void sha256_update(hi_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    size_t offset = 0;
    while (offset < len) {
        size_t take = 64u - ctx->buflen;
        if (take > (len - offset)) {
            take = len - offset;
        }
        memcpy(ctx->buf + ctx->buflen, data + offset, take);
        ctx->buflen += take;
        offset += take;
        if (ctx->buflen == 64u) {
            sha256_transform(ctx, ctx->buf);
            ctx->bitlen += 512u;
            ctx->buflen = 0;
        }
    }
}

static void sha256_final_hex(hi_sha256_ctx_t *ctx, char out_hex[HI_SHA256_HEX_LEN]) {
    uint64_t total_bits = ctx->bitlen + ((uint64_t)ctx->buflen * 8u);
    size_t idx = ctx->buflen;

    ctx->buf[idx++] = 0x80u;
    if (idx > 56u) {
        while (idx < 64u) {
            ctx->buf[idx++] = 0;
        }
        sha256_transform(ctx, ctx->buf);
        idx = 0;
    }
    while (idx < 56u) {
        ctx->buf[idx++] = 0;
    }

    for (uint32_t i = 0; i < 8u; ++i) {
        ctx->buf[56u + i] = (uint8_t)((total_bits >> (56u - (i * 8u))) & 0xffu);
    }
    sha256_transform(ctx, ctx->buf);

    for (uint32_t i = 0; i < 8u; ++i) {
        uint32_t v = ctx->state[i];
        out_hex[i * 8u + 0u] = HI_HEX_DIGITS[(v >> 28) & 0xfu];
        out_hex[i * 8u + 1u] = HI_HEX_DIGITS[(v >> 24) & 0xfu];
        out_hex[i * 8u + 2u] = HI_HEX_DIGITS[(v >> 20) & 0xfu];
        out_hex[i * 8u + 3u] = HI_HEX_DIGITS[(v >> 16) & 0xfu];
        out_hex[i * 8u + 4u] = HI_HEX_DIGITS[(v >> 12) & 0xfu];
        out_hex[i * 8u + 5u] = HI_HEX_DIGITS[(v >>  8) & 0xfu];
        out_hex[i * 8u + 6u] = HI_HEX_DIGITS[(v >>  4) & 0xfu];
        out_hex[i * 8u + 7u] = HI_HEX_DIGITS[(v >>  0) & 0xfu];
    }
    out_hex[64] = '\0';
}

/* -------------------------------------------------------------------------
 * 2. Symlink-Safe Path Validation & Resolution
 * ------------------------------------------------------------------------- */
static int32_t validate_path_string(int32_t root_fd, const char *path, size_t *out_len) {
    if (path == NULL) {
        return HI_ERR_EINVAL;
    }
    size_t n = strnlen(path, HI_MAX_PATH);
    if (n == 0 || n >= HI_MAX_PATH) {
        return HI_ERR_EINVAL;
    }
    if (root_fd >= 0 && path[0] == '/') {
        return HI_ERR_BOUNDARY;
    }

    /* Reject any '..' component */
    size_t pos = 0;
    while (pos < n) {
        while (pos < n && path[pos] == '/') {
            pos++;
        }
        size_t start = pos;
        while (pos < n && path[pos] != '/') {
            pos++;
        }
        size_t clen = pos - start;
        if (clen == 2 && path[start] == '.' && path[start + 1] == '.') {
            return HI_ERR_BOUNDARY;
        }
        if (clen > NAME_MAX) {
            return HI_ERR_EINVAL;
        }
    }

    if (out_len != NULL) {
        *out_len = n;
    }
    return HI_OK;
}

static int32_t open_nosymlink_walk(int32_t root_fd, const char *path,
                                   int32_t flags, uint32_t mode) {
    int cur_fd = -1;
    bool owns_cur = false;
    const char *p = path;

    if (root_fd >= 0) {
        cur_fd = root_fd;
        owns_cur = false;
    } else if (path[0] == '/') {
        cur_fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (cur_fd < 0) {
            return map_errno(errno);
        }
        owns_cur = true;
        while (*p == '/') {
            p++;
        }
    } else {
        cur_fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (cur_fd < 0) {
            return map_errno(errno);
        }
        owns_cur = true;
    }

    /* Special case: path refers to root itself ("/" or ".") */
    if (*p == '\0' || (p[0] == '.' && p[1] == '\0')) {
        int fd = openat(cur_fd, ".", flags | O_NOFOLLOW | O_CLOEXEC, (mode_t)(mode & 07777u));
        int saved = errno;
        if (owns_cur) {
            close(cur_fd);
        }
        if (fd < 0) {
            return map_errno(saved);
        }
        return fd;
    }

    char comp[NAME_MAX + 1];
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        if (*p == '\0') {
            break;
        }

        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);
        while (*p == '/') {
            p++;
        }
        bool is_last = (*p == '\0');

        if (seg_len == 1 && seg_start[0] == '.') {
            if (is_last) {
                int fd = openat(cur_fd, ".", flags | O_NOFOLLOW | O_CLOEXEC,
                                (mode_t)(mode & 07777u));
                int saved = errno;
                if (owns_cur) {
                    close(cur_fd);
                }
                if (fd < 0) {
                    return map_errno(saved);
                }
                return fd;
            }
            continue;
        }
        if (seg_len == 2 && seg_start[0] == '.' && seg_start[1] == '.') {
            if (owns_cur) {
                close(cur_fd);
            }
            return HI_ERR_BOUNDARY;
        }
        if (seg_len > NAME_MAX) {
            if (owns_cur) {
                close(cur_fd);
            }
            return HI_ERR_EINVAL;
        }

        memcpy(comp, seg_start, seg_len);
        comp[seg_len] = '\0';

        if (!is_last) {
            int next_fd = openat(cur_fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (next_fd < 0) {
                int saved = errno;
                struct stat st;
                if ((saved == ENOTDIR || saved == ELOOP) &&
                    fstatat(cur_fd, comp, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(st.st_mode)) {
                    saved = ELOOP;
                }
                if (owns_cur) {
                    close(cur_fd);
                }
                return map_errno(saved);
            }
            if (owns_cur) {
                close(cur_fd);
            }
            cur_fd = next_fd;
            owns_cur = true;
        } else {
            int final_flags = flags | O_NOFOLLOW | O_CLOEXEC;
            int fd = openat(cur_fd, comp, final_flags, (mode_t)(mode & 07777u));
            int saved = errno;
            if (fd < 0 && (saved == ENOTDIR || saved == ELOOP)) {
                struct stat st;
                if (fstatat(cur_fd, comp, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
                    S_ISLNK(st.st_mode)) {
                    saved = ELOOP;
                }
            }
            if (owns_cur) {
                close(cur_fd);
            }
            if (fd < 0) {
                return map_errno(saved);
            }
            return fd;
        }
    }

    if (owns_cur) {
        close(cur_fd);
    }
    return HI_ERR_EINVAL;
}

int32_t hi_open_nosymlink(int32_t root_fd, const char *rel_or_abs_path,
                          int32_t flags, uint32_t mode) {
    int32_t vrc = validate_path_string(root_fd, rel_or_abs_path, NULL);
    if (vrc != HI_OK) {
        return vrc;
    }

#ifdef SYS_openat2
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = (uint64_t)(unsigned int)(flags | O_NOFOLLOW | O_CLOEXEC);
    if ((flags & O_CREAT) != 0
#ifdef O_TMPFILE
        || ((flags & O_TMPFILE) == O_TMPFILE)
#endif
    ) {
        how.mode = (uint64_t)(mode & 07777u);
    } else {
        how.mode = 0;
    }
    how.resolve = RESOLVE_NO_SYMLINKS | (root_fd >= 0 ? RESOLVE_BENEATH : 0ULL);

    int dirfd = (root_fd >= 0) ? root_fd : AT_FDCWD;
    long fd = syscall(SYS_openat2, dirfd, rel_or_abs_path, &how, sizeof(how));
    if (fd >= 0) {
        return (int32_t)fd;
    }
    int saved = errno;
    if (saved == ENOTDIR) {
        /* Linux openat2(O_DIRECTORY | O_NOFOLLOW, RESOLVE_NO_SYMLINKS) returns
         * ENOTDIR rather than ELOOP when the final component is a symlink. */
        struct stat st;
        if (fstatat(dirfd, rel_or_abs_path, &st, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISLNK(st.st_mode)) {
            return HI_ERR_SYMLINK;
        }
    }
    if (saved != ENOSYS) {
        return map_errno(saved);
    }
#endif

    return open_nosymlink_walk(root_fd, rel_or_abs_path, flags, mode);
}

/* Split path into symlink-safe parent dirfd and final component name.
 * Rejects trailing slashes on non-root file targets and rejects "." / "..". */
static int32_t open_parent_dir_nosymlink(int32_t root_fd, const char *path,
                                         int32_t *out_dir_fd,
                                         char out_base[NAME_MAX + 1]) {
    size_t len = 0;
    int32_t vrc = validate_path_string(root_fd, path, &len);
    if (vrc != HI_OK) {
        return vrc;
    }

    /* Strip trailing slashes except single "/" */
    while (len > 1 && path[len - 1] == '/') {
        len--;
    }

    /* Find last slash */
    size_t slash_idx = len;
    for (size_t i = len; i > 0; --i) {
        if (path[i - 1] == '/') {
            slash_idx = i - 1;
            break;
        }
    }

    const char *base_ptr = NULL;
    size_t base_len = 0;
    char parent_buf[HI_MAX_PATH];

    if (slash_idx == len) {
        /* No slash: parent is root_fd or "." */
        base_ptr = path;
        base_len = len;
        parent_buf[0] = '.';
        parent_buf[1] = '\0';
    } else if (slash_idx == 0) {
        /* "/name" */
        base_ptr = path + 1;
        base_len = len - 1;
        parent_buf[0] = '/';
        parent_buf[1] = '\0';
    } else {
        base_ptr = path + slash_idx + 1;
        base_len = len - (slash_idx + 1);
        if (slash_idx >= sizeof(parent_buf)) {
            return HI_ERR_EINVAL;
        }
        memcpy(parent_buf, path, slash_idx);
        parent_buf[slash_idx] = '\0';
    }

    if (base_len == 0 || base_len > NAME_MAX) {
        return HI_ERR_EINVAL;
    }
    if ((base_len == 1 && base_ptr[0] == '.') ||
        (base_len == 2 && base_ptr[0] == '.' && base_ptr[1] == '.')) {
        return HI_ERR_BOUNDARY;
    }

    memcpy(out_base, base_ptr, base_len);
    out_base[base_len] = '\0';

    int32_t dir_fd = hi_open_nosymlink(root_fd, parent_buf, O_RDONLY | O_DIRECTORY | O_NONBLOCK, 0);
    if (dir_fd < 0) {
        return dir_fd;
    }
    *out_dir_fd = dir_fd;
    return HI_OK;
}

int32_t hi_stat_nosymlink(int32_t root_fd, const char *path, hi_file_id_t *out_id) {
    if (out_id == NULL) {
        return HI_ERR_EINVAL;
    }
    memset(out_id, 0, sizeof(*out_id));

    size_t len = 0;
    int32_t vrc = validate_path_string(root_fd, path, &len);
    if (vrc != HI_OK) {
        return vrc;
    }

    /* Handle "." or "/" directly */
    if ((len == 1 && (path[0] == '.' || path[0] == '/'))) {
        int32_t fd = hi_open_nosymlink(root_fd, path, O_RDONLY | O_DIRECTORY | O_NONBLOCK, 0);
        if (fd < 0) {
            return fd;
        }
        struct stat st;
        int rc = fstat(fd, &st);
        int saved = errno;
        close(fd);
        if (rc != 0) {
            return map_errno(saved);
        }
        fill_file_id(&st, out_id);
        return HI_OK;
    }

    int32_t dir_fd = -1;
    char base[NAME_MAX + 1];
    int32_t prc = open_parent_dir_nosymlink(root_fd, path, &dir_fd, base);
    if (prc != HI_OK) {
        return prc;
    }

    struct stat st;
    int rc = fstatat(dir_fd, base, &st, AT_SYMLINK_NOFOLLOW);
    int saved = errno;
    close(dir_fd);
    if (rc != 0) {
        return map_errno(saved);
    }

    fill_file_id(&st, out_id);
    if (S_ISLNK(st.st_mode)) {
        return HI_ERR_SYMLINK;
    }
    return HI_OK;
}

/* -------------------------------------------------------------------------
 * 3. Pure C11 SHA-256 Hashing
 * ------------------------------------------------------------------------- */
int32_t hi_sha256_fd(int32_t fd, uint64_t max_bytes,
                     char out_hex[HI_SHA256_HEX_LEN], uint64_t *out_bytes) {
    if (fd < 0 || out_hex == NULL) {
        return HI_ERR_EINVAL;
    }
    if (max_bytes > HI_MAX_FILE_BYTES) {
        return HI_ERR_EINVAL;
    }
    uint64_t limit = max_bytes;

    struct stat st_before;
    if (fstat(fd, &st_before) != 0) {
        return map_errno(errno);
    }
    if (!S_ISREG(st_before.st_mode)) {
        return HI_ERR_CORRUPT;
    }
    if ((uint64_t)st_before.st_size > limit) {
        return HI_ERR_QUOTA;
    }

    if (lseek(fd, 0, SEEK_SET) == (off_t)-1) {
        return map_errno(errno);
    }

    hi_sha256_ctx_t ctx;
    sha256_init(&ctx);

    uint8_t *buf = (uint8_t *)malloc(HI_COPY_CHUNK_BYTES);
    if (buf == NULL) {
        return HI_ERR_NOMEM;
    }

    uint64_t total = 0;
    for (;;) {
        ssize_t n = read(fd, buf, HI_COPY_CHUNK_BYTES);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int saved = errno;
            free(buf);
            return map_errno(saved);
        }
        if (n == 0) {
            break;
        }
        uint64_t un = (uint64_t)n;
        if (total > limit || un > (limit - total)) {
            free(buf);
            return HI_ERR_QUOTA;
        }
        sha256_update(&ctx, buf, (size_t)n);
        total += un;
    }
    free(buf);

    struct stat st_after;
    if (fstat(fd, &st_after) != 0) {
        return map_errno(errno);
    }
    if (!same_stat_identity(&st_before, &st_after) || total != (uint64_t)st_after.st_size) {
        return HI_ERR_TOCTOU;
    }

    sha256_final_hex(&ctx, out_hex);
    if (out_bytes != NULL) {
        *out_bytes = total;
    }
    return HI_OK;
}

int32_t hi_sha256_path(int32_t root_fd, const char *path, uint64_t max_bytes,
                       char out_hex[HI_SHA256_HEX_LEN], hi_file_id_t *out_id) {
    if (path == NULL || out_hex == NULL) {
        return HI_ERR_EINVAL;
    }

    int32_t fd = hi_open_nosymlink(root_fd, path, O_RDONLY | O_NONBLOCK, 0);
    if (fd < 0) {
        return fd;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        return map_errno(saved);
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return HI_ERR_CORRUPT;
    }

    uint64_t bytes = 0;
    int32_t rc = hi_sha256_fd(fd, max_bytes, out_hex, &bytes);
    if (rc == HI_OK && out_id != NULL) {
        struct stat st2;
        if (fstat(fd, &st2) != 0) {
            int saved = errno;
            close(fd);
            return map_errno(saved);
        }
        fill_file_id(&st2, out_id);
    }
    close(fd);
    return rc;
}

/* -------------------------------------------------------------------------
 * 4. Dual-Backend Safe Copy (FICLONE / copy_file_range / read-write)
 * ------------------------------------------------------------------------- */
static int32_t write_all_fd(int fd, const uint8_t *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return map_errno(errno);
        }
        if (w == 0) {
            return HI_ERR_IO;
        }
        off += (size_t)w;
    }
    return HI_OK;
}

int32_t hi_copy_file_safe(int32_t src_root_fd, const char *src_path,
                          int32_t dst_root_fd, const char *dst_path,
                          uint32_t dst_mode, uint64_t max_bytes,
                          uint32_t flags, hi_copy_result_t *out_res) {
    if (src_path == NULL || dst_path == NULL || out_res == NULL) {
        return HI_ERR_EINVAL;
    }
    memset(out_res, 0, sizeof(*out_res));

    if (max_bytes > HI_MAX_FILE_BYTES) {
        return HI_ERR_EINVAL;
    }
    uint64_t limit = max_bytes;

    int32_t src_fd = hi_open_nosymlink(src_root_fd, src_path, O_RDONLY | O_NONBLOCK, 0);
    if (src_fd < 0) {
        return src_fd;
    }

    struct stat st_before;
    if (fstat(src_fd, &st_before) != 0) {
        int saved = errno;
        close(src_fd);
        return map_errno(saved);
    }
    if (!S_ISREG(st_before.st_mode)) {
        close(src_fd);
        return HI_ERR_CORRUPT;
    }
    if ((flags & HI_COPY_REJECT_HARDLINK) != 0 && st_before.st_nlink > 1) {
        close(src_fd);
        return HI_ERR_TOCTOU;
    }
    if ((uint64_t)st_before.st_size > limit) {
        close(src_fd);
        return HI_ERR_QUOTA;
    }

    int32_t dst_dir_fd = -1;
    char dst_base[NAME_MAX + 1];
    int32_t prc = open_parent_dir_nosymlink(dst_root_fd, dst_path, &dst_dir_fd, dst_base);
    if (prc != HI_OK) {
        close(src_fd);
        return prc;
    }

    int dst_fd = openat(dst_dir_fd, dst_base,
                        O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        0600);
    if (dst_fd < 0) {
        int saved = errno;
        close(dst_dir_fd);
        close(src_fd);
        return map_errno(saved);
    }

    int32_t rc = HI_OK;
    uint32_t backend = 0;
    uint64_t total_copied = 0;
    char sha_hex[HI_SHA256_HEX_LEN];
    memset(sha_hex, 0, sizeof(sha_hex));

    /* Backend 1: FICLONE (CoW reflink on Btrfs/XFS) */
    if ((flags & (HI_COPY_PREFER_FICLONE | HI_COPY_REQUIRE_FICLONE)) != 0) {
        if (ioctl(dst_fd, FICLONE, src_fd) == 0) {
            backend = 1;
            rc = hi_sha256_fd(dst_fd, limit, sha_hex, &total_copied);
        } else if ((flags & HI_COPY_REQUIRE_FICLONE) != 0) {
            int saved = errno;
            rc = (saved == EOPNOTSUPP || saved == EXDEV || saved == EINVAL || saved == ENOTTY)
                 ? HI_ERR_NOSUPP : map_errno(saved);
        }
    }

    /* Backend 2: copy_file_range() */
    if (rc == HI_OK && backend == 0) {
        off_t off_in = 0;
        off_t off_out = 0;
        uint64_t cfr_total = 0;
        bool cfr_supported = true;

        for (;;) {
            size_t want = HI_COPY_CHUNK_BYTES;
            if (cfr_total >= limit) {
                /* Probe for 1 more byte to detect overflow */
                want = 1;
            }
            ssize_t n = copy_file_range(src_fd, &off_in, dst_fd, &off_out, want, 0);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (cfr_total == 0 &&
                    (errno == EXDEV || errno == ENOSYS || errno == EOPNOTSUPP || errno == EINVAL)) {
                    cfr_supported = false;
                    break;
                }
                rc = map_errno(errno);
                break;
            }
            if (n == 0) {
                break;
            }
            if (cfr_total >= limit || (uint64_t)n > (limit - cfr_total)) {
                rc = HI_ERR_QUOTA;
                break;
            }
            cfr_total += (uint64_t)n;
        }

        if (rc == HI_OK && cfr_supported) {
            backend = 2;
            uint64_t hashed_bytes = 0;
            rc = hi_sha256_fd(dst_fd, limit, sha_hex, &hashed_bytes);
            if (rc == HI_OK) {
                if (hashed_bytes != cfr_total) {
                    rc = HI_ERR_TOCTOU;
                } else {
                    total_copied = cfr_total;
                }
            }
        }
    }

    /* Backend 3: Bounded 64 KiB read/write loop with streaming SHA-256 */
    if (rc == HI_OK && backend == 0) {
        if (lseek(src_fd, 0, SEEK_SET) == (off_t)-1 ||
            lseek(dst_fd, 0, SEEK_SET) == (off_t)-1 ||
            ftruncate(dst_fd, 0) != 0) {
            rc = map_errno(errno);
        } else {
            uint8_t *buf = (uint8_t *)malloc(HI_COPY_CHUNK_BYTES);
            if (buf == NULL) {
                rc = HI_ERR_NOMEM;
            } else {
                hi_sha256_ctx_t ctx;
                sha256_init(&ctx);
                uint64_t rw_total = 0;

                for (;;) {
                    ssize_t n = read(src_fd, buf, HI_COPY_CHUNK_BYTES);
                    if (n < 0) {
                        if (errno == EINTR) {
                            continue;
                        }
                        rc = map_errno(errno);
                        break;
                    }
                    if (n == 0) {
                        break;
                    }
                    uint64_t un = (uint64_t)n;
                    if (rw_total > limit || un > (limit - rw_total)) {
                        rc = HI_ERR_QUOTA;
                        break;
                    }
                    rc = write_all_fd(dst_fd, buf, (size_t)n);
                    if (rc != HI_OK) {
                        break;
                    }
                    sha256_update(&ctx, buf, (size_t)n);
                    rw_total += un;
                }
                free(buf);
                if (rc == HI_OK) {
                    backend = 3;
                    total_copied = rw_total;
                    sha256_final_hex(&ctx, sha_hex);
                }
            }
        }
    }

    /* Post-copy source identity verification */
    if (rc == HI_OK) {
        struct stat st_after;
        if (fstat(src_fd, &st_after) != 0) {
            rc = map_errno(errno);
        } else if (!same_stat_identity(&st_before, &st_after) ||
                   total_copied != (uint64_t)st_after.st_size) {
            rc = HI_ERR_TOCTOU;
        }
    }

    if (rc == HI_OK) {
        if (fchmod(dst_fd, (mode_t)(dst_mode & 0777u)) != 0) {
            rc = map_errno(errno);
        }
    }

    if (rc == HI_OK && (flags & HI_COPY_FSYNC) != 0) {
        if (fsync(dst_fd) != 0) {
            rc = map_errno(errno);
        }
    }

    close(dst_fd);

    if (rc == HI_OK && (flags & HI_COPY_FSYNC) != 0) {
        if (fsync(dst_dir_fd) != 0) {
            rc = map_errno(errno);
        }
    }

    if (rc != HI_OK) {
        (void)unlinkat(dst_dir_fd, dst_base, 0);
        close(dst_dir_fd);
        close(src_fd);
        return rc;
    }

    out_res->bytes_copied = total_copied;
    out_res->backend_used = backend;
    out_res->reserved = 0;
    memcpy(out_res->sha256_hex, sha_hex, HI_SHA256_HEX_LEN);
    fill_file_id(&st_before, &out_res->src_id);

    close(dst_dir_fd);
    close(src_fd);
    return HI_OK;
}

/* -------------------------------------------------------------------------
 * 5. Symlink-Safe Atomic File Replacement
 * ------------------------------------------------------------------------- */
static void make_random_tmp_name(char out_name[64], uint32_t attempt) {
    uint8_t rnd[12];
    ssize_t got = getrandom(rnd, sizeof(rnd), 0);
    if (got != (ssize_t)sizeof(rnd)) {
        struct timespec ts;
        memset(&ts, 0, sizeof(ts));
        (void)clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t seed1 = ((uint64_t)ts.tv_nsec ^ ((uint64_t)getpid() << 32) ^ (uint64_t)attempt);
        uint64_t seed2 = ((uint64_t)ts.tv_sec * 0x9e3779b97f4a7c15ULL) ^ seed1;
        for (size_t i = 0; i < 8; ++i) {
            rnd[i] = (uint8_t)((seed1 >> (i * 8u)) & 0xffu);
        }
        for (size_t i = 0; i < 4; ++i) {
            rnd[8 + i] = (uint8_t)((seed2 >> (i * 8u)) & 0xffu);
        }
    }
    const char prefix[] = ".hi_tmp_";
    size_t pos = sizeof(prefix) - 1u;
    memcpy(out_name, prefix, pos);
    for (size_t i = 0; i < sizeof(rnd); ++i) {
        out_name[pos++] = HI_HEX_DIGITS[(rnd[i] >> 4) & 0xfu];
        out_name[pos++] = HI_HEX_DIGITS[rnd[i] & 0xfu];
    }
    out_name[pos] = '\0';
}

static int32_t check_replace_target(int dir_fd, const char *base,
                                    uint32_t flags, const hi_file_id_t *expected_id,
                                    struct stat *out_st, bool *out_exists) {
    struct stat st;
    if (out_exists != NULL) {
        *out_exists = false;
    }
    int rc = fstatat(dir_fd, base, &st, AT_SYMLINK_NOFOLLOW);
    if (rc != 0) {
        if (errno == ENOENT) {
            if ((flags & HI_REPLACE_CHECK_STAMP) != 0 &&
                expected_id != NULL && expected_id->ino != 0) {
                return HI_ERR_TOCTOU;
            }
            return HI_OK;
        }
        return map_errno(errno);
    }
    if (out_st != NULL) {
        *out_st = st;
    }
    if (out_exists != NULL) {
        *out_exists = true;
    }

    if (S_ISLNK(st.st_mode)) {
        return HI_ERR_SYMLINK;
    }
    if (!S_ISREG(st.st_mode)) {
        return HI_ERR_CORRUPT;
    }
    if ((flags & HI_REPLACE_REJECT_HARDLINK) != 0 && st.st_nlink > 1) {
        return HI_ERR_TOCTOU;
    }
    if ((flags & HI_REPLACE_CHECK_STAMP) != 0) {
        if (expected_id == NULL) {
            return HI_ERR_EINVAL;
        }
        if (!matches_expected_id(&st, expected_id)) {
            return HI_ERR_TOCTOU;
        }
    }
    return HI_OK;
}

int32_t hi_atomic_replace_file(int32_t root_fd, const char *target_path,
                               const uint8_t *data, size_t len,
                               uint32_t mode, uint32_t flags,
                               const hi_file_id_t *expected_id,
                               char out_sha256[HI_SHA256_HEX_LEN]) {
    if (target_path == NULL || (data == NULL && len > 0) || len > HI_MAX_FILE_BYTES) {
        return HI_ERR_EINVAL;
    }

    int32_t dir_fd = -1;
    char base[NAME_MAX + 1];
    int32_t prc = open_parent_dir_nosymlink(root_fd, target_path, &dir_fd, base);
    if (prc != HI_OK) {
        return prc;
    }

    struct stat target_st;
    bool target_exists = false;
    memset(&target_st, 0, sizeof(target_st));
    int32_t crc = check_replace_target(dir_fd, base, flags, expected_id, &target_st, &target_exists);
    if (crc != HI_OK) {
        close(dir_fd);
        return crc;
    }

    char tmp_name[64];
    int tmp_fd = -1;
    for (uint32_t attempt = 0; attempt < 16u; ++attempt) {
        make_random_tmp_name(tmp_name, attempt);
        tmp_fd = openat(dir_fd, tmp_name,
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        0600);
        if (tmp_fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            int saved = errno;
            close(dir_fd);
            return map_errno(saved);
        }
    }
    if (tmp_fd < 0) {
        close(dir_fd);
        return HI_ERR_EXISTS;
    }

    hi_sha256_ctx_t ctx;
    sha256_init(&ctx);

    int32_t rc = HI_OK;
    if (len > 0) {
        rc = write_all_fd(tmp_fd, data, len);
        if (rc == HI_OK) {
            sha256_update(&ctx, data, len);
        }
    }

    char sha_hex[HI_SHA256_HEX_LEN];
    sha256_final_hex(&ctx, sha_hex);

    if (rc == HI_OK) {
        struct stat recheck_st;
        bool recheck_exists = false;
        memset(&recheck_st, 0, sizeof(recheck_st));
        rc = check_replace_target(dir_fd, base, flags, expected_id, &recheck_st, &recheck_exists);
        if (rc == HI_OK && target_exists != recheck_exists) {
            rc = HI_ERR_TOCTOU;
        }
        if (rc == HI_OK && geteuid() == 0 && target_exists && S_ISREG(target_st.st_mode)) {
            if (!S_ISREG(recheck_st.st_mode) ||
                recheck_st.st_uid != target_st.st_uid ||
                recheck_st.st_gid != target_st.st_gid) {
                rc = HI_ERR_TOCTOU;
            }
        }
    }

    if (rc == HI_OK && fsync(tmp_fd) != 0) rc = map_errno(errno);
    if (rc == HI_OK && renameat(dir_fd, tmp_name, dir_fd, base) != 0) rc = map_errno(errno);
    if (rc != HI_OK) {
        close(tmp_fd);
        (void)unlinkat(dir_fd, tmp_name, 0);
        close(dir_fd);
        return rc;
    }

    struct stat tmp_st, landed_st;
    if (fstat(tmp_fd, &tmp_st) != 0 || fstatat(dir_fd, base, &landed_st, AT_SYMLINK_NOFOLLOW) != 0 ||
        landed_st.st_dev != tmp_st.st_dev || landed_st.st_ino != tmp_st.st_ino ||
        landed_st.st_size != tmp_st.st_size) {
        close(tmp_fd);
        close(dir_fd);
        return HI_ERR_TOCTOU;
    }
    if (geteuid() == 0 && target_exists && S_ISREG(target_st.st_mode) &&
        fchown(tmp_fd, target_st.st_uid, target_st.st_gid) != 0) {
        rc = map_errno(errno);
    }
    if (rc == HI_OK && fchmod(tmp_fd, (mode_t)(mode & 0777u)) != 0) rc = map_errno(errno);
    if (rc == HI_OK && fsync(tmp_fd) != 0) rc = map_errno(errno);
    if (close(tmp_fd) != 0 && rc == HI_OK) rc = map_errno(errno);
    if (rc != HI_OK) { close(dir_fd); return rc; }

    if ((flags & HI_REPLACE_FSYNC_DIR) != 0 && fsync(dir_fd) != 0) {
        int saved = errno;
        close(dir_fd);
        return map_errno(saved);
    }
    close(dir_fd);
    if (out_sha256 != NULL) memcpy(out_sha256, sha_hex, HI_SHA256_HEX_LEN);
    return HI_OK;
}

/* -------------------------------------------------------------------------
 * 6. Safe Unlink Without Following Symlinks
 * ------------------------------------------------------------------------- */
int32_t hi_unlink_nosymlink(int32_t root_fd, const char *target_path,
                            int32_t allow_symlink, const hi_file_id_t *expected_id) {
    if (target_path == NULL) {
        return HI_ERR_EINVAL;
    }

    int32_t dir_fd = -1;
    char base[NAME_MAX + 1];
    int32_t prc = open_parent_dir_nosymlink(root_fd, target_path, &dir_fd, base);
    if (prc != HI_OK) {
        return prc;
    }

    struct stat st;
    if (fstatat(dir_fd, base, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        int saved = errno;
        close(dir_fd);
        return map_errno(saved);
    }

    if (S_ISLNK(st.st_mode) && allow_symlink == 0) {
        close(dir_fd);
        return HI_ERR_SYMLINK;
    }
    if (S_ISDIR(st.st_mode)) {
        close(dir_fd);
        return HI_ERR_CORRUPT;
    }
    if (expected_id != NULL && !matches_expected_id(&st, expected_id)) {
        close(dir_fd);
        return HI_ERR_TOCTOU;
    }

    if (unlinkat(dir_fd, base, 0) != 0) {
        int saved = errno;
        close(dir_fd);
        return map_errno(saved);
    }

    (void)fsync(dir_fd);
    close(dir_fd);
    return HI_OK;
}

int32_t hi_chmod_nosymlink(int32_t root_fd, const char *target_path, uint32_t mode) {
    if (target_path == NULL) {
        return HI_ERR_EINVAL;
    }

    int32_t dir_fd = -1;
    char base[NAME_MAX + 1];
    int32_t prc = open_parent_dir_nosymlink(root_fd, target_path, &dir_fd, base);
    if (prc != HI_OK) {
        return prc;
    }

    int fd = openat(dir_fd, base, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    int saved = errno;
    close(dir_fd);
    if (fd < 0) {
        return map_errno(saved);
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        saved = errno;
        close(fd);
        return map_errno(saved);
    }
    if (S_ISLNK(st.st_mode)) {
        close(fd);
        return HI_ERR_SYMLINK;
    }
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) {
        close(fd);
        return HI_ERR_CORRUPT;
    }

    char proc_fd_path[64];
    int n = snprintf(proc_fd_path, sizeof(proc_fd_path), "/proc/self/fd/%d", fd);
    if (n <= 0 || (size_t)n >= sizeof(proc_fd_path)) {
        close(fd);
        return HI_ERR_IO;
    }

    mode_t safe_mode = (mode_t)(mode & 0777u);
    int crc = chmod(proc_fd_path, safe_mode);
    saved = errno;
    close(fd);
    if (crc != 0) {
        return map_errno(saved);
    }
    return HI_OK;
}

/* -------------------------------------------------------------------------
 * 7. Immutable & Append-Only Flag Management (chattr +i / +a)
 * ------------------------------------------------------------------------- */
int32_t hi_get_file_flags(int32_t root_fd, const char *path, uint32_t *out_flags) {
    if (path == NULL || out_flags == NULL) {
        return HI_ERR_EINVAL;
    }
    *out_flags = 0;

    int32_t fd = hi_open_nosymlink(root_fd, path, O_RDONLY | O_NONBLOCK, 0);
    if (fd < 0) {
        return fd;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        return map_errno(saved);
    }
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) {
        close(fd);
        return HI_ERR_CORRUPT;
    }

    int kflags = 0;
    int rc = ioctl(fd, FS_IOC_GETFLAGS, &kflags);
    int saved = errno;
    close(fd);
    if (rc != 0) {
        if (saved == ENOTTY || saved == EOPNOTSUPP || saved == EINVAL) {
            return HI_ERR_NOSUPP;
        }
        return map_errno(saved);
    }

    *out_flags = (uint32_t)kflags;
    return HI_OK;
}

int32_t hi_clear_immutable(int32_t root_fd, const char *path, uint32_t *out_prev_flags) {
    if (path == NULL) {
        return HI_ERR_EINVAL;
    }

    int32_t fd = hi_open_nosymlink(root_fd, path, O_RDONLY | O_NONBLOCK, 0);
    if (fd < 0) {
        return fd;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        return map_errno(saved);
    }
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) {
        close(fd);
        return HI_ERR_CORRUPT;
    }

    int kflags = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &kflags) != 0) {
        int saved = errno;
        close(fd);
        if (saved == ENOTTY || saved == EOPNOTSUPP || saved == EINVAL) {
            return HI_ERR_NOSUPP;
        }
        return map_errno(saved);
    }

    if (out_prev_flags != NULL) {
        *out_prev_flags = (uint32_t)kflags;
    }

    const int mask = (int)(FS_IMMUTABLE_FL | FS_APPEND_FL);
    if ((kflags & mask) == 0) {
        close(fd);
        return HI_OK;
    }

    int new_flags = kflags & ~mask;
    if (ioctl(fd, FS_IOC_SETFLAGS, &new_flags) != 0) {
        int saved = errno;
        close(fd);
        if (saved == ENOTTY || saved == EOPNOTSUPP || saved == EINVAL) {
            return HI_ERR_NOSUPP;
        }
        return map_errno(saved);
    }

    close(fd);
    return HI_OK;
}

/* -------------------------------------------------------------------------
 * 11 (helper placed early for hi_is_esys_pid). Cgroup Protection Check
 * ------------------------------------------------------------------------- */
static bool str_starts_with(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static bool str_ends_with(const char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t xlen = strlen(suffix);
    if (xlen > slen) {
        return false;
    }
    return memcmp(s + (slen - xlen), suffix, xlen) == 0;
}

static int32_t normalize_cgroup_path(const char *cgroup_dir, char norm[HI_MAX_PATH]) {
    if (cgroup_dir == NULL || cgroup_dir[0] == '\0') {
        return HI_ERR_EINVAL;
    }
    size_t raw_len = strnlen(cgroup_dir, HI_MAX_PATH);
    if (raw_len == 0 || raw_len >= HI_MAX_PATH) {
        return HI_ERR_EINVAL;
    }

    /* Collapse repeated slashes and reject '.' / '..' traversal components */
    size_t out = 0;
    size_t i = 0;
    while (i < raw_len) {
        if (cgroup_dir[i] == '/') {
            if (out == 0 || norm[out - 1] != '/') {
                norm[out++] = '/';
            }
            while (i < raw_len && cgroup_dir[i] == '/') {
                i++;
            }
            continue;
        }
        size_t comp_start = i;
        while (i < raw_len && cgroup_dir[i] != '/') {
            i++;
        }
        size_t comp_len = i - comp_start;
        if ((comp_len == 1 && cgroup_dir[comp_start] == '.') ||
            (comp_len == 2 && cgroup_dir[comp_start] == '.' && cgroup_dir[comp_start + 1] == '.')) {
            return HI_ERR_BOUNDARY;
        }
        memcpy(norm + out, cgroup_dir + comp_start, comp_len);
        out += comp_len;
    }
    while (out > 1 && norm[out - 1] == '/') {
        out--;
    }
    norm[out] = '\0';
    return HI_OK;
}

int32_t hi_cgroup_is_protected(const char *cgroup_dir) {
    char norm[HI_MAX_PATH];
    int32_t nrc = normalize_cgroup_path(cgroup_dir, norm);
    if (nrc != HI_OK) {
        return nrc;
    }

    if (strcmp(norm, "/") == 0 || strcmp(norm, "/sys/fs/cgroup") == 0) {
        return 1;
    }

    const char *rel = norm;
    static const char CG_ROOT[] = "/sys/fs/cgroup/";
    const size_t cg_root_len = sizeof(CG_ROOT) - 1u;
    if (strncmp(norm, CG_ROOT, cg_root_len) == 0) {
        rel = norm + cg_root_len - 1u; /* Keep leading '/' */
    } else if (norm[0] != '/') {
        return HI_ERR_EINVAL;
    }

    if (strcmp(rel, "/") == 0 ||
        strcmp(rel, "/init.scope") == 0 ||
        str_starts_with(rel, "/init.scope/") ||
        strcmp(rel, "/system.slice") == 0 ||
        strcmp(rel, "/user.slice") == 0) {
        return 1;
    }

    /* Protect top-level user-*.slice without blocking child scopes beneath it */
    const char *user_slice_cand = NULL;
    if (str_starts_with(rel, "/user.slice/")) {
        user_slice_cand = rel + strlen("/user.slice/");
    } else if (rel[0] == '/') {
        user_slice_cand = rel + 1;
    }
    if (user_slice_cand != NULL &&
        str_starts_with(user_slice_cand, "user-")) {
        const char *slash = strchr(user_slice_cand, '/');
        if (slash == NULL) {
            if (str_ends_with(user_slice_cand, ".slice")) {
                return 1;
            }
        } else {
            /* Protect exact user@<uid>.service, session.slice/, and core user daemons */
            const char *child = slash + 1;
            size_t parent_len = (size_t)(slash - user_slice_cand);
            if (parent_len > 6 && memcmp(user_slice_cand + parent_len - 6, ".slice", 6) == 0 &&
                str_starts_with(child, "user@")) {
                const char *uend = strstr(child, ".service");
                if (uend != NULL && uend[8] == '\0') return 1;
                if (uend != NULL && uend[8] == '/') {
                    const char *sub = uend + 9;
                    if (str_starts_with(sub, "session.slice/") ||
                        strcmp(sub, "session.slice") == 0 ||
                        str_starts_with(sub, "app.slice/gpg-agent.service") ||
                        str_starts_with(sub, "app.slice/ssh-agent.service") ||
                        str_starts_with(sub, "app.slice/gcr-ssh-agent.service") ||
                        str_starts_with(sub, "app.slice/dbus.service") ||
                        str_starts_with(sub, "app.slice/dbus-broker.service") ||
                        str_starts_with(sub, "app.slice/gnome-keyring") ||
                        str_starts_with(sub, "app.slice/hearthav-")) return 1;
                }
            }
        }
    }

    static const char *const PROTECTED_PREFIXES[] = {
        "/system.slice/systemd-",
        "/system.slice/dbus",
        "/system.slice/display-manager",
        "/system.slice/gdm",
        "/system.slice/sddm",
        "/system.slice/lightdm",
        "/system.slice/greetd",
        "/system.slice/polkit",
        "/system.slice/ssh",
        "/system.slice/hearth",
        "/system.slice/NetworkManager",
        "/system.slice/wpa_supplicant",
        "/system.slice/iwd",
        NULL
    };

    for (size_t k = 0; PROTECTED_PREFIXES[k] != NULL; ++k) {
        if (str_starts_with(rel, PROTECTED_PREFIXES[k])) {
            return 1;
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * 8. Immutable E_sys Protection Check
 * ------------------------------------------------------------------------- */
static ssize_t read_small_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || S_ISFIFO(st.st_mode) || S_ISDIR(st.st_mode)) {
        close(fd);
        return -1;
    }
    size_t total = 0;
    while (total + 1 < cap) {
        ssize_t n = read(fd, buf + total, (cap - 1) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    buf[total] = '\0';
    close(fd);
    return (ssize_t)total;
}

static bool parse_status_fields(const char *status_buf, pid_t *out_ppid,
                                int *out_kthread, bool *out_has_vmsize) {
    *out_ppid = 0;
    *out_kthread = 0;
    *out_has_vmsize = false;

    const char *p = status_buf;
    while (*p != '\0') {
        const char *eol = strchr(p, '\n');
        size_t line_len = (eol != NULL) ? (size_t)(eol - p) : strlen(p);

        if (line_len > 5 && strncmp(p, "PPid:", 5) == 0) {
            const char *val = p + 5;
            while (*val == ' ' || *val == '\t') {
                val++;
            }
            *out_ppid = (pid_t)strtol(val, NULL, 10);
        } else if (line_len > 8 && strncmp(p, "Kthread:", 8) == 0) {
            const char *val = p + 8;
            while (*val == ' ' || *val == '\t') {
                val++;
            }
            *out_kthread = (int)strtol(val, NULL, 10);
        } else if (line_len > 7 && strncmp(p, "VmSize:", 7) == 0) {
            *out_has_vmsize = true;
        }

        if (eol == NULL) {
            break;
        }
        p = eol + 1;
    }
    return true;
}

static bool is_canonical_sys_prefix(const char *exe) {
    static const char *const PREFIXES[] = {
        "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/",
        "/lib/", "/bin/", "/sbin/", NULL
    };
    for (size_t i = 0; PREFIXES[i] != NULL; ++i) {
        if (str_starts_with(exe, PREFIXES[i])) {
            return true;
        }
    }
    return false;
}

static bool is_allowed_hearth_exe_base(const char *base) {
    static const char *const ALLOWED[] = {
        "hearthav", "hearth-engine", "hearth-shield",
        "hs_sandbox_launcher", "hearthd", "hearth-anchor",
        "hearth-scan-worker", NULL
    };
    for (size_t i = 0; ALLOWED[i] != NULL; ++i) {
        if (strcmp(base, ALLOWED[i]) == 0) {
            return true;
        }
    }
    return false;
}

static bool same_proc_ns(const char *proot, pid_t pid, const char *ns_name) {
    char ppath[HI_MAX_PATH], spath[64], pbuf[128], sbuf[128];
    int pn = snprintf(ppath, sizeof(ppath), "%s/%ld/ns/%s", proot, (long)pid, ns_name);
    int sn = snprintf(spath, sizeof(spath), "/proc/self/ns/%s", ns_name);
    if (pn <= 0 || (size_t)pn >= sizeof(ppath) || sn <= 0 || (size_t)sn >= sizeof(spath)) return false;
    ssize_t pl = readlink(ppath, pbuf, sizeof(pbuf) - 1);
    ssize_t sl = readlink(spath, sbuf, sizeof(sbuf) - 1);
    return pl > 0 && sl > 0 && pl == sl && memcmp(pbuf, sbuf, (size_t)pl) == 0;
}

static bool is_protected_sys_exe_path(const char *exe, const char *exe_link, bool verify_disk_stat) {
    if (exe == NULL || exe[0] != '/') return false;
    if (strstr(exe, " (deleted)") != NULL || strstr(exe, "/../") != NULL ||
        str_ends_with(exe, "/..") || str_starts_with(exe, "/memfd:") ||
        str_starts_with(exe, "memfd:")) return false;
    if (!is_canonical_sys_prefix(exe)) return false;
    if (verify_disk_stat) {
        struct stat proc_st, host_st;
        if (exe_link == NULL || stat(exe_link, &proc_st) != 0 || stat(exe, &host_st) != 0) return false;
        if (!S_ISREG(proc_st.st_mode) || proc_st.st_uid != 0 || (proc_st.st_mode & 0022u) != 0 ||
            !S_ISREG(host_st.st_mode) || host_st.st_uid != 0 || (host_st.st_mode & 0022u) != 0 ||
            proc_st.st_dev != host_st.st_dev || proc_st.st_ino != host_st.st_ino) return false;
    }

    /* HearthAV system-installed binaries (already verified root-owned above) */
    if (str_starts_with(exe, "/usr/lib/hearthav/") ||
        str_starts_with(exe, "/usr/lib/hearthav-core/") ||
        str_starts_with(exe, "/usr/libexec/hearthav/")) {
        const char *hbase = strrchr(exe, '/');
        if (hbase != NULL && hbase[1] != '\0' && is_allowed_hearth_exe_base(hbase + 1)) {
            return true;
        }
    }

    /* Init & systemd binaries */
    if (str_starts_with(exe, "/usr/lib/systemd/systemd") ||
        str_starts_with(exe, "/lib/systemd/systemd")) {
        return true;
    }

    const char *base = strrchr(exe, '/');
    if (base == NULL || base[1] == '\0') {
        return false;
    }
    base++;

    static const char *const EXACT_BINS[] = {
        "systemd", "dbus-daemon", "dbus-broker", "dbus-broker-launch",
        "lightdm", "greetd", "Xorg", "Xwayland",
        "gnome-shell", "kwin_wayland", "kwin_x11",
        "sway", "Hyprland", "wayfire", "mutter",
        "cosmic-comp", "cosmic-greeter", "cosmic-session", "cosmic-panel",
        "labwc", "river", "niri", "xfwm4", "marco", "cinnamon", "openbox",
        "login", "agetty", "sshd", "polkitd", "sudo", "pkexec",
        "ssh-agent", "gpg-agent", "gcr-ssh-agent", "gnome-keyring-daemon",
        "kwalletd5", "kwalletd6", "pipewire", "wireplumber", "pulseaudio",
        "xdg-desktop-portal", "gnome-session-binary", "plasmashell",
        "i3", "bspwm", "awesome", "dwm", "clamd",
        "hearthd", "hearth-anchor", "hearth-scan-worker", "hearthav",
        NULL
    };
    for (size_t i = 0; EXACT_BINS[i] != NULL; ++i) {
        if (strcmp(base, EXACT_BINS[i]) == 0) {
            return true;
        }
    }

    if (str_starts_with(base, "gdm") ||
        str_starts_with(base, "sddm") ||
        str_starts_with(base, "systemd-") ||
        is_allowed_hearth_exe_base(base)) {
        return true;
    }

    return false;
}

int32_t hi_is_esys_pid(pid_t pid, const char *proc_root) {
    if (pid <= 0) {
        return HI_ERR_EINVAL;
    }
    /* Predicate 1a: Reserved PIDs (swapper, PID 1 init/systemd, PID 2 kthreadd) */
    if (pid <= 2) {
        return 1;
    }

    /* Predicate 1b: Self / PPID */
    pid_t self_pid = getpid();
    pid_t self_ppid = getppid();
    if (pid == self_pid || pid == self_ppid) {
        return 1;
    }

    const char *proot = (proc_root != NULL && proc_root[0] != '\0') ? proc_root : "/proc";
    bool is_real_proc = (strcmp(proot, "/proc") == 0);

    /* Predicate 1c: Caller's ancestor chain up to PID 1 */
    if (is_real_proc) {
        pid_t cur = self_ppid;
        for (int depth = 0; depth < 64 && cur > 2; ++depth) {
            char spath[HI_MAX_PATH];
            int n = snprintf(spath, sizeof(spath), "%s/%ld/status", proot, (long)cur);
            if (n <= 0 || (size_t)n >= sizeof(spath)) {
                break;
            }
            char sbuf[4096];
            if (read_small_file(spath, sbuf, sizeof(sbuf)) <= 0) {
                break;
            }
            pid_t next_ppid = 0;
            int kt = 0;
            bool has_vm = false;
            parse_status_fields(sbuf, &next_ppid, &kt, &has_vm);
            if (next_ppid <= 1 || next_ppid == cur) {
                break;
            }
            if (next_ppid == pid) {
                return 1;
            }
            cur = next_ppid;
        }
    }

    /* Verify /proc/<pid> exists */
    char pid_dir[HI_MAX_PATH];
    int dn = snprintf(pid_dir, sizeof(pid_dir), "%s/%ld", proot, (long)pid);
    if (dn <= 0 || (size_t)dn >= sizeof(pid_dir)) {
        return HI_ERR_EINVAL;
    }
    struct stat dir_st;
    if (stat(pid_dir, &dir_st) != 0) {
        return map_errno(errno);
    }

    /* Predicate 2: Kernel thread check */
    char status_path[HI_MAX_PATH];
    int sn = snprintf(status_path, sizeof(status_path), "%s/%ld/status", proot, (long)pid);
    if (sn <= 0 || (size_t)sn >= sizeof(status_path)) return HI_ERR_EINVAL;
    char status_buf[8192];
    pid_t ppid = 0; int kthread = 0; bool has_vmsize = false;
    if (read_small_file(status_path, status_buf, sizeof(status_buf)) > 0) {
        parse_status_fields(status_buf, &ppid, &kthread, &has_vmsize);
        if (kthread == 1) return 1;
    }

    char exe_link[HI_MAX_PATH], exe_buf[HI_MAX_PATH];
    int en = snprintf(exe_link, sizeof(exe_link), "%s/%ld/exe", proot, (long)pid);
    if (en <= 0 || (size_t)en >= sizeof(exe_link)) return HI_ERR_EINVAL;
    ssize_t exe_len = readlink(exe_link, exe_buf, sizeof(exe_buf) - 1);
    int exe_errno = (exe_len < 0) ? errno : 0;

    char cmd_path[HI_MAX_PATH], cmd_buf[16];
    int cn = snprintf(cmd_path, sizeof(cmd_path), "%s/%ld/cmdline", proot, (long)pid);
    if (cn <= 0 || (size_t)cn >= sizeof(cmd_path)) return HI_ERR_EINVAL;
    ssize_t cmd_len = read_small_file(cmd_path, cmd_buf, sizeof(cmd_buf));
    if (ppid == 2 && !has_vmsize && cmd_len == 0 && exe_len < 0 && exe_errno == ENOENT) return 1;

    /* Predicate 3: Canonical system binary check (same user+mnt ns when live /proc) */
    if (exe_len > 0 && exe_len < (ssize_t)(sizeof(exe_buf) - 1)) {
        exe_buf[exe_len] = '\0';
        bool ns_ok = !is_real_proc || (same_proc_ns(proot, pid, "user") && same_proc_ns(proot, pid, "mnt"));
        if (ns_ok && is_protected_sys_exe_path(exe_buf, exe_link, is_real_proc)) return 1;
    }

    /* Predicate 4: Protected cgroup slice check */
    char cg_path[HI_MAX_PATH];
    int gn = snprintf(cg_path, sizeof(cg_path), "%s/%ld/cgroup", proot, (long)pid);
    if (gn <= 0 || (size_t)gn >= sizeof(cg_path)) return HI_ERR_EINVAL;
    char cg_buf[4096];
    if (read_small_file(cg_path, cg_buf, sizeof(cg_buf)) > 0) {
        const char *line = cg_buf;
        while (*line != '\0') {
            const char *eol = strchr(line, '\n');
            const char *sep = strstr(line, "::");
            if (sep != NULL && (eol == NULL || sep < eol)) {
                const char *slice = sep + 2;
                size_t slen = (eol != NULL) ? (size_t)(eol - slice) : strlen(slice);
                if (slen > 0 && slen < HI_MAX_PATH) {
                    char slice_buf[HI_MAX_PATH];
                    memcpy(slice_buf, slice, slen);
                    slice_buf[slen] = '\0';
                    if (hi_cgroup_is_protected(slice_buf) == 1) {
                        return 1;
                    }
                }
            }
            if (eol == NULL) {
                break;
            }
            line = eol + 1;
        }
    }

    return 0;
}

/* -------------------------------------------------------------------------
 * /proc/<pid>/stat Parser Helper
 * ------------------------------------------------------------------------- */
typedef struct {
    pid_t    pid;
    char     state;
    pid_t    ppid;
    pid_t    pgrp;
    uint64_t starttime;
} hi_proc_stat_t;

static int32_t read_proc_stat(const char *proc_root, pid_t pid, hi_proc_stat_t *out) {
    char spath[HI_MAX_PATH];
    int n = snprintf(spath, sizeof(spath), "%s/%ld/stat", proc_root, (long)pid);
    if (n <= 0 || (size_t)n >= sizeof(spath)) {
        return HI_ERR_EINVAL;
    }

    char buf[4096];
    ssize_t rlen = read_small_file(spath, buf, sizeof(buf));
    if (rlen <= 0) {
        return HI_ERR_NOENT;
    }

    /* comm is enclosed in (...) and may itself contain spaces or ')' */
    char *rparen = strrchr(buf, ')');
    if (rparen == NULL || rparen[1] != ' ') {
        return HI_ERR_CORRUPT;
    }

    const char *p = rparen + 2;
    if (*p == '\0') {
        return HI_ERR_CORRUPT;
    }

    memset(out, 0, sizeof(*out));
    out->pid = pid;
    out->state = *p;
    p++;

    /* Fields after state (field 3):
     * field 4 = ppid, field 5 = pgrp, ..., field 22 = starttime */
    int field = 4;
    while (*p != '\0' && field <= 22) {
        while (*p == ' ') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        char *endptr = NULL;
        if (field == 4) {
            out->ppid = (pid_t)strtol(p, &endptr, 10);
        } else if (field == 5) {
            out->pgrp = (pid_t)strtol(p, &endptr, 10);
        } else if (field == 22) {
            out->starttime = strtoull(p, &endptr, 10);
        } else {
            (void)strtoull(p, &endptr, 10);
        }
        if (endptr == p) {
            /* Advance past non-numeric token */
            while (*p != '\0' && *p != ' ') {
                p++;
            }
        } else {
            p = endptr;
        }
        field++;
    }

    return (field <= 22) ? HI_ERR_CORRUPT : HI_OK;
}

/* -------------------------------------------------------------------------
 * 9. Race-Free pidfd Signal Delivery
 * ------------------------------------------------------------------------- */
int32_t hi_pidfd_signal(pid_t pid, int32_t sig, uint64_t expected_starttime_ticks,
                        const char *proc_root) {
    if (pid <= 0) {
        return HI_ERR_EINVAL;
    }
    const char *proot = (proc_root != NULL && proc_root[0] != '\0') ? proc_root : "/proc";

    int32_t esys = hi_is_esys_pid(pid, proot);
    if (esys > 0) {
        return HI_ERR_ESYS_PROTECTED;
    }
    if (esys < 0) {
        return esys;
    }
    if (sig < 0 || sig > 64) {
        return HI_ERR_EINVAL;
    }

    long pidfd = syscall(SYS_pidfd_open, pid, 0u);
    if (pidfd < 0) {
        return map_errno(errno);
    }

    /* Re-verify E_sys AFTER pinning pidfd to prevent PID-reuse race */
    esys = hi_is_esys_pid(pid, proot);
    if (esys != 0) {
        close((int)pidfd);
        return (esys > 0) ? HI_ERR_ESYS_PROTECTED : esys;
    }

    if (expected_starttime_ticks != 0) {
        hi_proc_stat_t ps;
        int32_t prc = read_proc_stat(proot, pid, &ps);
        if (prc != HI_OK) {
            close((int)pidfd);
            return prc;
        }
        if (ps.starttime != expected_starttime_ticks) {
            close((int)pidfd);
            return HI_ERR_TOCTOU;
        }
    }

    long src = syscall(SYS_pidfd_send_signal, (int)pidfd, sig, NULL, 0u);
    int saved = errno;
    close((int)pidfd);
    if (src != 0) {
        return map_errno(saved);
    }
    return HI_OK;
}

/* -------------------------------------------------------------------------
 * 10. Anti-Respawn Process-Tree Freeze / Kill
 * ------------------------------------------------------------------------- */
typedef struct {
    pid_t    pid;
    int      pidfd;
    uint64_t starttime;
    bool     stopped_sent;
    bool     killed_sent;
    bool     retired;
} hi_tracked_proc_t;

static int find_tracked(const hi_tracked_proc_t *arr, size_t count, pid_t pid) {
    for (size_t i = 0; i < count; ++i) {
        if (!arr[i].retired && arr[i].pid == pid) {
            return (int)i;
        }
    }
    return -1;
}

static bool pid_in_array(const pid_t *arr, size_t count, pid_t pid) {
    for (size_t i = 0; i < count; ++i) {
        if (arr[i] == pid) {
            return true;
        }
    }
    return false;
}

#define HI_MAX_OPEN_PIDFDS 128u

static ssize_t scan_all_procs(const char *proc_root, hi_proc_stat_t *out, size_t max_entries) {
    DIR *d = opendir(proc_root);
    if (d == NULL) {
        return -1;
    }
    size_t count = 0;
    struct dirent *ent = NULL;
    while (count < max_entries && (ent = readdir(d)) != NULL) {
        if (ent->d_name[0] < '1' || ent->d_name[0] > '9') {
            continue;
        }
        char *endptr = NULL;
        errno = 0;
        long val = strtol(ent->d_name, &endptr, 10);
        if (errno == ERANGE || endptr == ent->d_name || *endptr != '\0' || val <= 2 || val > INT_MAX) {
            continue;
        }
        if (read_proc_stat(proc_root, (pid_t)val, &out[count]) == HI_OK) {
            count++;
        }
    }
    closedir(d);
    return (ssize_t)count;
}

static int verified_kill_proc(const char *proot, pid_t pid, uint64_t starttime, int sig) {
    hi_proc_stat_t ps_verify;
    if (read_proc_stat(proot, pid, &ps_verify) != HI_OK) {
        errno = ESRCH;
        return -1;
    }
    if (ps_verify.starttime != starttime || hi_is_esys_pid(pid, proot) != 0) {
        errno = EPERM;
        return -1;
    }
    return kill(pid, sig);
}

static bool is_live_non_zombie(char state) {
    return state != 'Z' && state != 'X' && state != 'x';
}

static bool is_stopped_state(char state) {
    return state == 'T' || state == 't';
}

static void sleep_us(long usec) {
    struct timespec ts;
    ts.tv_sec = usec / 1000000L;
    ts.tv_nsec = (usec % 1000000L) * 1000L;
    (void)nanosleep(&ts, NULL);
}

int32_t hi_kill_group_antirespawn(const pid_t *seed_pids, size_t seed_count,
                                  uint32_t flags, uint32_t max_rounds,
                                  const char *proc_root, hi_kill_result_t *out_res) {
    if (seed_pids == NULL || seed_count == 0 || seed_count > HI_MAX_PIDS || out_res == NULL) {
        return HI_ERR_EINVAL;
    }
    memset(out_res, 0, sizeof(*out_res));

    const char *proot = (proc_root != NULL && proc_root[0] != '\0') ? proc_root : "/proc";
    DIR *probe_dir = opendir(proot);
    if (probe_dir == NULL) {
        return HI_ERR_IO;
    }
    closedir(probe_dir);
    uint32_t rounds_cap = (max_rounds == 0) ? 64u : max_rounds;
    if (rounds_cap > 512u) {
        rounds_cap = 512u;
    }

    hi_tracked_proc_t *tracked = (hi_tracked_proc_t *)calloc(HI_MAX_PIDS, sizeof(hi_tracked_proc_t));
    hi_proc_stat_t *snapshot = (hi_proc_stat_t *)calloc(HI_MAX_PIDS, sizeof(hi_proc_stat_t));
    pid_t *esys_seen = (pid_t *)calloc(HI_MAX_PIDS, sizeof(pid_t));
    pid_t *seed_pgrps = (pid_t *)calloc(seed_count, sizeof(pid_t));

    if (tracked == NULL || snapshot == NULL || esys_seen == NULL || seed_pgrps == NULL) {
        free(tracked);
        free(snapshot);
        free(esys_seen);
        free(seed_pgrps);
        return HI_ERR_NOMEM;
    }

    size_t tracked_cnt = 0;
    size_t esys_seen_cnt = 0;
    size_t seed_pgrp_cnt = 0;
    pid_t caller_pgrp = getpgrp();

    /* Initialize tracked list from seed_pids, strictly excluding E_sys */
    for (size_t i = 0; i < seed_count; ++i) {
        pid_t p = seed_pids[i];
        if (p <= 0) {
            continue;
        }
        int32_t esys = hi_is_esys_pid(p, proot);
        if (esys > 0) {
            if (!pid_in_array(esys_seen, esys_seen_cnt, p) && esys_seen_cnt < HI_MAX_PIDS) {
                esys_seen[esys_seen_cnt++] = p;
                out_res->skipped_esys_count++;
            }
            continue;
        }
        if (esys < 0) {
            continue;
        }
        if (find_tracked(tracked, tracked_cnt, p) < 0 && tracked_cnt < HI_MAX_PIDS) {
            hi_proc_stat_t ps;
            if (read_proc_stat(proot, p, &ps) == HI_OK) {
                tracked[tracked_cnt].pid = p;
                tracked[tracked_cnt].pidfd = -1;
                tracked[tracked_cnt].starttime = ps.starttime;
                tracked_cnt++;
                /* Track distinct non-caller process groups for anti-watchdog defense
                 * ONLY when the seed PID itself is the process group leader (p == ps.pgrp),
                 * preventing sibling peers in a shared shell/session pgrp from being killed. */
                if (ps.pgrp > 1 && ps.pgrp == p && ps.pgrp != caller_pgrp &&
                    !pid_in_array(seed_pgrps, seed_pgrp_cnt, ps.pgrp)) {
                    seed_pgrps[seed_pgrp_cnt++] = ps.pgrp;
                }
            }
        }
    }

    if (tracked_cnt == 0) {
        int32_t rc = (out_res->skipped_esys_count > 0) ? HI_ERR_ESYS_PROTECTED : HI_OK;
        free(tracked);
        free(snapshot);
        free(esys_seen);
        free(seed_pgrps);
        return rc;
    }

    /* Phase 1: Iterative stop-all-until-quiescent loop */
    uint32_t quiescent_rounds = 0;
    uint32_t rounds_used = 0;
    size_t open_pidfds = 0;
    int32_t ret_rc = HI_OK;

    for (uint32_t r = 0; r < rounds_cap; ++r) {
        rounds_used = r + 1u;
        bool activity = false;

        ssize_t snap_rc = scan_all_procs(proot, snapshot, HI_MAX_PIDS);
        if (snap_rc < 0) {
            ret_rc = HI_ERR_IO;
            goto cleanup;
        }
        size_t snap_cnt = (size_t)snap_rc;

        /* Fixed-point descendant + dedicated-pgrp expansion in memory */
        bool expanded = true;
        while (expanded) {
            expanded = false;
            for (size_t i = 0; i < snap_cnt; ++i) {
                pid_t cand = snapshot[i].pid;
                if (find_tracked(tracked, tracked_cnt, cand) >= 0) {
                    continue;
                }
                int p_idx = find_tracked(tracked, tracked_cnt, snapshot[i].ppid);
                bool is_child = (p_idx >= 0 && snapshot[i].starttime >= tracked[p_idx].starttime);
                bool is_peer_pgrp = (seed_pgrp_cnt > 0 &&
                                     snapshot[i].pgrp > 1 &&
                                     snapshot[i].pgrp != caller_pgrp &&
                                     pid_in_array(seed_pgrps, seed_pgrp_cnt, snapshot[i].pgrp));
                if (!is_child && !is_peer_pgrp) {
                    continue;
                }
                int32_t esys = hi_is_esys_pid(cand, proot);
                if (esys > 0) {
                    if (!pid_in_array(esys_seen, esys_seen_cnt, cand) && esys_seen_cnt < HI_MAX_PIDS) {
                        esys_seen[esys_seen_cnt++] = cand;
                        out_res->skipped_esys_count++;
                    }
                    continue;
                }
                if (esys == 0 && tracked_cnt < HI_MAX_PIDS) {
                    tracked[tracked_cnt].pid = cand;
                    tracked[tracked_cnt].pidfd = -1;
                    tracked[tracked_cnt].starttime = snapshot[i].starttime;
                    tracked_cnt++;
                    expanded = true;
                    activity = true;
                }
            }
        }

        /* Pin pidfds (capped) and SIGSTOP every live non-stopped member */
        for (size_t i = 0; i < tracked_cnt; ++i) {
            if (tracked[i].retired) {
                continue;
            }
            bool use_kill_fallback = false;
            if (tracked[i].pidfd < 0) {
                if (open_pidfds < HI_MAX_OPEN_PIDFDS) {
                    long pfd = syscall(SYS_pidfd_open, tracked[i].pid, 0u);
                    if (pfd >= 0) {
                        /* Re-verify starttime and E_sys AFTER pinning pidfd to defeat PID reuse */
                        hi_proc_stat_t ps_verify;
                        int32_t vrc = read_proc_stat(proot, tracked[i].pid, &ps_verify);
                        if (vrc != HI_OK ||
                            ps_verify.starttime != tracked[i].starttime ||
                            hi_is_esys_pid(tracked[i].pid, proot) != 0) {
                            close((int)pfd);
                            tracked[i].retired = true;
                            continue;
                        }
                        tracked[i].pidfd = (int)pfd;
                        open_pidfds++;
                    } else if (errno == ESRCH) {
                        tracked[i].retired = true;
                        continue;
                    } else if (errno == EMFILE || errno == ENFILE || errno == ENOSYS) {
                        use_kill_fallback = true;
                    } else {
                        continue;
                    }
                } else {
                    use_kill_fallback = true;
                }
            }

            /* Find current state in snapshot (bound to exact starttime); retire if gone */
            char cur_state = 'Z';
            bool found = false;
            for (size_t j = 0; j < snap_cnt; ++j) {
                if (snapshot[j].pid == tracked[i].pid &&
                    snapshot[j].starttime == tracked[i].starttime) {
                    cur_state = snapshot[j].state;
                    found = true;
                    break;
                }
            }
            if (!found) {
                if (tracked[i].pidfd >= 0) {
                    close(tracked[i].pidfd);
                    tracked[i].pidfd = -1;
                    if (open_pidfds > 0) open_pidfds--;
                }
                tracked[i].retired = true;
                continue;
            }

            if (is_live_non_zombie(cur_state) && !is_stopped_state(cur_state)) {
                long src = -1;
                if (tracked[i].pidfd >= 0) {
                    src = syscall(SYS_pidfd_send_signal, tracked[i].pidfd, SIGSTOP, NULL, 0u);
                } else if (use_kill_fallback) {
                    src = verified_kill_proc(proot, tracked[i].pid, tracked[i].starttime, SIGSTOP);
                }
                if (src == 0) {
                    if (!tracked[i].stopped_sent) {
                        tracked[i].stopped_sent = true;
                        out_res->stopped_count++;
                    }
                    activity = true;
                } else if (errno == ESRCH) {
                    if (tracked[i].pidfd >= 0) {
                        close(tracked[i].pidfd);
                        tracked[i].pidfd = -1;
                        if (open_pidfds > 0) {
                            open_pidfds--;
                        }
                    }
                    tracked[i].retired = true;
                }
            } else if (is_stopped_state(cur_state) && !tracked[i].stopped_sent) {
                tracked[i].stopped_sent = true;
                out_res->stopped_count++;
            }
        }

        if (!activity) {
            quiescent_rounds++;
            if (quiescent_rounds >= 2u) {
                break;
            }
            sleep_us(250);
        } else {
            quiescent_rounds = 0;
            sleep_us(300);
        }
    }

    out_res->rounds_used = rounds_used;

    /* Phase 2: Batch SIGKILL all tracked members unless HI_KILL_STOP_ONLY */
    if ((flags & HI_KILL_STOP_ONLY) == 0) {
        for (size_t i = 0; i < tracked_cnt; ++i) {
            if (tracked[i].retired) {
                continue;
            }
            long krc;
            if (tracked[i].pidfd >= 0) {
                krc = syscall(SYS_pidfd_send_signal, tracked[i].pidfd, SIGKILL, NULL, 0u);
            } else {
                krc = verified_kill_proc(proot, tracked[i].pid, tracked[i].starttime, SIGKILL);
            }
            if (krc == 0 || errno == ESRCH) {
                if (!tracked[i].killed_sent) {
                    tracked[i].killed_sent = true;
                    out_res->killed_count++;
                }
            }
            if (krc < 0 && errno == ESRCH && tracked[i].pidfd >= 0) {
                close(tracked[i].pidfd);
                tracked[i].pidfd = -1;
                if (open_pidfds > 0) {
                    open_pidfds--;
                }
                tracked[i].retired = true;
            }
        }

        /* Bounded wait for kernel teardown (up to 50 ms) */
        uint32_t survivors = 0;
        for (int wait_i = 0; wait_i < 50; ++wait_i) {
            ssize_t snap_rc = scan_all_procs(proot, snapshot, HI_MAX_PIDS);
            if (snap_rc < 0) {
                uint32_t unretired = 0;
                for (size_t i = 0; i < tracked_cnt; ++i) {
                    if (!tracked[i].retired) {
                        unretired++;
                    }
                }
                out_res->survivor_count = unretired;
                ret_rc = HI_ERR_IO;
                goto cleanup;
            }
            size_t snap_cnt = (size_t)snap_rc;
            survivors = 0;
            for (size_t i = 0; i < tracked_cnt; ++i) {
                if (tracked[i].retired) {
                    continue;
                }
                for (size_t j = 0; j < snap_cnt; ++j) {
                    if (snapshot[j].pid == tracked[i].pid &&
                        snapshot[j].starttime == tracked[i].starttime &&
                        is_live_non_zombie(snapshot[j].state)) {
                        survivors++;
                        /* Re-issue SIGKILL on straggler */
                        if (tracked[i].pidfd >= 0) {
                            (void)syscall(SYS_pidfd_send_signal, tracked[i].pidfd, SIGKILL, NULL, 0u);
                        } else {
                            (void)verified_kill_proc(proot, tracked[i].pid, tracked[i].starttime, SIGKILL);
                        }
                        break;
                    }
                }
            }
            if (survivors == 0) {
                break;
            }
            sleep_us(1000);
        }
        out_res->survivor_count = survivors;
    }

cleanup:
    for (size_t i = 0; i < tracked_cnt; ++i) {
        if (tracked[i].pidfd >= 0) {
            close(tracked[i].pidfd);
        }
    }

    free(tracked);
    free(snapshot);
    free(esys_seen);
    free(seed_pgrps);
    return ret_rc;
}

/* -------------------------------------------------------------------------
 * 11. Cgroup v2 Native Control Helpers
 * ------------------------------------------------------------------------- */
static int32_t cgroup_write_control(const char *cgroup_dir, const char *ctrl_file,
                                    const char *payload) {
    if (cgroup_dir == NULL || ctrl_file == NULL || payload == NULL) {
        return HI_ERR_EINVAL;
    }
    char norm[HI_MAX_PATH];
    int32_t nrc = normalize_cgroup_path(cgroup_dir, norm);
    if (nrc != HI_OK) {
        return nrc;
    }
    static const char CG_PREFIX[] = "/sys/fs/cgroup/";
    if (strncmp(norm, CG_PREFIX, sizeof(CG_PREFIX) - 1u) != 0) {
        return HI_ERR_BOUNDARY;
    }
    int32_t prot = hi_cgroup_is_protected(norm);
    if (prot < 0) {
        return prot;
    }
    if (prot > 0) {
        return HI_ERR_ESYS_PROTECTED;
    }

    int32_t dir_fd = hi_open_nosymlink(-1, norm, O_RDONLY | O_DIRECTORY | O_NONBLOCK, 0);
    if (dir_fd < 0) {
        return dir_fd;
    }

    struct statfs sfs;
    if (fstatfs(dir_fd, &sfs) != 0 || (unsigned long)sfs.f_type != (unsigned long)CGROUP2_SUPER_MAGIC) {
        close(dir_fd);
        return HI_ERR_BOUNDARY;
    }

    int fd = openat(dir_fd, ctrl_file, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    int saved = errno;
    close(dir_fd);
    if (fd < 0) {
        return map_errno(saved);
    }

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return HI_ERR_CORRUPT;
    }

    size_t plen = strlen(payload);
    int32_t wrc = write_all_fd(fd, (const uint8_t *)payload, plen);
    close(fd);
    return wrc;
}

int32_t hi_cgroup_throttle(const char *cgroup_dir, uint64_t cpu_quota_us, uint64_t cpu_period_us) {
    if (cgroup_dir == NULL || cpu_period_us == 0) return HI_ERR_EINVAL;
    char payload[64];
    int n = (cpu_quota_us == 0)
        ? snprintf(payload, sizeof(payload), "max %llu\n", (unsigned long long)cpu_period_us)
        : snprintf(payload, sizeof(payload), "%llu %llu\n",
                   (unsigned long long)cpu_quota_us, (unsigned long long)cpu_period_us);
    if (n <= 0 || (size_t)n >= sizeof(payload)) return HI_ERR_EINVAL;
    return cgroup_write_control(cgroup_dir, "cpu.max", payload);
}

int32_t hi_cgroup_freeze(const char *cgroup_dir, int32_t freeze_flag) {
    if (cgroup_dir == NULL || (freeze_flag != 0 && freeze_flag != 1)) return HI_ERR_EINVAL;
    return cgroup_write_control(cgroup_dir, "cgroup.freeze", freeze_flag ? "1\n" : "0\n");
}

int32_t hi_cgroup_kill(const char *cgroup_dir) {
    return cgroup_write_control(cgroup_dir, "cgroup.kill", "1\n");
}

int32_t hi_cgroup_populated(const char *cgroup_dir, int32_t *out_populated) {
    if (cgroup_dir == NULL || out_populated == NULL) return HI_ERR_EINVAL;
    *out_populated = -1;
    char norm[HI_MAX_PATH];
    int32_t nrc = normalize_cgroup_path(cgroup_dir, norm);
    if (nrc != HI_OK) return nrc;
    static const char CG_PREFIX[] = "/sys/fs/cgroup/";
    if (strncmp(norm, CG_PREFIX, sizeof(CG_PREFIX) - 1u) != 0) return HI_ERR_BOUNDARY;
    int32_t dir_fd = hi_open_nosymlink(-1, norm, O_RDONLY | O_DIRECTORY | O_NONBLOCK, 0);
    if (dir_fd < 0) return dir_fd;
    struct statfs sfs;
    if (fstatfs(dir_fd, &sfs) != 0 || (unsigned long)sfs.f_type != (unsigned long)CGROUP2_SUPER_MAGIC) {
        close(dir_fd); return HI_ERR_BOUNDARY;
    }
    int fd = openat(dir_fd, "cgroup.events", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    int saved = errno;
    close(dir_fd);
    if (fd < 0) return map_errno(saved);
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return HI_ERR_CORRUPT; }
    char buf[1024];
    ssize_t n;
    do { n = read(fd, buf, sizeof(buf) - 1); } while (n < 0 && errno == EINTR);
    saved = errno;
    close(fd);
    if (n < 0) return map_errno(saved);
    buf[n] = '\0';
    for (const char *p = buf; *p != '\0';) {
        const char *eol = strchr(p, '\n');
        if (strncmp(p, "populated ", 10) == 0) {
            *out_populated = (strtol(p + 10, NULL, 10) != 0) ? 1 : 0;
            return HI_OK;
        }
        if (eol == NULL) break;
        p = eol + 1;
    }
    return HI_ERR_CORRUPT;
}

int32_t hi_cgroup_is_empty(const char *cgroup_dir) {
    int32_t populated = 1;
    int32_t rc = hi_cgroup_populated(cgroup_dir, &populated);
    if (rc != HI_OK) {
        return rc;
    }
    return (populated == 0) ? 1 : 0;
}
