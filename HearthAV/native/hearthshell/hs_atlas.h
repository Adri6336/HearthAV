/* SPDX-License-Identifier: GPL-2.0-only
 *
 * HearthShell v2 ("HearthRoom") — Zero-Copy mmap Binary Knowledge Atlas ABI.
 *
 * Strictly zero-malloc C11 (-std=c11 -Wall -Wextra -Werror), bounds-verified on
 * open, shared read-only across confined workers (MAP_SHARED | PROT_READ).
 */

#ifndef HS_ATLAS_H
#define HS_ATLAS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define HS_ATLAS_MAGIC_0 'H'
#define HS_ATLAS_MAGIC_1 'S'
#define HS_ATLAS_MAGIC_2 'A'
#define HS_ATLAS_MAGIC_3 'T'
#define HS_ATLAS_VERSION 1U
#define HS_ATLAS_MAX_FILE_BYTES (32U * 1024U * 1024U)
#define HS_ATLAS_EMPTY_SLOT 0xFFFFFFFFU

/* Command semantic role bitmask */
#define HS_ROLE_READONLY       (1U << 0)
#define HS_ROLE_WRITES_FS      (1U << 1)
#define HS_ROLE_DESTRUCTIVE    (1U << 2)
#define HS_ROLE_NET_FETCH      (1U << 3)
#define HS_ROLE_NET_SEND       (1U << 4)
#define HS_ROLE_NET_LISTEN     (1U << 5)
#define HS_ROLE_PRIVILEGE      (1U << 6)
#define HS_ROLE_EXEC_DELEGATE  (1U << 7)
#define HS_ROLE_EMBEDDED_DSL   (1U << 8)
#define HS_ROLE_PACKAGE_MGR    (1U << 9)
#define HS_ROLE_PERSISTENCE    (1U << 10)
#define HS_ROLE_CREDENTIAL     (1U << 11)
#define HS_ROLE_KERNEL_OP      (1U << 12)
#define HS_ROLE_CONTAINER_OP   (1U << 13)
#define HS_ROLE_CRYPTO_OP      (1U << 14)
#define HS_ROLE_ARCHIVE_OP     (1U << 15)
#define HS_ROLE_BUILD_TOOL     (1U << 16)
#define HS_ROLE_SYSTEM_ADMIN   (1U << 17)
#define HS_ROLE_TEXT_FILTER    (1U << 18)
#define HS_ROLE_VCS_OP         (1U << 19)

/* Flag semantic role bitmask */
#define HS_FROLE_TAKES_VALUE      (1U << 0)
#define HS_FROLE_IS_SUBCOMMAND    (1U << 1)
#define HS_FROLE_DESTRUCTIVE      (1U << 2)
#define HS_FROLE_SECURITY_WEAKEN  (1U << 3)
#define HS_FROLE_PRIVILEGE        (1U << 4)
#define HS_FROLE_EXEC_DELEGATE    (1U << 5)
#define HS_FROLE_URL_ARG          (1U << 6)
#define HS_FROLE_PATH_WRITE       (1U << 7)
#define HS_FROLE_PATH_READ        (1U << 8)
#define HS_FROLE_IN_PLACE         (1U << 9)
#define HS_FROLE_DRY_RUN          (1U << 10)
#define HS_FROLE_FORCE            (1U << 11)
#define HS_FROLE_SILENT           (1U << 12)
#define HS_FROLE_RECURSIVE        (1U << 13)
#define HS_FROLE_NET_UPLOAD       (1U << 14)
#define HS_FROLE_NET_DOWNLOAD     (1U << 15)
#define HS_FROLE_COMPRESS         (1U << 16)
#define HS_FROLE_DECOMPRESS       (1U << 17)
#define HS_FROLE_EXTRACT          (1U << 18)
#define HS_FROLE_CREATE           (1U << 19)

/* Embedded mini-language kinds */
#define HS_DSL_NONE      0U
#define HS_DSL_SED       1U
#define HS_DSL_AWK       2U
#define HS_DSL_JQ        3U
#define HS_DSL_FIND      4U
#define HS_DSL_CHMOD     5U
#define HS_DSL_CRON      6U
#define HS_DSL_FIREWALL  7U
#define HS_DSL_OPENSSL   8U
#define HS_DSL_TRANSFER  9U
#define HS_DSL_INTERP    10U

struct hs_atlas_header {
    uint8_t  magic[4];
    uint16_t version;
    uint16_t header_size;
    uint32_t total_bytes;
    uint32_t cmd_count;
    uint32_t flag_count;
    uint32_t cap_count;
    uint32_t str_pool_bytes;
    uint32_t cmd_hash_buckets;
    uint32_t cap_hash_buckets;
    uint32_t cmd_table_off;
    uint32_t flag_table_off;
    uint32_t cap_table_off;
    uint32_t cmd_hash_off;
    uint32_t cap_hash_off;
    uint32_t str_pool_off;
    uint32_t checksum_crc32;
};

struct hs_atlas_cmd_rec {
    uint32_t name_off;
    uint32_t summary_off;
    uint32_t category_off;
    uint32_t verb_off;
    uint32_t role_mask;
    uint32_t flag_start;
    uint16_t flag_count;
    uint8_t  base_impact;
    uint8_t  dsl_kind;
    uint32_t reserved;
};

struct hs_atlas_flag_rec {
    uint32_t token_off;
    uint32_t desc_off;
    uint32_t role_mask;
    uint8_t  impact_delta;
    uint8_t  arity;
    uint16_t reserved1;
    uint32_t value_slot_off;
    uint32_t reserved2;
};

struct hs_atlas_cap_rec {
    uint32_t symbol_off;
    uint32_t domain_off;
    uint32_t desc_off;
    uint32_t mitre_off;
    uint8_t  risk_level;
    uint8_t  kind;
    uint16_t reserved;
    uint32_t flags;
};

_Static_assert(sizeof(struct hs_atlas_header) == 64U, "hs_atlas_header wire ABI must be 64 bytes");
_Static_assert(sizeof(struct hs_atlas_cmd_rec) == 32U, "hs_atlas_cmd_rec wire ABI must be 32 bytes");
_Static_assert(sizeof(struct hs_atlas_flag_rec) == 24U, "hs_atlas_flag_rec wire ABI must be 24 bytes");
_Static_assert(sizeof(struct hs_atlas_cap_rec) == 24U, "hs_atlas_cap_rec wire ABI must be 24 bytes");

typedef struct hs_atlas {
    const uint8_t *base;
    size_t         mapped_len;
    uint32_t       cmd_count;
    uint32_t       flag_count;
    uint32_t       cap_count;
    uint32_t       str_pool_bytes;
    uint32_t       cmd_hash_buckets;
    uint32_t       cap_hash_buckets;
    const struct hs_atlas_cmd_rec  *cmds;
    const struct hs_atlas_flag_rec *flags;
    const struct hs_atlas_cap_rec  *caps;
    const uint32_t *cmd_hash;
    const uint32_t *cap_hash;
    const char     *str_pool;
    int             owns_mmap;
} hs_atlas_t;

typedef struct hs_atlas_cmd_view {
    const char *name;
    const char *summary;
    const char *category;
    const char *verb;
    uint32_t    role_mask;
    uint32_t    flag_start;
    uint16_t    flag_count;
    uint8_t     base_impact;
    uint8_t     dsl_kind;
} hs_atlas_cmd_view_t;

typedef struct hs_atlas_flag_view {
    const char *token;
    const char *desc;
    const char *value_slot;
    uint32_t    role_mask;
    uint8_t     impact_delta;
    uint8_t     arity;
    uint16_t    reserved;
} hs_atlas_flag_view_t;

typedef struct hs_atlas_cap_view {
    const char *symbol;
    const char *domain;
    const char *desc;
    const char *mitre;
    uint8_t     risk_level;
    uint8_t     kind;
    uint16_t    reserved;
    uint32_t    flags;
} hs_atlas_cap_view_t;

uint32_t hs_atlas_crc32(const uint8_t *data, size_t len);
uint32_t hs_atlas_fnv1a(const char *s);

int  hs_atlas_open_file(const char *path, hs_atlas_t *out);
int  hs_atlas_open_memory(const uint8_t *buf, size_t len, hs_atlas_t *out);
void hs_atlas_close(hs_atlas_t *atlas);

int hs_atlas_lookup_cmd(const hs_atlas_t *atlas, const char *name, hs_atlas_cmd_view_t *out);
int hs_atlas_lookup_flag(
    const hs_atlas_t *atlas,
    uint32_t flag_start,
    uint16_t flag_count,
    const char *token,
    hs_atlas_flag_view_t *out
);
int hs_atlas_get_flag_at(
    const hs_atlas_t *atlas,
    uint32_t flag_index,
    hs_atlas_flag_view_t *out
);
int hs_atlas_lookup_cap(const hs_atlas_t *atlas, const char *symbol, hs_atlas_cap_view_t *out);

#ifdef __cplusplus
}
#endif

#endif /* HS_ATLAS_H */
