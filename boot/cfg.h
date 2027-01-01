#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "bootinfo.h"

#define DVOS_CFG_MAX_ENTRIES   8U
#define DVOS_CFG_NAME_MAX      64U
#define DVOS_CFG_PATH_MAX      128U
#define DVOS_SHA512_DIGEST_LEN 64U
#define DVOS_SHA512_HEX_LEN    128U

typedef struct {
    char     name[DVOS_CFG_NAME_MAX];
    char     kernel[DVOS_CFG_PATH_MAX];
    char     cmdline[DVOS_CMDLINE_MAX];
    uint8_t  sha512[DVOS_SHA512_DIGEST_LEN];
    bool     has_sha512;
} DvosBootEntry;

typedef struct {
    uint32_t      timeout_sec;
    uint32_t      default_entry;
    uint32_t      log_level;
    uint32_t      gop_width;   /* 0 = auto (keep firmware mode) */
    uint32_t      gop_height;
    bool          require_sha512;
    bool          has_security_version;
    uint64_t      security_version;
    bool          used_fallback;
    uint32_t      entry_count;
    DvosBootEntry entries[DVOS_CFG_MAX_ENTRIES];
} DvosBootConfig;

void dvos_cfg_set_defaults(DvosBootConfig *cfg, bool mark_fallback);
bool dvos_cfg_parse(const char *data, size_t len, DvosBootConfig *cfg, const char **err_out);
