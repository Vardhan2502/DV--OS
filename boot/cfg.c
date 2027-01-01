#include "cfg.h"

extern void *memset(void *dst, int c, size_t n);

static size_t cstr_len(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

static char to_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static bool streq_ci(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (to_lower(*a) != to_lower(*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool copy_str_exact(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (!dst || dst_cap == 0 || src_len >= dst_cap) {
        return false;
    }
    for (size_t i = 0; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        /* Reject ASCII control characters (prevents ANSI/escape injection into logs/ConOut). */
        if (c < 0x20U || c == 0x7FU) {
            return false;
        }
        dst[i] = src[i];
    }
    dst[src_len] = '\0';
    return true;
}

static bool is_safe_path_char(char c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '.' || c == '_' || c == '-' || c == '\\';
}

static bool copy_and_validate_kernel_path(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    if (!dst || dst_cap == 0 || src_len == 0 || src_len >= dst_cap) {
        return false;
    }
    for (size_t i = 0; i < src_len; i++) {
        char c = (src[i] == '/') ? '\\' : src[i];
        if (!is_safe_path_char(c)) {
            return false;
        }
        dst[i] = c;
    }
    dst[src_len] = '\0';

    /* Enforce prefix \EFI\DVOS\ (case-insensitive) with a non-empty filename. */
    static const char prefix[] = "\\EFI\\DVOS\\";
    const size_t plen = 10U;
    if (src_len <= plen) {
        return false;
    }
    for (size_t i = 0; i < plen; i++) {
        if (to_lower(dst[i]) != to_lower(prefix[i])) {
            return false;
        }
    }

    /* Reject trailing slash, trailing dot, consecutive slashes, "." and ".." segments. */
    if (dst[src_len - 1U] == '\\' || dst[src_len - 1U] == '.') {
        return false;
    }
    size_t seg_start = plen;
    for (size_t i = plen; i <= src_len; i++) {
        if (i == src_len || dst[i] == '\\') {
            size_t seg_len = i - seg_start;
            if (seg_len == 0) {
                return false;
            }
            if ((seg_len == 1U && dst[seg_start] == '.') ||
                (seg_len == 2U && dst[seg_start] == '.' && dst[seg_start + 1U] == '.')) {
                return false;
            }
            seg_start = i + 1U;
        }
    }
    return true;
}

static bool is_space(char c) {
    return c == ' ' || c == '\t' || c == '\r';
}

static bool parse_u32(const char *s, uint32_t *out) {
    if (!s || *s == '\0') {
        return false;
    }
    uint64_t val = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        val = val * 10ULL + (uint64_t)(*p - '0');
        if (val > UINT32_MAX) {
            return false;
        }
    }
    *out = (uint32_t)val;
    return true;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static bool parse_sha512_hex(const char *hex, uint8_t out_digest[DVOS_SHA512_DIGEST_LEN]) {
    if (!hex || !out_digest) {
        return false;
    }
    for (uint32_t i = 0; i < DVOS_SHA512_DIGEST_LEN; i++) {
        int hi = hex_nibble(hex[i * 2U]);
        int lo = hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out_digest[i] = (uint8_t)((hi << 4) | lo);
    }
    return hex[DVOS_SHA512_HEX_LEN] == '\0';
}

static bool parse_u64(const char *s, uint64_t *out) {
    if (!s || *s == '\0') {
        return false;
    }
    uint64_t val = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        uint64_t d = (uint64_t)(*p - '0');
        if (val > (UINT64_MAX - d) / 10ULL) {
            return false;
        }
        val = val * 10ULL + d;
    }
    *out = val;
    return true;
}

static bool parse_gop_value(const char *val, uint32_t *w_out, uint32_t *h_out) {
    if (streq_ci(val, "auto") || streq_ci(val, "default")) {
        *w_out = 0;
        *h_out = 0;
        return true;
    }
    char wbuf[16];
    size_t wi = 0;
    const char *p = val;
    while (*p != '\0' && *p != 'x' && *p != 'X') {
        if (wi + 1U >= sizeof(wbuf)) {
            return false;
        }
        wbuf[wi++] = *p++;
    }
    if (*p != 'x' && *p != 'X') {
        return false;
    }
    wbuf[wi] = '\0';
    p++;
    uint32_t w = 0, h = 0;
    if (!parse_u32(wbuf, &w) || !parse_u32(p, &h) || w == 0 || h == 0) {
        return false;
    }
    *w_out = w;
    *h_out = h;
    return true;
}

void dvos_cfg_set_defaults(DvosBootConfig *cfg, bool mark_fallback) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->timeout_sec = 0;
    cfg->default_entry = 0;
    cfg->log_level = DVOS_LOG_INFO;
    cfg->gop_width = 0;
    cfg->gop_height = 0;
    cfg->require_sha512 = false;
    cfg->has_security_version = false;
    cfg->security_version = 0;
    cfg->used_fallback = mark_fallback;
    cfg->entry_count = 1U;
    static const char def_name[] = "DV--OS (Default)";
    static const char def_kern[] = "\\EFI\\DVOS\\KERNEL.ELF";
    (void)copy_str_exact(cfg->entries[0].name, sizeof(cfg->entries[0].name), def_name, cstr_len(def_name));
    (void)copy_str_exact(cfg->entries[0].kernel, sizeof(cfg->entries[0].kernel), def_kern, cstr_len(def_kern));
    cfg->entries[0].cmdline[0] = '\0';
    cfg->entries[0].has_sha512 = false;
}

typedef enum {
    SEC_NONE = 0,
    SEC_BOOT = 1,
    SEC_ENTRY = 2,
} CfgSection;

/* Per-section seen-key bitmasks (Finding 2.3). */
#define BOOT_KEY_TIMEOUT        (1U << 0)
#define BOOT_KEY_DEFAULT        (1U << 1)
#define BOOT_KEY_LOG_LEVEL      (1U << 2)
#define BOOT_KEY_GOP            (1U << 3)
#define BOOT_KEY_REQUIRE_SHA512 (1U << 4)
#define BOOT_KEY_SEC_VERSION    (1U << 5)

#define ENTRY_KEY_NAME          (1U << 0)
#define ENTRY_KEY_KERNEL        (1U << 1)
#define ENTRY_KEY_CMDLINE       (1U << 2)
#define ENTRY_KEY_SHA512        (1U << 3)

static bool fail_cfg(DvosBootConfig *cfg, const char **err_out, const char *msg) {
    dvos_cfg_set_defaults(cfg, true);
    if (err_out) {
        *err_out = msg;
    }
    return false;
}

bool dvos_cfg_parse(const char *data, size_t len, DvosBootConfig *cfg, const char **err_out) {
    if (!cfg) {
        return false;
    }
    if (!data || len == 0) {
        return fail_cfg(cfg, err_out, "empty dvos.cfg");
    }

    /* Finding 2.2: reject embedded NUL bytes anywhere in config data. */
    for (size_t i = 0; i < len; i++) {
        if (data[i] == '\0') {
            return fail_cfg(cfg, err_out, "embedded NUL byte in dvos.cfg");
        }
    }

    memset(cfg, 0, sizeof(*cfg));
    cfg->timeout_sec = 3U;
    cfg->default_entry = 0;
    cfg->log_level = DVOS_LOG_INFO;
    cfg->gop_width = 0;
    cfg->gop_height = 0;
    cfg->require_sha512 = false;
    cfg->has_security_version = false;
    cfg->security_version = 0;
    cfg->used_fallback = false;
    cfg->entry_count = 0;

    CfgSection section = SEC_NONE;
    bool seen_boot_section = false;
    uint32_t boot_seen_keys = 0;
    uint32_t entry_seen_keys = 0;
    int cur_entry = -1;
    char line[512];
    size_t pos = 0;

    while (pos < len) {
        size_t lstart = pos;
        while (pos < len && data[pos] != '\n') {
            pos++;
        }
        size_t llen = pos - lstart;
        if (pos < len && data[pos] == '\n') {
            pos++;
        }
        if (llen >= sizeof(line)) {
            return fail_cfg(cfg, err_out, "dvos.cfg line too long");
        }
        for (size_t i = 0; i < llen; i++) {
            line[i] = data[lstart + i];
        }
        line[llen] = '\0';

        /* Trim leading/trailing whitespace */
        char *s = line;
        while (*s != '\0' && is_space(*s)) {
            s++;
        }
        size_t slen = cstr_len(s);
        while (slen > 0 && is_space(s[slen - 1U])) {
            s[--slen] = '\0';
        }
        if (slen == 0 || s[0] == '#' || s[0] == ';') {
            continue;
        }

        /* Section header */
        if (s[0] == '[') {
            if (s[slen - 1U] != ']') {
                return fail_cfg(cfg, err_out, "unterminated section header in dvos.cfg");
            }
            s[slen - 1U] = '\0';
            char *sec_name = s + 1;
            if (streq_ci(sec_name, "boot")) {
                if (seen_boot_section) {
                    return fail_cfg(cfg, err_out, "duplicate [boot] section in dvos.cfg");
                }
                seen_boot_section = true;
                section = SEC_BOOT;
            } else if (streq_ci(sec_name, "entry")) {
                if (cfg->entry_count >= DVOS_CFG_MAX_ENTRIES) {
                    return fail_cfg(cfg, err_out, "too many [entry] sections in dvos.cfg");
                }
                cur_entry = (int)cfg->entry_count++;
                entry_seen_keys = 0;
                section = SEC_ENTRY;
            } else {
                return fail_cfg(cfg, err_out, "unknown section in dvos.cfg");
            }
            continue;
        }

        if (section == SEC_NONE) {
            return fail_cfg(cfg, err_out, "key outside section in dvos.cfg");
        }

        char *eq = NULL;
        for (char *p = s; *p != '\0'; p++) {
            if (*p == '=') {
                eq = p;
                break;
            }
        }
        if (!eq) {
            return fail_cfg(cfg, err_out, "missing '=' in dvos.cfg");
        }
        *eq = '\0';
        char *key = s;
        char *val = eq + 1;

        size_t klen = cstr_len(key);
        while (klen > 0 && is_space(key[klen - 1U])) {
            key[--klen] = '\0';
        }
        while (*val != '\0' && is_space(*val)) {
            val++;
        }
        size_t vlen = cstr_len(val);
        while (vlen > 0 && is_space(val[vlen - 1U])) {
            val[--vlen] = '\0';
        }

        if (section == SEC_BOOT) {
            if (streq_ci(key, "timeout")) {
                if ((boot_seen_keys & BOOT_KEY_TIMEOUT) != 0) {
                    return fail_cfg(cfg, err_out, "duplicate timeout key in [boot]");
                }
                boot_seen_keys |= BOOT_KEY_TIMEOUT;
                uint32_t t = 0;
                if (!parse_u32(val, &t) || t > 60U) {
                    return fail_cfg(cfg, err_out, "invalid timeout in dvos.cfg");
                }
                cfg->timeout_sec = t;
            } else if (streq_ci(key, "default")) {
                if ((boot_seen_keys & BOOT_KEY_DEFAULT) != 0) {
                    return fail_cfg(cfg, err_out, "duplicate default key in [boot]");
                }
                boot_seen_keys |= BOOT_KEY_DEFAULT;
                uint32_t d = 0;
                if (!parse_u32(val, &d)) {
                    return fail_cfg(cfg, err_out, "invalid default index in dvos.cfg");
                }
                cfg->default_entry = d;
            } else if (streq_ci(key, "log_level")) {
                if ((boot_seen_keys & BOOT_KEY_LOG_LEVEL) != 0) {
                    return fail_cfg(cfg, err_out, "duplicate log_level key in [boot]");
                }
                boot_seen_keys |= BOOT_KEY_LOG_LEVEL;
                if (streq_ci(val, "error")) {
                    cfg->log_level = DVOS_LOG_ERROR;
                } else if (streq_ci(val, "warn")) {
                    cfg->log_level = DVOS_LOG_WARN;
                } else if (streq_ci(val, "info")) {
                    cfg->log_level = DVOS_LOG_INFO;
                } else if (streq_ci(val, "debug")) {
                    cfg->log_level = DVOS_LOG_DEBUG;
                } else {
                    return fail_cfg(cfg, err_out, "invalid log_level in dvos.cfg");
                }
            } else if (streq_ci(key, "gop")) {
                if ((boot_seen_keys & BOOT_KEY_GOP) != 0) {
                    return fail_cfg(cfg, err_out, "duplicate gop key in [boot]");
                }
                boot_seen_keys |= BOOT_KEY_GOP;
                if (!parse_gop_value(val, &cfg->gop_width, &cfg->gop_height)) {
                    return fail_cfg(cfg, err_out, "invalid gop mode in dvos.cfg");
                }
            } else if (streq_ci(key, "require_sha512")) {
                if ((boot_seen_keys & BOOT_KEY_REQUIRE_SHA512) != 0) {
                    return fail_cfg(cfg, err_out, "duplicate require_sha512 key in [boot]");
                }
                boot_seen_keys |= BOOT_KEY_REQUIRE_SHA512;
                uint32_t r = 0;
                if (!parse_u32(val, &r) || r > 1U) {
                    return fail_cfg(cfg, err_out, "invalid require_sha512 in dvos.cfg");
                }
                cfg->require_sha512 = (r != 0);
            } else if (streq_ci(key, "security_version")) {
                if ((boot_seen_keys & BOOT_KEY_SEC_VERSION) != 0) {
                    return fail_cfg(cfg, err_out, "duplicate security_version key in [boot]");
                }
                boot_seen_keys |= BOOT_KEY_SEC_VERSION;
                uint64_t sv = 0;
                if (!parse_u64(val, &sv)) {
                    return fail_cfg(cfg, err_out, "invalid security_version in dvos.cfg");
                }
                cfg->security_version = sv;
                cfg->has_security_version = true;
            } else {
                return fail_cfg(cfg, err_out, "unknown key in [boot] section");
            }
        } else if (section == SEC_ENTRY && cur_entry >= 0) {
            DvosBootEntry *ent = &cfg->entries[cur_entry];
            if (streq_ci(key, "name")) {
                if ((entry_seen_keys & ENTRY_KEY_NAME) != 0) {
                    return fail_cfg(cfg, err_out, "duplicate name key in [entry]");
                }
                entry_seen_keys |= ENTRY_KEY_NAME;
                if (!copy_str_exact(ent->name, sizeof(ent->name), val, vlen)) {
                    return fail_cfg(cfg, err_out, "entry name too long in dvos.cfg");
                }
            } else if (streq_ci(key, "kernel")) {
                if ((entry_seen_keys & ENTRY_KEY_KERNEL) != 0) {
                    return fail_cfg(cfg, err_out, "duplicate kernel key in [entry]");
                }
                entry_seen_keys |= ENTRY_KEY_KERNEL;
                if (!copy_and_validate_kernel_path(ent->kernel, sizeof(ent->kernel), val, vlen)) {
                    return fail_cfg(cfg, err_out, "invalid or unsafe kernel path in dvos.cfg");
                }
            } else if (streq_ci(key, "cmdline")) {
                if ((entry_seen_keys & ENTRY_KEY_CMDLINE) != 0) {
                    return fail_cfg(cfg, err_out, "duplicate cmdline key in [entry]");
                }
                entry_seen_keys |= ENTRY_KEY_CMDLINE;
                if (!copy_str_exact(ent->cmdline, sizeof(ent->cmdline), val, vlen)) {
                    return fail_cfg(cfg, err_out, "entry cmdline too long in dvos.cfg");
                }
            } else if (streq_ci(key, "sha512")) {
                if ((entry_seen_keys & ENTRY_KEY_SHA512) != 0) {
                    return fail_cfg(cfg, err_out, "duplicate sha512 key in [entry]");
                }
                entry_seen_keys |= ENTRY_KEY_SHA512;
                if (!parse_sha512_hex(val, ent->sha512)) {
                    return fail_cfg(cfg, err_out, "invalid sha512 hex digest in dvos.cfg");
                }
                ent->has_sha512 = true;
            } else {
                return fail_cfg(cfg, err_out, "unknown key in [entry] section");
            }
        }
    }

    if (cfg->entry_count == 0) {
        return fail_cfg(cfg, err_out, "no [entry] sections found in dvos.cfg");
    }
    for (uint32_t i = 0; i < cfg->entry_count; i++) {
        if (cfg->entries[i].kernel[0] == '\0') {
            return fail_cfg(cfg, err_out, "[entry] missing kernel path in dvos.cfg");
        }
        if (cfg->entries[i].name[0] == '\0') {
            if (!copy_str_exact(cfg->entries[i].name, sizeof(cfg->entries[i].name),
                                cfg->entries[i].kernel, cstr_len(cfg->entries[i].kernel))) {
                return fail_cfg(cfg, err_out, "default entry name too long in dvos.cfg");
            }
        }
    }
    if (cfg->default_entry >= cfg->entry_count) {
        cfg->default_entry = 0;
    }
    if (err_out) {
        *err_out = NULL;
    }
    return true;
}
