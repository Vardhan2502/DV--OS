#include "log.h"
#include "serial.h"

static EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *g_conout = NULL;
static int g_conout_enabled = 0;
static uint32_t g_log_level = DVOS_LOG_ERROR;

void boot_log_init(EFI_SYSTEM_TABLE *st) {
    (void)serial_init();
    if (st && st->ConOut && st->ConOut->OutputString) {
        g_conout = st->ConOut;
        g_conout_enabled = 1;
    } else {
        g_conout = NULL;
        g_conout_enabled = 0;
    }
}

void boot_log_set_level(uint32_t level) {
    g_log_level = level;
}

void boot_log_disable_conout(void) {
    g_conout_enabled = 0;
    g_conout = NULL;
}

static void fmt_hex64(uint64_t val, char buf[19]) {
    static const char hex[] = "0123456789ABCDEF";
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; i++) {
        buf[2 + i] = hex[(val >> (60 - i * 4)) & 0xFULL];
    }
    buf[18] = '\0';
}

static void fmt_dec(uint64_t val, char buf[21]) {
    if (val == 0) {
        buf[0] = '0';
        buf[1] = '\0';
        return;
    }
    char rev[20];
    int len = 0;
    while (val > 0) {
        rev[len++] = (char)('0' + (val % 10));
        val /= 10;
    }
    for (int i = 0; i < len; i++) {
        buf[i] = rev[len - 1 - i];
    }
    buf[len] = '\0';
}

void boot_log_msg(uint32_t level, const char *s) {
    if (!s || level > g_log_level) {
        return;
    }
    serial_puts(s);
}

void boot_log_hex64_lvl(uint32_t level, uint64_t val) {
    if (level > g_log_level) {
        return;
    }
    char buf[19];
    fmt_hex64(val, buf);
    serial_puts(buf);
}

void boot_log_dec_lvl(uint32_t level, uint64_t val) {
    if (level > g_log_level) {
        return;
    }
    char buf[21];
    fmt_dec(val, buf);
    serial_puts(buf);
}

void boot_log_puts(const char *s) {
    boot_log_msg(DVOS_LOG_INFO, s);
}

void boot_log_hex64(uint64_t val) {
    boot_log_hex64_lvl(DVOS_LOG_INFO, val);
}

void boot_log_dec(uint64_t val) {
    boot_log_dec_lvl(DVOS_LOG_INFO, val);
}

static void conout_flush(CHAR16 *buf, size_t *idx) {
    if (*idx == 0) {
        return;
    }
    buf[*idx] = 0;
    if (g_conout_enabled && g_conout && g_conout->OutputString) {
        (void)g_conout->OutputString(g_conout, buf);
    }
    *idx = 0;
}

void boot_con_clear(void) {
    if (g_conout_enabled && g_conout && g_conout->ClearScreen) {
        (void)g_conout->ClearScreen(g_conout);
    }
}

void boot_con_set_attr(UINTN attr) {
    if (g_conout_enabled && g_conout && g_conout->SetAttribute) {
        (void)g_conout->SetAttribute(g_conout, attr);
    }
}

void boot_con_puts(const char *s) {
    if (!s || !g_conout_enabled || !g_conout || !g_conout->OutputString) {
        return;
    }
    CHAR16 buf[128];
    size_t idx = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p == '\n') {
            if (idx + 2 >= 128) {
                conout_flush(buf, &idx);
            }
            buf[idx++] = '\r';
            buf[idx++] = '\n';
        } else {
            if (idx + 1 >= 128) {
                conout_flush(buf, &idx);
            }
            buf[idx++] = (CHAR16)(uint8_t)*p;
        }
    }
    conout_flush(buf, &idx);
}

void boot_con_dec(uint64_t val) {
    char buf[21];
    fmt_dec(val, buf);
    boot_con_puts(buf);
}

__attribute__((noreturn)) void boot_panic(const char *msg) {
    serial_puts("[BOOT][PANIC] ");
    if (msg) {
        serial_puts(msg);
    }
    serial_puts("\n");

    boot_con_set_attr(EFI_TEXT_ATTR(EFI_LIGHTRED, EFI_BLACK));
    boot_con_puts("[BOOT][PANIC] ");
    if (msg) {
        boot_con_puts(msg);
    }
    boot_con_puts("\n");
    __asm__ volatile("cli\n1:\nhlt\njmp 1b");
    __builtin_unreachable();
}
