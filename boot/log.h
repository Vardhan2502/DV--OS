#pragma once
#include <stdint.h>
#include "uefi.h"
#include "bootinfo.h"

void boot_log_init(EFI_SYSTEM_TABLE *st);
void boot_log_set_level(uint32_t level);
void boot_log_disable_conout(void);

/* Verbose structured logs -> COM1 serial ONLY (zero ConOut interleaving). */
void boot_log_msg(uint32_t level, const char *s);
void boot_log_hex64_lvl(uint32_t level, uint64_t val);
void boot_log_dec_lvl(uint32_t level, uint64_t val);

/* Backwards-compatible COM1 INFO helpers */
void boot_log_puts(const char *s);
void boot_log_hex64(uint64_t val);
void boot_log_dec(uint64_t val);

/* ConOut-only helpers for interactive boot menu & recovery screen */
void boot_con_clear(void);
void boot_con_set_attr(UINTN attr);
void boot_con_puts(const char *s);
void boot_con_dec(uint64_t val);

__attribute__((noreturn)) void boot_panic(const char *msg);
