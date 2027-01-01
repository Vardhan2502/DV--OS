#pragma once
#include <stdint.h>
#include <stddef.h>

#define DVOS_BOOTINFO_MAGIC   0x44564F53424F4F54ULL /* "DVOSBOOT" */
#define DVOS_BOOTINFO_VERSION 2U
#define DVOS_CMDLINE_MAX      256U

typedef enum {
    DVOS_LOG_ERROR = 0,
    DVOS_LOG_WARN  = 1,
    DVOS_LOG_INFO  = 2,
    DVOS_LOG_DEBUG = 3,
} DvosLogLevel;

#define DVOS_CFG_FLAG_CFG_LOADED      (1U << 0)
#define DVOS_CFG_FLAG_CFG_FALLBACK    (1U << 1)
#define DVOS_CFG_FLAG_HASH_VERIFIED   (1U << 2)
#define DVOS_CFG_FLAG_HASH_SKIPPED    (1U << 3)
#define DVOS_CFG_FLAG_GOP_PREFERRED   (1U << 4)
#define DVOS_CFG_FLAG_GOP_FALLBACK    (1U << 5)

typedef enum {
    DVOS_PIXEL_RGBX     = 0,
    DVOS_PIXEL_BGRX     = 1,
    DVOS_PIXEL_BITMASK  = 2,
    DVOS_PIXEL_BLT_ONLY = 3,
} DvosPixelFormat;

/*
 * Cross-ABI handoff contract between BOOTX64.EFI (MS x64) and KERNEL.ELF (SysV AMD64).
 * Uses strictly fixed-width integer fields (no pointers) for identical layout on both targets.
 */
typedef struct {
    uint64_t magic;                    /* 0x000: DVOS_BOOTINFO_MAGIC */
    uint32_t version;                  /* 0x008: DVOS_BOOTINFO_VERSION */
    uint32_t struct_size;              /* 0x00C: sizeof(BootInfo) */

    /* GOP Framebuffer */
    uint64_t fb_phys_base;             /* 0x010 */
    uint64_t fb_virt_base;             /* 0x018: inside dedicated MMIO region */
    uint64_t fb_size;                  /* 0x020: page-rounded bytes (pps * height * 4) */
    uint32_t fb_width;                 /* 0x028 */
    uint32_t fb_height;                /* 0x02C */
    uint32_t fb_pixels_per_line;       /* 0x030: stride in pixels */
    uint32_t fb_pixel_format;          /* 0x034: DvosPixelFormat */
    uint32_t fb_red_mask;              /* 0x038: valid if BITMASK */
    uint32_t fb_green_mask;            /* 0x03C */
    uint32_t fb_blue_mask;             /* 0x040 */
    uint32_t fb_reserved_mask;         /* 0x044 */

    /* UEFI Memory Map (memmap_virt = hhdm_base + memmap_phys) */
    uint64_t memmap_virt;              /* 0x048: HHDM virtual pointer */
    uint64_t memmap_phys;              /* 0x050: EfiLoaderData phys base */
    uint64_t memmap_size;              /* 0x058: actual bytes populated */
    uint64_t memmap_desc_size;         /* 0x060: descriptor stride (never sizeof!) */
    uint32_t memmap_desc_ver;          /* 0x068 */
    uint32_t reserved0;                /* 0x06C: explicit 0 */

    /* Virtual Memory Anchors */
    uint64_t hhdm_base;                /* 0x070 */
    uint64_t hhdm_max_phys;            /* 0x078: exclusive upper bound of mapped RAM */
    uint64_t mmio_base;                /* 0x080 */
    uint64_t stack_region_base;        /* 0x088 */

    /* Bootloader EfiLoaderData Ranges (Phase 4 PMM MUST protect) */
    uint64_t kernel_phys_base;         /* 0x090 */
    uint64_t kernel_size;              /* 0x098: contiguous PT_LOAD span bytes */
    uint64_t kernel_virt_base;         /* 0x0A0 */
    uint64_t boot_stack_phys_pages[4]; /* 0x0A8: 4 independent 4 KiB pages */
    uint64_t boot_stack_slot_virt;     /* 0x0C8: lower guard at +0, usable +4K..+20K */
    uint64_t boot_stack_top_virt;      /* 0x0D0: initial RSP (slot + 20 KiB) */
    uint64_t init_pml4_phys;           /* 0x0D8 */
    uint64_t pt_pool_phys_base;        /* 0x0E0 */
    uint64_t pt_pool_size;             /* 0x0E8: total allocated pool bytes */
    uint64_t pt_pool_used;             /* 0x0F0: bytes consumed */
    uint64_t boot_info_phys;           /* 0x0F8 */
    uint64_t boot_info_size;           /* 0x100: page-rounded allocation bytes */

    /* Optional Firmware Metadata */
    uint64_t acpi_rsdp_phys;           /* 0x108: 0 if absent */
    uint32_t acpi_revision;            /* 0x110: 0=absent, 1=ACPI 1.0, 2=ACPI 2.0+ */
    uint32_t flags;                    /* 0x114: reserved (0) */

    /* Phase 1.5 Bootloader Metadata (v2) */
    uint64_t smbios_phys;              /* 0x118: 0 if absent */
    uint32_t smbios_version;           /* 0x120: 0=absent, 2=SMBIOS 2.x, 3=SMBIOS 3.0 */
    uint32_t log_level;                /* 0x124: DvosLogLevel */
    uint32_t config_flags;             /* 0x128: DVOS_CFG_FLAG_* */
    uint32_t cmdline_len;              /* 0x12C: length excluding trailing NUL */
    char     cmdline[DVOS_CMDLINE_MAX];/* 0x130: NUL-terminated kernel cmdline */
} BootInfo;

_Static_assert(sizeof(BootInfo) == 0x230, "BootInfo v2 ABI size mismatch (expected 560 bytes)");
_Static_assert(offsetof(BootInfo, magic) == 0x000, "BootInfo.magic offset mismatch");
_Static_assert(offsetof(BootInfo, fb_phys_base) == 0x010, "BootInfo.fb_phys_base offset mismatch");
_Static_assert(offsetof(BootInfo, fb_reserved_mask) == 0x044, "BootInfo.fb_reserved_mask offset mismatch");
_Static_assert(offsetof(BootInfo, memmap_virt) == 0x048, "BootInfo.memmap_virt offset mismatch");
_Static_assert(offsetof(BootInfo, reserved0) == 0x06C, "BootInfo.reserved0 offset mismatch");
_Static_assert(offsetof(BootInfo, hhdm_base) == 0x070, "BootInfo.hhdm_base offset mismatch");
_Static_assert(offsetof(BootInfo, stack_region_base) == 0x088, "BootInfo.stack_region_base offset mismatch");
_Static_assert(offsetof(BootInfo, kernel_phys_base) == 0x090, "BootInfo.kernel_phys_base offset mismatch");
_Static_assert(offsetof(BootInfo, boot_stack_phys_pages) == 0x0A8, "BootInfo.boot_stack_phys_pages offset mismatch");
_Static_assert(offsetof(BootInfo, boot_stack_slot_virt) == 0x0C8, "BootInfo.boot_stack_slot_virt offset mismatch");
_Static_assert(offsetof(BootInfo, init_pml4_phys) == 0x0D8, "BootInfo.init_pml4_phys offset mismatch");
_Static_assert(offsetof(BootInfo, boot_info_phys) == 0x0F8, "BootInfo.boot_info_phys offset mismatch");
_Static_assert(offsetof(BootInfo, acpi_rsdp_phys) == 0x108, "BootInfo.acpi_rsdp_phys offset mismatch");
_Static_assert(offsetof(BootInfo, flags) == 0x114, "BootInfo.flags offset mismatch");
_Static_assert(offsetof(BootInfo, smbios_phys) == 0x118, "BootInfo.smbios_phys offset mismatch");
_Static_assert(offsetof(BootInfo, smbios_version) == 0x120, "BootInfo.smbios_version offset mismatch");
_Static_assert(offsetof(BootInfo, log_level) == 0x124, "BootInfo.log_level offset mismatch");
_Static_assert(offsetof(BootInfo, config_flags) == 0x128, "BootInfo.config_flags offset mismatch");
_Static_assert(offsetof(BootInfo, cmdline_len) == 0x12C, "BootInfo.cmdline_len offset mismatch");
_Static_assert(offsetof(BootInfo, cmdline) == 0x130, "BootInfo.cmdline offset mismatch");
