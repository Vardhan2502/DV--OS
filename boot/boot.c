#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "uefi.h"
#include "log.h"
#include "elf.h"
#include "paging.h"
#include "bootinfo.h"
#include "memmap.h"
#include "serial.h"
#include "monocypher.h"
#include "optional/monocypher-ed25519.h"
#include "trusted_key.h"
#include "tpm_rollback.h"
#include "cfg.h"
#include "gop.h"
#include "menu.h"

extern void *memset(void *dst, int c, size_t n);
extern int memcmp(const void *a, const void *b, size_t n);
extern void dvos_enable_nx_and_wp(void);
extern __attribute__((noreturn)) void dvos_jump_to_kernel(uint64_t pml4_phys,
                                                           uint64_t stack_top_virt,
                                                           uint64_t entry_virt,
                                                           uint64_t boot_info_virt);

#define DVOS_PT_POOL_PAGES       256ULL                      /* 1 MiB */
#define DVOS_EBS_MAX_ATTEMPTS    16U
#define DVOS_MAX_FILE_INFO_BYTES 4096U
#define DVOS_MAX_CFG_BYTES       (64ULL * 1024ULL)           /* 64 KiB */
#define DVOS_MAX_SIG_BYTES       64ULL                       /* Raw Ed25519 signature */
#define DVOS_MAX_KERNEL_BYTES    (64ULL * 1024ULL * 1024ULL) /* 64 MiB */

#ifndef DVOS_TPM_ROLLBACK
#define DVOS_TPM_ROLLBACK 0
#endif

/* Static BSS storage keeps efi_main stack frame well below the 4 KiB __chkstk threshold. */
static DvosBootConfig g_boot_cfg;

static bool align_up_4k(uint64_t val, uint64_t *out) {
    if (!out || val > UINT64_MAX - (PAGE_SIZE_4K - 1ULL)) {
        return false;
    }
    *out = (val + (PAGE_SIZE_4K - 1ULL)) & ~(PAGE_SIZE_4K - 1ULL);
    return true;
}

static size_t cstr_len(const char *s) {
    size_t n = 0;
    while (s && s[n] != '\0') {
        n++;
    }
    return n;
}

static void ascii_to_char16(const char *src, CHAR16 *dst, size_t dst_cap) {
    if (dst_cap == 0) {
        return;
    }
    size_t i = 0;
    while (src[i] != '\0' && i + 1U < dst_cap) {
        dst[i] = (CHAR16)(uint8_t)src[i];
        i++;
    }
    dst[i] = 0;
}

__attribute__((noreturn)) static void halt_forever(void) {
    for (;;) {
        __asm__ volatile("cli\nhlt");
    }
}

__attribute__((noreturn)) static void serial_panic(const char *msg) {
    serial_puts("[BOOT][PANIC] ");
    if (msg) {
        serial_puts(msg);
    }
    serial_puts("\n");
    halt_forever();
}

static bool guid_equal(const EFI_GUID *a, const EFI_GUID *b) {
    return memcmp(a, b, sizeof(EFI_GUID)) == 0;
}

static bool read_esp_file(EFI_BOOT_SERVICES *bs,
                          EFI_FILE_PROTOCOL *root,
                          const CHAR16 *path,
                          uint64_t max_bytes,
                          void **out_buf,
                          uint64_t *out_size,
                          const char **out_err) {
    if (!bs || !root || !path || max_bytes == 0 || !out_buf || !out_size) {
        if (out_err) *out_err = "Invalid arguments to read_esp_file";
        return false;
    }
    *out_buf = NULL;
    *out_size = 0;

    EFI_FILE_PROTOCOL *file = NULL;
    EFI_STATUS status = root->Open(root, &file, path, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(status) || !file || !file->GetInfo || !file->Read || !file->Close) {
        if (out_err) *out_err = "Failed to open file on ESP";
        return false;
    }

    UINTN info_size = 0;
    status = file->GetInfo(file, &EFI_FILE_INFO_ID, &info_size, NULL);
    if (status != EFI_BUFFER_TOO_SMALL ||
        info_size < sizeof(EFI_FILE_INFO) ||
        info_size > DVOS_MAX_FILE_INFO_BYTES) {
        (void)file->Close(file);
        if (out_err) *out_err = "Failed to query valid EFI_FILE_INFO size";
        return false;
    }

    void *info_buf = NULL;
    status = bs->AllocatePool(EfiLoaderData, info_size, &info_buf);
    if (EFI_ERROR(status) || !info_buf) {
        (void)file->Close(file);
        if (out_err) *out_err = "Failed to allocate EFI_FILE_INFO buffer";
        return false;
    }

    status = file->GetInfo(file, &EFI_FILE_INFO_ID, &info_size, info_buf);
    if (EFI_ERROR(status)) {
        (void)bs->FreePool(info_buf);
        (void)file->Close(file);
        if (out_err) *out_err = "Failed to read EFI_FILE_INFO";
        return false;
    }

    uint64_t file_size = ((EFI_FILE_INFO *)info_buf)->FileSize;
    (void)bs->FreePool(info_buf);

    if (file_size == 0 || file_size > max_bytes) {
        (void)file->Close(file);
        if (out_err) *out_err = "Invalid or oversized file on ESP";
        return false;
    }

    void *buf = NULL;
    status = bs->AllocatePool(EfiLoaderData, (UINTN)file_size, &buf);
    if (EFI_ERROR(status) || !buf) {
        (void)file->Close(file);
        if (out_err) *out_err = "Failed to allocate file read buffer";
        return false;
    }

    uint64_t total_read = 0;
    while (total_read < file_size) {
        UINTN chunk = (UINTN)(file_size - total_read);
        status = file->Read(file, &chunk, (uint8_t *)buf + total_read);
        if (EFI_ERROR(status) || chunk == 0 || chunk > file_size - total_read) {
            crypto_wipe(buf, (size_t)file_size);
            (void)bs->FreePool(buf);
            (void)file->Close(file);
            if (out_err) *out_err = "Short/failed read from ESP";
            return false;
        }
        total_read += chunk;
    }

    if (total_read != file_size) {
        crypto_wipe(buf, (size_t)file_size);
        (void)bs->FreePool(buf);
        (void)file->Close(file);
        if (out_err) *out_err = "Incomplete read from ESP";
        return false;
    }

    (void)file->Close(file);
    *out_buf = buf;
    *out_size = file_size;
    return true;
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image_handle, EFI_SYSTEM_TABLE *system_table) {
    if (!system_table || !system_table->BootServices) {
        halt_forever();
    }

    EFI_BOOT_SERVICES *bs = system_table->BootServices;

    /* Keep 60s UEFI watchdog armed during untrusted config/signature/kernel loading. */
    if (bs->SetWatchdogTimer) {
        (void)bs->SetWatchdogTimer(60, 0, 0, NULL);
    }

    boot_log_init(system_table);

    if (!bs->HandleProtocol || !bs->LocateProtocol || !bs->AllocatePages ||
        !bs->FreePages || !bs->AllocatePool || !bs->FreePool ||
        !bs->GetMemoryMap || !bs->ExitBootServices) {
        boot_panic("Required UEFI Boot Services function pointer is NULL");
    }

    /* 1. Acquire LoadedImageProtocol & ESP root volume */
    EFI_LOADED_IMAGE_PROTOCOL *loaded_image = NULL;
    EFI_STATUS status = bs->HandleProtocol(image_handle,
                                           &EFI_LOADED_IMAGE_PROTOCOL_GUID,
                                           (void **)&loaded_image);
    if (EFI_ERROR(status) || !loaded_image || !loaded_image->DeviceHandle) {
        dvos_recovery_screen(system_table, bs, "Failed to acquire LoadedImageProtocol");
    }

    uint64_t image_base = (uint64_t)(uintptr_t)loaded_image->ImageBase;
    uint64_t image_size = loaded_image->ImageSize;

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *sfs = NULL;
    status = bs->HandleProtocol(loaded_image->DeviceHandle,
                                &EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
                                (void **)&sfs);
    if (EFI_ERROR(status) || !sfs || !sfs->OpenVolume) {
        dvos_recovery_screen(system_table, bs, "Failed to acquire SimpleFileSystemProtocol");
    }

    EFI_FILE_PROTOCOL *root = NULL;
    status = sfs->OpenVolume(sfs, &root);
    if (EFI_ERROR(status) || !root || !root->Open || !root->Close) {
        dvos_recovery_screen(system_table, bs, "Failed to open ESP root volume");
    }

    /* 2. Fail closed unless the built-in Ed25519 public key is non-zero. */
    static const uint8_t zero_key[32] = {0};
    if (crypto_verify32(DVOS_TRUSTED_PUBKEY, zero_key) == 0) {
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, "No trusted Ed25519 public key configured");
    }

    /* 3. Read dvos.cfg and 64-byte dvos.cfg.sig; verify signature BEFORE parsing. */
    static const CHAR16 cfg_path[] = u"\\EFI\\DVOS\\dvos.cfg";
    static const CHAR16 sig_path[] = u"\\EFI\\DVOS\\dvos.cfg.sig";
    void *cfg_buf = NULL;
    uint64_t cfg_size = 0;
    const char *cfg_io_err = NULL;

    if (!read_esp_file(bs, root, cfg_path, DVOS_MAX_CFG_BYTES, &cfg_buf, &cfg_size, &cfg_io_err)) {
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, "Valid dvos.cfg is required");
    }

    void *sig_buf = NULL;
    uint64_t sig_size = 0;
    const char *sig_io_err = NULL;
    if (!read_esp_file(bs, root, sig_path, DVOS_MAX_SIG_BYTES, &sig_buf, &sig_size, &sig_io_err) ||
        sig_size != DVOS_MAX_SIG_BYTES) {
        if (sig_buf) {
            crypto_wipe(sig_buf, (size_t)sig_size);
            (void)bs->FreePool(sig_buf);
        }
        crypto_wipe(cfg_buf, (size_t)cfg_size);
        (void)bs->FreePool(cfg_buf);
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, "Valid 64-byte dvos.cfg.sig is required");
    }

    int sig_rc = crypto_ed25519_check((const uint8_t *)sig_buf,
                                      DVOS_TRUSTED_PUBKEY,
                                      (const uint8_t *)cfg_buf,
                                      (size_t)cfg_size);
    crypto_wipe(sig_buf, (size_t)sig_size);
    (void)bs->FreePool(sig_buf);
    if (sig_rc != 0) {
        crypto_wipe(cfg_buf, (size_t)cfg_size);
        (void)bs->FreePool(cfg_buf);
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, "dvos.cfg Ed25519 signature verification failed");
    }

    const char *parse_err = NULL;
    bool parsed = dvos_cfg_parse((const char *)cfg_buf, (size_t)cfg_size, &g_boot_cfg, &parse_err);
    crypto_wipe(cfg_buf, (size_t)cfg_size);
    (void)bs->FreePool(cfg_buf);
    if (!parsed) {
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, parse_err ? parse_err : "Malformed dvos.cfg");
    }

    /* Keep bootloader logging strictly capped at ERROR (no verbose address/hash dumps). */
    boot_log_set_level(DVOS_LOG_ERROR);
    uint32_t cfg_flags = DVOS_CFG_FLAG_CFG_LOADED;

#if DVOS_TPM_ROLLBACK
    /* Optional TPM 2.0 NV monotonic counter anti-rollback enforcement. */
    if (!g_boot_cfg.has_security_version) {
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, "Missing security_version required by rollback policy");
    }
    uint64_t min_ver = 0;
    const char *tpm_err = NULL;
    if (!dvos_tpm_read_min_version(bs, &min_ver, &tpm_err)) {
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, tpm_err ? tpm_err : "TPM 2.0 anti-rollback counter unavailable");
    }
    if (g_boot_cfg.security_version < min_ver) {
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, "Boot blocked: security_version rollback detected");
    }
#endif

    /* 4. Always boot default_entry directly (no interactive menu, no fallback). */
    uint32_t idx = (g_boot_cfg.default_entry < g_boot_cfg.entry_count) ? g_boot_cfg.default_entry : 0U;
    const DvosBootEntry *chosen = &g_boot_cfg.entries[idx];

    CHAR16 kernel_path16[DVOS_CFG_PATH_MAX];
    ascii_to_char16(chosen->kernel, kernel_path16, DVOS_CFG_PATH_MAX);

    void *file_buf = NULL;
    uint64_t file_size = 0;
    const char *file_err = NULL;
    if (!read_esp_file(bs, root, kernel_path16, DVOS_MAX_KERNEL_BYTES, &file_buf, &file_size, &file_err)) {
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, file_err ? file_err : "Failed to load kernel image");
    }

    if (!chosen->has_sha512) {
        crypto_wipe(file_buf, (size_t)file_size);
        (void)bs->FreePool(file_buf);
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, "Kernel SHA-512 required but missing");
    }

    uint8_t digest[DVOS_SHA512_DIGEST_LEN];
    crypto_sha512(digest, (const uint8_t *)file_buf, (size_t)file_size);
    int hash_rc = crypto_verify64(digest, chosen->sha512);
    crypto_wipe(digest, sizeof(digest));
    if (hash_rc != 0) {
        crypto_wipe(file_buf, (size_t)file_size);
        (void)bs->FreePool(file_buf);
        (void)root->Close(root);
        dvos_recovery_screen(system_table, bs, "Kernel SHA-512 integrity check failed");
    }
    cfg_flags |= DVOS_CFG_FLAG_HASH_VERIFIED;

    DvosLoadedKernel kernel;
    const char *elf_err = NULL;
    bool loaded = dvos_load_kernel_elf(bs, (const uint8_t *)file_buf, file_size, &kernel, &elf_err);
    crypto_wipe(file_buf, (size_t)file_size);
    (void)bs->FreePool(file_buf);
    (void)root->Close(root);
    if (!loaded) {
        dvos_recovery_screen(system_table, bs, elf_err ? elf_err : "Invalid ELF64 kernel image");
    }

    /* 5. Locate GOP & select preferred mode (fallback to firmware default) */
    EFI_GRAPHICS_OUTPUT_PROTOCOL *gop = NULL;
    status = bs->LocateProtocol(&EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID, NULL, (void **)&gop);
    if (EFI_ERROR(status) || !gop || !gop->Mode || !gop->Mode->Info) {
        dvos_recovery_screen(system_table, bs, "GraphicsOutputProtocol unavailable");
    }

    dvos_gop_select_mode(bs, gop, g_boot_cfg.gop_width, g_boot_cfg.gop_height, &cfg_flags);

    const EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *info = gop->Mode->Info;
    uint64_t fb_phys_base = (uint64_t)gop->Mode->FrameBufferBase;
    if (fb_phys_base == 0 ||
        info->HorizontalResolution == 0 ||
        info->VerticalResolution == 0 ||
        info->PixelsPerScanLine < info->HorizontalResolution) {
        dvos_recovery_screen(system_table, bs, "Invalid GOP mode parameters");
    }

    DvosPixelFormat fb_fmt;
    switch (info->PixelFormat) {
        case PixelRedGreenBlueReserved8BitPerColor:
            fb_fmt = DVOS_PIXEL_RGBX;
            break;
        case PixelBlueGreenRedReserved8BitPerColor:
            fb_fmt = DVOS_PIXEL_BGRX;
            break;
        case PixelBitMask:
            fb_fmt = DVOS_PIXEL_BITMASK;
            break;
        case PixelBltOnly:
            dvos_recovery_screen(system_table, bs, "GOP PixelBltOnly mode is unsupported");
        default:
            dvos_recovery_screen(system_table, bs, "Unknown GOP pixel format");
    }

    uint64_t fb_pps = info->PixelsPerScanLine;
    uint64_t fb_height = info->VerticalResolution;
    if (fb_pps > UINT64_MAX / fb_height) {
        boot_panic("GOP pixel count overflow");
    }
    uint64_t fb_pixels = fb_pps * fb_height;
    if (fb_pixels > UINT64_MAX / 4ULL) {
        boot_panic("GOP byte size overflow");
    }
    uint64_t fb_size = 0;
    if (!align_up_4k(fb_pixels * 4ULL, &fb_size)) {
        boot_panic("GOP framebuffer size page-round overflow");
    }

    /* 6. Locate ACPI RSDP (prefer 2.0+) and SMBIOS (prefer 3.0 64-bit, fallback 2.x) */
    uint64_t acpi_rsdp_phys = 0;
    uint32_t acpi_revision = 0;
    uint64_t smbios_phys = 0;
    uint32_t smbios_version = 0;

    if (system_table->ConfigurationTable) {
        for (UINTN i = 0; i < system_table->NumberOfTableEntries; i++) {
            const EFI_CONFIGURATION_TABLE *entry = &system_table->ConfigurationTable[i];
            if (guid_equal(&entry->VendorGuid, &EFI_ACPI_20_TABLE_GUID)) {
                acpi_rsdp_phys = (uint64_t)(uintptr_t)entry->VendorTable;
                acpi_revision = 2U;
            } else if (acpi_revision == 0 && guid_equal(&entry->VendorGuid, &EFI_ACPI_TABLE_GUID)) {
                acpi_rsdp_phys = (uint64_t)(uintptr_t)entry->VendorTable;
                acpi_revision = 1U;
            } else if (guid_equal(&entry->VendorGuid, &EFI_SMBIOS3_TABLE_GUID)) {
                smbios_phys = (uint64_t)(uintptr_t)entry->VendorTable;
                smbios_version = 3U;
            } else if (smbios_version == 0 && guid_equal(&entry->VendorGuid, &EFI_SMBIOS_TABLE_GUID)) {
                smbios_phys = (uint64_t)(uintptr_t)entry->VendorTable;
                smbios_version = 2U;
            }
        }
    }

    /* 7. Pre-allocate ALL post-exit EfiLoaderData buffers before GetMemoryMap */
    EFI_PHYSICAL_ADDRESS boot_stack_phys_pages[4] = {0, 0, 0, 0};
    for (uint32_t i = 0; i < 4U; i++) {
        status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData, 1, &boot_stack_phys_pages[i]);
        if (EFI_ERROR(status) || boot_stack_phys_pages[i] == 0) {
            boot_panic("Failed to allocate boot stack page");
        }
        memset((void *)(uintptr_t)boot_stack_phys_pages[i], 0, PAGE_SIZE_4K);
    }

    uint64_t boot_info_size = 0;
    if (!align_up_4k(sizeof(BootInfo), &boot_info_size)) {
        boot_panic("BootInfo size alignment overflow");
    }
    EFI_PHYSICAL_ADDRESS boot_info_phys = 0;
    status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData,
                               boot_info_size / PAGE_SIZE_4K, &boot_info_phys);
    if (EFI_ERROR(status) || boot_info_phys == 0) {
        boot_panic("Failed to allocate BootInfo page");
    }
    memset((void *)(uintptr_t)boot_info_phys, 0, (size_t)boot_info_size);

    uint64_t pt_pool_size = DVOS_PT_POOL_PAGES * PAGE_SIZE_4K;
    EFI_PHYSICAL_ADDRESS pt_pool_phys = 0;
    status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData,
                               DVOS_PT_POOL_PAGES, &pt_pool_phys);
    if (EFI_ERROR(status) || pt_pool_phys == 0) {
        boot_panic("Failed to allocate page-table pool");
    }
    memset((void *)(uintptr_t)pt_pool_phys, 0, (size_t)pt_pool_size);

    UINTN map_size = 0;
    UINTN map_key = 0;
    UINTN desc_size = 0;
    uint32_t desc_ver = 0;
    status = bs->GetMemoryMap(&map_size, NULL, &map_key, &desc_size, &desc_ver);
    if (status != EFI_BUFFER_TOO_SMALL) {
        boot_panic("Initial GetMemoryMap probe failed");
    }

    uint64_t initial_stride = desc_size ? desc_size : sizeof(EFI_MEMORY_DESCRIPTOR);
    if (initial_stride > UINT64_MAX / 8ULL ||
        map_size > UINT64_MAX - (8ULL * initial_stride)) {
        boot_panic("Initial memmap size overflow");
    }
    uint64_t memmap_alloc_bytes = 0;
    if (!align_up_4k(map_size + 8ULL * initial_stride, &memmap_alloc_bytes)) {
        boot_panic("Initial memmap page-round overflow");
    }

    EFI_PHYSICAL_ADDRESS memmap_phys = 0;
    status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData,
                               memmap_alloc_bytes / PAGE_SIZE_4K, &memmap_phys);
    if (EFI_ERROR(status) || memmap_phys == 0) {
        boot_panic("Failed to allocate initial memmap buffer");
    }
    memset((void *)(uintptr_t)memmap_phys, 0, (size_t)memmap_alloc_bytes);

    BootInfo *bi = (BootInfo *)(uintptr_t)boot_info_phys;
    bi->magic = DVOS_BOOTINFO_MAGIC;
    bi->version = DVOS_BOOTINFO_VERSION;
    bi->struct_size = (uint32_t)sizeof(BootInfo);

    bi->fb_phys_base = fb_phys_base;
    bi->fb_virt_base = MMIO_BASE;
    bi->fb_size = fb_size;
    bi->fb_width = info->HorizontalResolution;
    bi->fb_height = info->VerticalResolution;
    bi->fb_pixels_per_line = info->PixelsPerScanLine;
    bi->fb_pixel_format = (uint32_t)fb_fmt;
    bi->fb_red_mask = info->PixelInformation.RedMask;
    bi->fb_green_mask = info->PixelInformation.GreenMask;
    bi->fb_blue_mask = info->PixelInformation.BlueMask;
    bi->fb_reserved_mask = info->PixelInformation.ReservedMask;

    bi->hhdm_base = HHDM_BASE;
    bi->mmio_base = MMIO_BASE;
    bi->stack_region_base = KERNEL_STACK_BASE;

    bi->kernel_phys_base = kernel.phys_base;
    bi->kernel_size = kernel.size;
    bi->kernel_virt_base = kernel.virt_base;

    for (uint32_t i = 0; i < 4U; i++) {
        bi->boot_stack_phys_pages[i] = (uint64_t)boot_stack_phys_pages[i];
    }
    bi->boot_stack_slot_virt = KERNEL_STACK_BASE;
    bi->boot_stack_top_virt = KERNEL_STACK_BASE + KERNEL_STACK_GUARD_SIZE + KERNEL_STACK_USABLE_SIZE;

    bi->pt_pool_phys_base = (uint64_t)pt_pool_phys;
    bi->pt_pool_size = pt_pool_size;
    bi->pt_pool_used = 0;

    bi->boot_info_phys = (uint64_t)boot_info_phys;
    bi->boot_info_size = boot_info_size;

    bi->acpi_rsdp_phys = acpi_rsdp_phys;
    bi->acpi_revision = acpi_revision;
    bi->flags = 0;

    bi->smbios_phys = smbios_phys;
    bi->smbios_version = smbios_version;
    bi->log_level = DVOS_LOG_ERROR;
    bi->config_flags = cfg_flags;
    size_t cmd_len = cstr_len(chosen->cmdline);
    if (cmd_len >= DVOS_CMDLINE_MAX) {
        cmd_len = DVOS_CMDLINE_MAX - 1U;
    }
    bi->cmdline_len = (uint32_t)cmd_len;
    for (size_t i = 0; i < cmd_len; i++) {
        bi->cmdline[i] = chosen->cmdline[i];
    }
    bi->cmdline[cmd_len] = '\0';

    /* Clear parsed config buffer before exiting Boot Services. */
    crypto_wipe(&g_boot_cfg, sizeof(g_boot_cfg));

    dvos_gop_draw_banner(fb_phys_base,
                         info->HorizontalResolution,
                         info->VerticalResolution,
                         info->PixelsPerScanLine,
                         fb_fmt);

    if (bs->SetWatchdogTimer) {
        (void)bs->SetWatchdogTimer(0, 0, 0, NULL);
    }
    boot_log_disable_conout();

    /* 8. Zero-race GetMemoryMap -> ExitBootServices retry loop */
    bool need_grow = false;
    uint64_t required = 0;
    EFI_STATUS ebs_status = EFI_INVALID_PARAMETER;

    for (uint32_t attempt = 1; attempt <= DVOS_EBS_MAX_ATTEMPTS; attempt++) {
        if (need_grow) {
            if (memmap_phys != 0) {
                (void)bs->FreePages(memmap_phys, memmap_alloc_bytes / PAGE_SIZE_4K);
                memmap_phys = 0;
                memmap_alloc_bytes = 0;
            }
            status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData,
                                       required / PAGE_SIZE_4K, &memmap_phys);
            if (EFI_ERROR(status) || memmap_phys == 0) {
                serial_panic("Failed to grow memmap buffer");
            }
            memset((void *)(uintptr_t)memmap_phys, 0, (size_t)required);
            memmap_alloc_bytes = required;
            need_grow = false;
        }

        map_size = memmap_alloc_bytes;
        status = bs->GetMemoryMap(&map_size,
                                  (EFI_MEMORY_DESCRIPTOR *)(uintptr_t)memmap_phys,
                                  &map_key, &desc_size, &desc_ver);
        if (status == EFI_BUFFER_TOO_SMALL) {
            uint64_t stride = desc_size ? desc_size : sizeof(EFI_MEMORY_DESCRIPTOR);
            if (stride > UINT64_MAX / 8ULL ||
                map_size > UINT64_MAX - (8ULL * stride) ||
                !align_up_4k(map_size + 8ULL * stride, &required)) {
                serial_panic("memmap growth size overflow");
            }
            if (required <= memmap_alloc_bytes) {
                if (!align_up_4k(memmap_alloc_bytes + PAGE_SIZE_4K, &required)) {
                    serial_panic("memmap growth overflow");
                }
            }
            need_grow = true;
            continue;
        }
        if (EFI_ERROR(status)) {
            serial_panic("GetMemoryMap failed");
        }

        /* CRITICAL WINDOW: zero BS->, ConOut, or COM1 calls between GetMemoryMap and ExitBootServices */
        ebs_status = bs->ExitBootServices(image_handle, map_key);
        if (ebs_status == EFI_SUCCESS) {
            break;
        }
    }

    if (ebs_status != EFI_SUCCESS) {
        serial_panic("ExitBootServices retry exhausted");
    }

    __asm__ volatile("cli" ::: "memory");

    if ((uint64_t)memmap_phys > UINT64_MAX - HHDM_BASE ||
        (uint64_t)memmap_phys >= (MMIO_BASE - HHDM_BASE)) {
        serial_panic("memmap_phys outside HHDM virtual window");
    }

    bi->memmap_phys = (uint64_t)memmap_phys;
    bi->memmap_size = (uint64_t)map_size;
    bi->memmap_desc_size = (uint64_t)desc_size;
    bi->memmap_desc_ver = desc_ver;
    bi->memmap_virt = HHDM_BASE + (uint64_t)memmap_phys;

    /* 9. Build initial 4-level W^X page tables strictly from pt_pool (zero Boot Services calls) */
    DvosPagingParams paging_params;
    memset(&paging_params, 0, sizeof(paging_params));
    paging_params.pt_pool_phys = (uint64_t)pt_pool_phys;
    paging_params.pt_pool_size = pt_pool_size;
    paging_params.memmap_phys = bi->memmap_phys;
    paging_params.memmap_size = bi->memmap_size;
    paging_params.memmap_desc_size = bi->memmap_desc_size;
    paging_params.kernel = kernel;
    paging_params.fb_phys_base = fb_phys_base;
    paging_params.fb_size = fb_size;
    for (uint32_t i = 0; i < 4U; i++) {
        paging_params.boot_stack_phys_pages[i] = (uint64_t)boot_stack_phys_pages[i];
    }
    paging_params.image_base = image_base;
    paging_params.image_size = image_size;
    paging_params.boot_info_phys = bi->boot_info_phys;
    paging_params.boot_info_size = bi->boot_info_size;

    DvosPagingResult paging_res;
    memset(&paging_res, 0, sizeof(paging_res));
    const char *paging_err = NULL;
    if (!dvos_build_initial_paging(&paging_params, &paging_res, &paging_err)) {
        serial_panic(paging_err ? paging_err : "dvos_build_initial_paging failed");
    }

    if (!paging_res.nx_enabled) {
        serial_panic("CPU lacks NX support required by DV--OS");
    }

    bi->hhdm_max_phys = paging_res.hhdm_max_phys;
    bi->fb_virt_base = paging_res.fb_virt_base;
    bi->boot_stack_slot_virt = paging_res.boot_stack_slot_virt;
    bi->boot_stack_top_virt = paging_res.boot_stack_top_virt;
    bi->init_pml4_phys = paging_res.pml4_phys;
    bi->pt_pool_used = paging_res.pt_pool_used;

    if (bi->boot_info_phys > UINT64_MAX - HHDM_BASE) {
        serial_panic("BootInfo HHDM virtual address overflow");
    }

    /* 10. Enable CR0.WP + EFER.NXE, switch CR3, jump to guarded higher-half SysV AMD64 kmain */
    dvos_enable_nx_and_wp();
    dvos_jump_to_kernel(paging_res.pml4_phys,
                        paging_res.boot_stack_top_virt,
                        kernel.entry_virt,
                        HHDM_BASE + bi->boot_info_phys);
}
