#define _POSIX_C_SOURCE 200809L
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "elf.h"
#include "uefi.h"

static uint64_t g_outstanding = 0;

static EFI_STATUS EFIAPI fuzz_alloc_pages(uint32_t type, uint32_t mem_type,
                                          UINTN pages, EFI_PHYSICAL_ADDRESS *memory) {
    (void)type;
    (void)mem_type;
    if (!memory || pages == 0 || pages > 16384U) {
        return EFI_INVALID_PARAMETER;
    }
    void *ptr = NULL;
    if (posix_memalign(&ptr, 4096U, pages * 4096U) != 0 || !ptr) {
        return EFI_INVALID_PARAMETER;
    }
    *memory = (EFI_PHYSICAL_ADDRESS)(uintptr_t)ptr;
    g_outstanding++;
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI fuzz_free_pages(EFI_PHYSICAL_ADDRESS memory, UINTN pages) {
    (void)pages;
    if (memory != 0) {
        free((void *)(uintptr_t)memory);
        g_outstanding--;
    }
    return EFI_SUCCESS;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    EFI_BOOT_SERVICES bs;
    memset(&bs, 0, sizeof(bs));
    bs.AllocatePages = fuzz_alloc_pages;
    bs.FreePages = fuzz_free_pages;

    DvosLoadedKernel out;
    const char *err = NULL;
    g_outstanding = 0;
    if (dvos_load_kernel_elf(&bs, data, (uint64_t)size, &out, &err)) {
        (void)fuzz_free_pages(out.phys_base, out.size / 4096ULL);
    }
    if (g_outstanding != 0) {
        abort();
    }
    return 0;
}
