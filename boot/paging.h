#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "elf.h"

typedef struct {
    uint64_t         pt_pool_phys;
    uint64_t         pt_pool_size;

    uint64_t         memmap_phys;
    uint64_t         memmap_size;
    uint64_t         memmap_desc_size;

    DvosLoadedKernel kernel;

    uint64_t         fb_phys_base;
    uint64_t         fb_size;

    uint64_t         boot_stack_phys_pages[4];

    uint64_t         image_base;
    uint64_t         image_size;

    uint64_t         boot_info_phys;
    uint64_t         boot_info_size;
} DvosPagingParams;

typedef struct {
    uint64_t pml4_phys;
    uint64_t pt_pool_used;
    uint64_t hhdm_max_phys;
    uint64_t fb_virt_base;
    uint64_t boot_stack_slot_virt;
    uint64_t boot_stack_top_virt;
    bool     nx_enabled;
} DvosPagingResult;

/*
 * Build initial 4-level x86_64 page tables strictly from the pre-allocated
 * pt_pool after ExitBootServices (zero Boot Services calls).
 */
bool dvos_build_initial_paging(const DvosPagingParams *in,
                               DvosPagingResult *out,
                               const char **err_out);
