#include "paging.h"
#include "memmap.h"
#include "uefi.h"
#include <stddef.h>
#include <stdint.h>

extern void *memset(void *dst, int c, size_t n);

typedef struct {
    uint64_t base;
    uint64_t size;
    uint64_t used;
} PtPool;

static bool cpu_supports_nx(void) {
    uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0x80000000U));
    if (eax < 0x80000001U) {
        return false;
    }
    __asm__ volatile("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0x80000001U));
    return (edx & (1U << 20)) != 0;
}

static bool set_err(const char **err_out, const char *msg) {
    if (err_out) {
        *err_out = msg;
    }
    return false;
}

static inline uint64_t pml4_idx(uint64_t va) {
    return (va >> 39) & 0x1FFULL;
}

static inline uint64_t pdpt_idx(uint64_t va) {
    return (va >> 30) & 0x1FFULL;
}

static inline uint64_t pd_idx(uint64_t va) {
    return (va >> 21) & 0x1FFULL;
}

static inline uint64_t pt_idx(uint64_t va) {
    return (va >> 12) & 0x1FFULL;
}

static inline bool is_aligned(uint64_t val, uint64_t align) {
    return (val & (align - 1ULL)) == 0;
}

static inline uint64_t align_down_4k(uint64_t val) {
    return val & ~(PAGE_SIZE_4K - 1ULL);
}

static bool align_up_4k(uint64_t val, uint64_t *out) {
    if (!out || val > UINT64_MAX - (PAGE_SIZE_4K - 1ULL)) {
        return false;
    }
    *out = (val + (PAGE_SIZE_4K - 1ULL)) & ~(PAGE_SIZE_4K - 1ULL);
    return true;
}

static bool is_ram_type_for_hhdm(uint32_t mem_type) {
    switch (mem_type) {
        case EfiLoaderCode:
        case EfiLoaderData:
        case EfiBootServicesCode:
        case EfiBootServicesData:
        case EfiRuntimeServicesCode:
        case EfiRuntimeServicesData:
        case EfiConventionalMemory:
        case EfiACPIReclaimMemory:
        case EfiACPIMemoryNVS:
        case EfiPersistentMemory:
            return true;
        case EfiReservedMemoryType:
        case EfiUnusableMemory:
        case EfiMemoryMappedIO:
        case EfiMemoryMappedIOPortSpace:
        case EfiPalCode:
        default:
            return false;
    }
}

static uint64_t *pt_pool_alloc_page(PtPool *pool, uint64_t *phys_out) {
    if (!pool || !phys_out) {
        return NULL;
    }
    if (pool->size < pool->used || (pool->size - pool->used) < PAGE_SIZE_4K) {
        return NULL;
    }
    uint64_t phys = pool->base + pool->used;
    pool->used += PAGE_SIZE_4K;
    uint64_t *virt = (uint64_t *)(uintptr_t)phys;
    memset(virt, 0, PAGE_SIZE_4K);
    *phys_out = phys;
    return virt;
}

static uint64_t *ensure_next_table(PtPool *pool, uint64_t *parent, uint64_t index, const char **err_out) {
    uint64_t entry = parent[index];
    if ((entry & PTE_PRESENT) != 0) {
        if ((entry & PTE_PS) != 0) {
            set_err(err_out, "Paging collision: expected table pointer, found PTE_PS large page");
            return NULL;
        }
        return (uint64_t *)(uintptr_t)(entry & PTE_ADDR_MASK);
    }

    uint64_t child_phys = 0;
    uint64_t *child = pt_pool_alloc_page(pool, &child_phys);
    if (!child) {
        set_err(err_out, "pt_pool exhausted while allocating intermediate page table");
        return NULL;
    }
    /* Intermediate tables leave NX=0 so child entries control W^X permissions. */
    parent[index] = (child_phys & PTE_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE;
    return child;
}

static bool map_2m(PtPool *pool, uint64_t *pml4, uint64_t va, uint64_t pa, uint64_t flags, const char **err_out) {
    if (!is_aligned(va, PAGE_SIZE_2M) || !is_aligned(pa, PAGE_SIZE_2M)) {
        return set_err(err_out, "map_2m called with unaligned address");
    }

    uint64_t *pdpt = ensure_next_table(pool, pml4, pml4_idx(va), err_out);
    if (!pdpt) {
        return false;
    }
    uint64_t *pd = ensure_next_table(pool, pdpt, pdpt_idx(va), err_out);
    if (!pd) {
        return false;
    }

    uint64_t di = pd_idx(va);
    if ((pd[di] & PTE_PRESENT) != 0) {
        if ((pd[di] & PTE_PS) == 0) {
            return set_err(err_out, "map_2m collision: non-PS PT table already present at PD slot");
        }
        if ((pd[di] & PTE_ADDR_MASK) != (pa & PTE_ADDR_MASK)) {
            return set_err(err_out, "map_2m collision: conflicting large page mapping at PD slot");
        }
    }

    pd[di] = (pa & PTE_ADDR_MASK) | flags | PTE_PRESENT | PTE_PS;
    return true;
}

static bool map_4k(PtPool *pool, uint64_t *pml4, uint64_t va, uint64_t pa, uint64_t flags, const char **err_out) {
    if (!is_aligned(va, PAGE_SIZE_4K) || !is_aligned(pa, PAGE_SIZE_4K)) {
        return set_err(err_out, "map_4k called with unaligned address");
    }

    uint64_t *pdpt = ensure_next_table(pool, pml4, pml4_idx(va), err_out);
    if (!pdpt) {
        return false;
    }
    uint64_t *pd = ensure_next_table(pool, pdpt, pdpt_idx(va), err_out);
    if (!pd) {
        return false;
    }
    uint64_t *pt = ensure_next_table(pool, pd, pd_idx(va), err_out);
    if (!pt) {
        return false;
    }

    uint64_t pi = pt_idx(va);
    if ((pt[pi] & PTE_PRESENT) != 0 && (pt[pi] & PTE_ADDR_MASK) != (pa & PTE_ADDR_MASK)) {
        return set_err(err_out, "map_4k collision: conflicting mapping at PT slot");
    }
    pt[pi] = (pa & PTE_ADDR_MASK) | flags | PTE_PRESENT;
    return true;
}

static bool is_va_mapped(const uint64_t *pml4, uint64_t va) {
    uint64_t pml4e = pml4[pml4_idx(va)];
    if ((pml4e & PTE_PRESENT) == 0) {
        return false;
    }
    const uint64_t *pdpt = (const uint64_t *)(uintptr_t)(pml4e & PTE_ADDR_MASK);
    uint64_t pdpte = pdpt[pdpt_idx(va)];
    if ((pdpte & PTE_PRESENT) == 0) {
        return false;
    }
    if ((pdpte & PTE_PS) != 0) {
        return true;
    }
    const uint64_t *pd = (const uint64_t *)(uintptr_t)(pdpte & PTE_ADDR_MASK);
    uint64_t pde = pd[pd_idx(va)];
    if ((pde & PTE_PRESENT) == 0) {
        return false;
    }
    if ((pde & PTE_PS) != 0) {
        return true;
    }
    const uint64_t *pt = (const uint64_t *)(uintptr_t)(pde & PTE_ADDR_MASK);
    uint64_t pte = pt[pt_idx(va)];
    return (pte & PTE_PRESENT) != 0;
}

static bool range_below_512g(uint64_t base, uint64_t size) {
    if (size == 0) {
        return base < PML4_SLOT_SIZE;
    }
    if (base > UINT64_MAX - size) {
        return false;
    }
    return (base + size) <= PML4_SLOT_SIZE;
}

static bool map_hhdm_range(PtPool *pool,
                           uint64_t *pml4,
                           uint64_t phys_start,
                           uint64_t phys_end,
                           uint64_t nx_flag,
                           const char **err_out) {
    uint64_t pa = phys_start;
    while (pa < phys_end) {
        if (pa > UINT64_MAX - HHDM_BASE) {
            return set_err(err_out, "HHDM virtual address overflow");
        }
        uint64_t va = HHDM_BASE + pa;
        uint64_t remaining = phys_end - pa;

        if (is_aligned(pa, PAGE_SIZE_2M) &&
            is_aligned(va, PAGE_SIZE_2M) &&
            remaining >= PAGE_SIZE_2M) {
            if (!map_2m(pool, pml4, va, pa, PTE_WRITABLE | nx_flag, err_out)) {
                return false;
            }
            pa += PAGE_SIZE_2M;
        } else {
            if (!map_4k(pool, pml4, va, pa, PTE_WRITABLE | nx_flag, err_out)) {
                return false;
            }
            pa += PAGE_SIZE_4K;
        }
    }
    return true;
}

static bool kernel_page_flags(const DvosLoadedKernel *kernel, uint64_t page_va, uint64_t nx_flag,
                              uint64_t *flags_out, const char **err_out) {
    uint64_t page_end = page_va + PAGE_SIZE_4K;
    bool writable = false;
    bool executable = false;
    for (uint32_t i = 0; i < kernel->seg_count; i++) {
        const DvosKernelSegment *seg = &kernel->segments[i];
        if (seg->memsz == 0) {
            continue;
        }
        uint64_t seg_start = align_down_4k(seg->vaddr);
        if (seg->vaddr > UINT64_MAX - seg->memsz) {
            continue;
        }
        uint64_t seg_end_raw = seg->vaddr + seg->memsz;
        uint64_t seg_end = 0;
        if (!align_up_4k(seg_end_raw, &seg_end)) {
            continue;
        }
        if (page_va < seg_end && page_end > seg_start) {
            if ((seg->flags & PF_W) != 0) {
                writable = true;
            }
            if ((seg->flags & PF_X) != 0) {
                executable = true;
            }
        }
    }
    if (writable && executable) {
        return set_err(err_out, "W^X violation: kernel page is both writable and executable");
    }
    if (executable) {
        *flags_out = 0; /* RO + RX */
    } else if (writable) {
        *flags_out = PTE_WRITABLE | nx_flag; /* RW + NX */
    } else {
        *flags_out = nx_flag; /* RO + NX (.rodata / gaps) */
    }
    return true;
}

bool dvos_build_initial_paging(const DvosPagingParams *in,
                               DvosPagingResult *out,
                               const char **err_out) {
    if (!in || !out) {
        return set_err(err_out, "NULL parameter to dvos_build_initial_paging");
    }

    if (in->pt_pool_phys == 0 || !is_aligned(in->pt_pool_phys, PAGE_SIZE_4K) ||
        in->pt_pool_size < PAGE_SIZE_4K || !is_aligned(in->pt_pool_size, PAGE_SIZE_4K) ||
        in->pt_pool_phys > UINT64_MAX - in->pt_pool_size) {
        return set_err(err_out, "Invalid pt_pool bounds");
    }

    if (in->memmap_phys == 0 || in->memmap_size == 0 ||
        in->memmap_desc_size < sizeof(EFI_MEMORY_DESCRIPTOR) ||
        in->memmap_size < in->memmap_desc_size) {
        return set_err(err_out, "Invalid UEFI memory map parameters");
    }

    if (in->kernel.phys_base == 0 || in->kernel.size == 0 ||
        !is_aligned(in->kernel.phys_base, PAGE_SIZE_4K) ||
        !is_aligned(in->kernel.virt_base, PAGE_SIZE_4K) ||
        !is_aligned(in->kernel.size, PAGE_SIZE_4K) ||
        in->kernel.phys_base > UINT64_MAX - in->kernel.size ||
        in->kernel.virt_base > UINT64_MAX - in->kernel.size ||
        in->kernel.seg_count == 0 || in->kernel.seg_count > DVOS_MAX_KERNEL_SEGMENTS) {
        return set_err(err_out, "Invalid loaded kernel parameters");
    }

    if (in->fb_phys_base == 0 || in->fb_size == 0 ||
        !is_aligned(in->fb_phys_base, PAGE_SIZE_4K) ||
        !is_aligned(in->fb_size, PAGE_SIZE_4K) ||
        in->fb_phys_base > UINT64_MAX - in->fb_size ||
        MMIO_BASE > UINT64_MAX - in->fb_size) {
        return set_err(err_out, "Invalid GOP framebuffer parameters");
    }

    for (uint32_t i = 0; i < 4U; i++) {
        if (in->boot_stack_phys_pages[i] == 0 ||
            !is_aligned(in->boot_stack_phys_pages[i], PAGE_SIZE_4K)) {
            return set_err(err_out, "Invalid boot stack physical page");
        }
    }

    if ((HHDM_BASE & (PML4_SLOT_SIZE - 1ULL)) != 0) {
        return set_err(err_out, "HHDM_BASE is not 512 GiB aligned");
    }

    /* Verify identity-trampoline dependencies lie strictly below 512 GiB */
    if (in->image_base == 0 || in->image_size == 0 ||
        !range_below_512g(in->image_base, in->image_size)) {
        return set_err(err_out, "BOOTX64.EFI image lies outside lower 512 GiB trampoline slot");
    }
    if (!range_below_512g(in->pt_pool_phys, in->pt_pool_size)) {
        return set_err(err_out, "pt_pool lies outside lower 512 GiB trampoline slot");
    }
    if (in->boot_info_phys == 0 || in->boot_info_size == 0 ||
        in->boot_info_phys > UINT64_MAX - in->boot_info_size ||
        !range_below_512g(in->boot_info_phys, in->boot_info_size)) {
        return set_err(err_out, "BootInfo lies outside lower 512 GiB trampoline slot");
    }

    PtPool pool;
    pool.base = in->pt_pool_phys;
    pool.size = in->pt_pool_size;
    pool.used = 0;

    uint64_t pml4_phys = 0;
    uint64_t *pml4 = pt_pool_alloc_page(&pool, &pml4_phys);
    if (!pml4) {
        return set_err(err_out, "Failed to allocate root PML4 from pt_pool");
    }

    bool has_nx = cpu_supports_nx();
    uint64_t nx_flag = has_nx ? PTE_NX : 0;

    /* 1. HHDM: map detected RAM only (RW + NX), walking strictly by memmap_desc_size */
    uint64_t hhdm_max_phys = 0;
    const uint8_t *map_bytes = (const uint8_t *)(uintptr_t)in->memmap_phys;
    for (uint64_t off = 0; off <= in->memmap_size - in->memmap_desc_size; off += in->memmap_desc_size) {
        const EFI_MEMORY_DESCRIPTOR *desc = (const EFI_MEMORY_DESCRIPTOR *)(map_bytes + off);
        if (!is_ram_type_for_hhdm(desc->Type)) {
            continue;
        }
        if (desc->NumberOfPages == 0) {
            continue;
        }

        uint64_t start = (uint64_t)desc->PhysicalStart;
        if (!is_aligned(start, PAGE_SIZE_4K)) {
            return set_err(err_out, "UEFI RAM descriptor PhysicalStart is not 4 KiB aligned");
        }
        if (desc->NumberOfPages > (UINT64_MAX - start) / PAGE_SIZE_4K) {
            return set_err(err_out, "UEFI RAM descriptor range overflows uint64_t");
        }

        uint64_t length = desc->NumberOfPages * PAGE_SIZE_4K;
        uint64_t end = start + length;

        /* Finding 2.5: prevent HHDM from ever overflowing into MMIO_BASE or beyond. */
        if (end > (MMIO_BASE - HHDM_BASE)) {
            return set_err(err_out, "UEFI RAM descriptor exceeds HHDM virtual window");
        }

        /* Finding 2.5: reject overlapping non-RAM (MMIO/Reserved/Unusable) descriptors. */
        for (uint64_t off2 = 0; off2 <= in->memmap_size - in->memmap_desc_size; off2 += in->memmap_desc_size) {
            if (off2 == off) {
                continue;
            }
            const EFI_MEMORY_DESCRIPTOR *other = (const EFI_MEMORY_DESCRIPTOR *)(map_bytes + off2);
            if (is_ram_type_for_hhdm(other->Type) || other->NumberOfPages == 0) {
                continue;
            }
            uint64_t ostart = (uint64_t)other->PhysicalStart;
            if (other->NumberOfPages > (UINT64_MAX - ostart) / PAGE_SIZE_4K) {
                return set_err(err_out, "UEFI non-RAM descriptor range overflows uint64_t");
            }
            uint64_t oend = ostart + other->NumberOfPages * PAGE_SIZE_4K;
            if (start < oend && end > ostart) {
                return set_err(err_out, "UEFI memory map has RAM overlapping non-RAM region");
            }
        }

        if (!map_hhdm_range(&pool, pml4, start, end, nx_flag, err_out)) {
            return false;
        }
        if (end > hhdm_max_phys) {
            hhdm_max_phys = end;
        }
    }

    if (hhdm_max_phys == 0) {
        return set_err(err_out, "No eligible RAM descriptors found in UEFI memory map");
    }

    /* 2. Dedicated MMIO region: GOP framebuffer (uncached RW + NX) */
    for (uint64_t off = 0; off < in->fb_size; off += PAGE_SIZE_4K) {
        if (!map_4k(&pool,
                    pml4,
                    MMIO_BASE + off,
                    in->fb_phys_base + off,
                    PTE_WRITABLE | PTE_PWT | PTE_PCD | nx_flag,
                    err_out)) {
            return false;
        }
    }

    /* 3. Higher-half kernel PT_LOAD span in 4 KiB pages (strict W^X: RX / RO+NX / RW+NX) */
    for (uint64_t off = 0; off < in->kernel.size; off += PAGE_SIZE_4K) {
        uint64_t va = in->kernel.virt_base + off;
        uint64_t pa = in->kernel.phys_base + off;
        uint64_t flags = 0;
        if (!kernel_page_flags(&in->kernel, va, nx_flag, &flags, err_out)) {
            return false;
        }
        if (!map_4k(&pool, pml4, va, pa, flags, err_out)) {
            return false;
        }
    }

    /* 4. Bootstrap 24 KiB guarded kernel stack slot: +0 unmapped, +4K..+20K RW+NX, +20K unmapped */
    for (uint32_t i = 0; i < 4U; i++) {
        uint64_t va = KERNEL_STACK_BASE + KERNEL_STACK_GUARD_SIZE + ((uint64_t)i * PAGE_SIZE_4K);
        if (!map_4k(&pool, pml4, va, in->boot_stack_phys_pages[i], PTE_WRITABLE | nx_flag, err_out)) {
            return false;
        }
    }

    /* 5. Dedicated temporary identity trampoline under PML4[0] (does NOT share HHDM's PDPT).
     * Maps only BOOTX64.EFI pages executable (NX=0) so CR3 load succeeds; kmain clears PML4[0]. */
    uint64_t img_start = align_down_4k(in->image_base);
    uint64_t img_end = 0;
    if (in->image_base > UINT64_MAX - in->image_size ||
        !align_up_4k(in->image_base + in->image_size, &img_end)) {
        return set_err(err_out, "BOOTX64.EFI image range overflow");
    }
    for (uint64_t pa = img_start; pa < img_end; pa += PAGE_SIZE_4K) {
        if (!is_va_mapped(pml4, pa)) {
            if (!map_4k(&pool, pml4, pa, pa, PTE_WRITABLE, err_out)) {
                return false;
            }
        }
    }

    out->pml4_phys = pml4_phys;
    out->pt_pool_used = pool.used;
    out->hhdm_max_phys = hhdm_max_phys;
    out->fb_virt_base = MMIO_BASE;
    out->boot_stack_slot_virt = KERNEL_STACK_BASE;
    out->boot_stack_top_virt = KERNEL_STACK_BASE + KERNEL_STACK_GUARD_SIZE + KERNEL_STACK_USABLE_SIZE;
    out->nx_enabled = has_nx;
    return true;
}
