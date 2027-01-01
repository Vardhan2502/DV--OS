#include "elf.h"
#include "memmap.h"

#define DVOS_MAX_KERNEL_SPAN_SIZE (64ULL * 1024ULL * 1024ULL) /* 64 MiB cap (Finding 2.4) */

extern void *memcpy(void *restrict dst, const void *restrict src, size_t n);
extern void *memset(void *dst, int c, size_t n);

static bool fail(const char **err_out, const char *msg) {
    if (err_out) {
        *err_out = msg;
    }
    return false;
}

bool dvos_load_kernel_elf(EFI_BOOT_SERVICES *bs,
                          const uint8_t *buf,
                          uint64_t file_size,
                          DvosLoadedKernel *out,
                          const char **err_out) {
    if (err_out) {
        *err_out = NULL;
    }
    if (!bs || !bs->AllocatePages || !bs->FreePages || !buf || !out) {
        return fail(err_out, "ELF loader received NULL argument");
    }
    if (file_size < sizeof(Elf64_Ehdr)) {
        return fail(err_out, "ELF file smaller than Elf64_Ehdr");
    }

    Elf64_Ehdr ehdr;
    memcpy(&ehdr, buf, sizeof(ehdr));

    if (ehdr.e_ident[0] != 0x7FU ||
        ehdr.e_ident[1] != (uint8_t)'E' ||
        ehdr.e_ident[2] != (uint8_t)'L' ||
        ehdr.e_ident[3] != (uint8_t)'F') {
        return fail(err_out, "Invalid ELF magic");
    }
    if (ehdr.e_ident[4] != ELFCLASS64) {
        return fail(err_out, "ELF is not 64-bit (ELFCLASS64)");
    }
    if (ehdr.e_ident[5] != ELFDATA2LSB) {
        return fail(err_out, "ELF is not little-endian (ELFDATA2LSB)");
    }
    if (ehdr.e_ident[6] != EV_CURRENT) {
        return fail(err_out, "Unsupported ELF ident version");
    }
    for (size_t i = 7U; i < 16U; i++) {
        if (ehdr.e_ident[i] != 0) {
            return fail(err_out, "Unexpected non-zero ELF e_ident OSABI/padding byte");
        }
    }
    if (ehdr.e_type != ET_EXEC) {
        return fail(err_out, "ELF is not ET_EXEC");
    }
    if (ehdr.e_machine != EM_X86_64) {
        return fail(err_out, "ELF is not EM_X86_64");
    }
    if (ehdr.e_version != EV_CURRENT) {
        return fail(err_out, "Unsupported ELF header version");
    }
    if (ehdr.e_phoff < sizeof(Elf64_Ehdr) ||
        ehdr.e_phentsize < sizeof(Elf64_Phdr) ||
        ehdr.e_phnum == 0) {
        return fail(err_out, "Invalid ELF program header table metadata");
    }
    if (ehdr.e_phoff > file_size ||
        (uint64_t)ehdr.e_phnum > (file_size - ehdr.e_phoff) / (uint64_t)ehdr.e_phentsize) {
        return fail(err_out, "ELF program header table out of bounds");
    }

    /* Pass 1: validate all PT_LOAD segments and compute virtual span */
    uint64_t min_vaddr = UINT64_MAX;
    uint64_t max_vaddr = 0;
    uint32_t seg_count = 0;
    bool entry_valid = false;
    DvosKernelSegment seen_segs[DVOS_MAX_KERNEL_SEGMENTS];

    for (uint16_t i = 0; i < ehdr.e_phnum; i++) {
        uint64_t ph_off = ehdr.e_phoff + (uint64_t)i * (uint64_t)ehdr.e_phentsize;
        Elf64_Phdr phdr;
        memcpy(&phdr, buf + ph_off, sizeof(phdr));

        if (phdr.p_type != PT_LOAD) {
            continue;
        }
        if (phdr.p_filesz > phdr.p_memsz) {
            return fail(err_out, "ELF PT_LOAD has p_filesz > p_memsz");
        }
        if (phdr.p_memsz == 0) {
            continue;
        }
        if (phdr.p_align != 0 && (phdr.p_align & (phdr.p_align - 1ULL)) != 0) {
            return fail(err_out, "ELF PT_LOAD p_align is not a power of two");
        }
        if (phdr.p_offset > file_size || phdr.p_filesz > file_size - phdr.p_offset) {
            return fail(err_out, "ELF PT_LOAD file data out of bounds");
        }
        if (phdr.p_vaddr < KERNEL_VIRT_BASE) {
            return fail(err_out, "ELF PT_LOAD vaddr below KERNEL_VIRT_BASE");
        }
        if (phdr.p_vaddr > UINT64_MAX - phdr.p_memsz) {
            return fail(err_out, "ELF PT_LOAD virtual range overflows uint64_t");
        }
        if (seg_count >= DVOS_MAX_KERNEL_SEGMENTS) {
            return fail(err_out, "ELF has too many PT_LOAD segments");
        }

        uint64_t seg_end = phdr.p_vaddr + phdr.p_memsz;
        if (seg_end > UINT64_MAX - (PAGE_SIZE_4K - 1ULL)) {
            return fail(err_out, "ELF PT_LOAD end alignment overflows uint64_t");
        }
        uint64_t seg_pg_start = phdr.p_vaddr & ~(PAGE_SIZE_4K - 1ULL);
        uint64_t seg_pg_end = (seg_end + (PAGE_SIZE_4K - 1ULL)) & ~(PAGE_SIZE_4K - 1ULL);

        /* Reject pairwise overlapping PT_LOAD segments and RX/RW 4 KiB page sharing (Finding 2.4). */
        for (uint32_t j = 0; j < seg_count; j++) {
            uint64_t other_start = seen_segs[j].vaddr;
            uint64_t other_end = other_start + seen_segs[j].memsz;
            if (phdr.p_vaddr < other_end && seg_end > other_start) {
                return fail(err_out, "ELF PT_LOAD segments overlap");
            }
            uint64_t other_pg_start = other_start & ~(PAGE_SIZE_4K - 1ULL);
            uint64_t other_pg_end = (other_end + (PAGE_SIZE_4K - 1ULL)) & ~(PAGE_SIZE_4K - 1ULL);
            if (seg_pg_start < other_pg_end && seg_pg_end > other_pg_start) {
                bool both_wx = (((phdr.p_flags & PF_W) != 0) && ((seen_segs[j].flags & PF_X) != 0)) ||
                               (((phdr.p_flags & PF_X) != 0) && ((seen_segs[j].flags & PF_W) != 0));
                if (both_wx) {
                    return fail(err_out, "ELF PT_LOAD segments share a 4 KiB page with W+X");
                }
            }
        }
        seen_segs[seg_count].vaddr = phdr.p_vaddr;
        seen_segs[seg_count].memsz = phdr.p_memsz;
        seen_segs[seg_count].flags = phdr.p_flags;
        seen_segs[seg_count].reserved = 0;

        if (phdr.p_vaddr < min_vaddr) {
            min_vaddr = phdr.p_vaddr;
        }
        if (seg_end > max_vaddr) {
            max_vaddr = seg_end;
        }
        if ((phdr.p_flags & PF_X) != 0 &&
            ehdr.e_entry >= phdr.p_vaddr &&
            ehdr.e_entry < seg_end) {
            entry_valid = true;
        }
        seg_count++;
    }

    if (seg_count == 0) {
        return fail(err_out, "ELF contains no loadable PT_LOAD segments");
    }
    if (ehdr.e_entry < KERNEL_VIRT_BASE || !entry_valid) {
        return fail(err_out, "ELF entry point not inside executable PT_LOAD >= KERNEL_VIRT_BASE");
    }
    if (max_vaddr > UINT64_MAX - (PAGE_SIZE_4K - 1ULL)) {
        return fail(err_out, "ELF virtual span alignment overflows uint64_t");
    }

    uint64_t aligned_min = min_vaddr & ~(PAGE_SIZE_4K - 1ULL);
    uint64_t aligned_max = (max_vaddr + (PAGE_SIZE_4K - 1ULL)) & ~(PAGE_SIZE_4K - 1ULL);
    if (aligned_max <= aligned_min) {
        return fail(err_out, "ELF aligned span is empty");
    }

    uint64_t span_size = aligned_max - aligned_min;
    if (span_size > DVOS_MAX_KERNEL_SPAN_SIZE) {
        return fail(err_out, "ELF virtual span exceeds maximum allowed size");
    }
    uint64_t pages = span_size / PAGE_SIZE_4K;

    EFI_PHYSICAL_ADDRESS phys_base = 0;
    EFI_STATUS status = bs->AllocatePages(AllocateAnyPages, EfiLoaderData, pages, &phys_base);
    if (EFI_ERROR(status) || phys_base == 0) {
        return fail(err_out, "Failed to allocate EfiLoaderData span for KERNEL.ELF");
    }

    /* Zero entire span so .bss, inter-segment gaps, and partial pages are clean */
    memset((void *)(uintptr_t)phys_base, 0, (size_t)span_size);
    memset(out, 0, sizeof(*out));

    /* Pass 2: copy PT_LOAD contents preserving relative p_vaddr offsets */
    uint32_t out_idx = 0;
    for (uint16_t i = 0; i < ehdr.e_phnum; i++) {
        uint64_t ph_off = ehdr.e_phoff + (uint64_t)i * (uint64_t)ehdr.e_phentsize;
        Elf64_Phdr phdr;
        memcpy(&phdr, buf + ph_off, sizeof(phdr));

        if (phdr.p_type != PT_LOAD || phdr.p_memsz == 0) {
            continue;
        }
        if (out_idx >= DVOS_MAX_KERNEL_SEGMENTS) {
            (void)bs->FreePages(phys_base, pages);
            return fail(err_out, "ELF segment count mismatch during copy");
        }

        uint64_t rel_off = phdr.p_vaddr - aligned_min;
        if (rel_off > span_size || phdr.p_filesz > span_size - rel_off) {
            (void)bs->FreePages(phys_base, pages);
            return fail(err_out, "ELF PT_LOAD exceeds allocated span");
        }

        if (phdr.p_filesz > 0) {
            uint8_t *dst = (uint8_t *)(uintptr_t)phys_base + rel_off;
            memcpy(dst, buf + phdr.p_offset, (size_t)phdr.p_filesz);
        }

        out->segments[out_idx].vaddr = phdr.p_vaddr;
        out->segments[out_idx].memsz = phdr.p_memsz;
        out->segments[out_idx].flags = phdr.p_flags;
        out->segments[out_idx].reserved = 0;
        out_idx++;
    }

    if (out_idx != seg_count) {
        (void)bs->FreePages(phys_base, pages);
        return fail(err_out, "ELF segment count mismatch after copy");
    }

    out->phys_base = (uint64_t)phys_base;
    out->virt_base = aligned_min;
    out->size = span_size;
    out->entry_virt = ehdr.e_entry;
    out->seg_count = out_idx;
    return true;
}
