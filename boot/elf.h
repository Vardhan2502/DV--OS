#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "uefi.h"

#define ELFCLASS64   2U
#define ELFDATA2LSB  1U
#define EV_CURRENT   1U
#define ET_EXEC      2U
#define EM_X86_64    62U
#define PT_LOAD      1U

#define PF_X         1U
#define PF_W         2U
#define PF_R         4U

#define DVOS_MAX_KERNEL_SEGMENTS 16U

typedef struct {
    uint8_t  e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} Elf64_Ehdr;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} Elf64_Phdr;

_Static_assert(sizeof(Elf64_Ehdr) == 64, "Elf64_Ehdr size mismatch");
_Static_assert(sizeof(Elf64_Phdr) == 56, "Elf64_Phdr size mismatch");

typedef struct {
    uint64_t vaddr;
    uint64_t memsz;
    uint32_t flags;
    uint32_t reserved;
} DvosKernelSegment;

typedef struct {
    uint64_t          phys_base;
    uint64_t          virt_base;
    uint64_t          size;
    uint64_t          entry_virt;
    uint32_t          seg_count;
    uint32_t          reserved;
    DvosKernelSegment segments[DVOS_MAX_KERNEL_SEGMENTS];
} DvosLoadedKernel;

bool dvos_load_kernel_elf(EFI_BOOT_SERVICES *bs,
                          const uint8_t *buf,
                          uint64_t file_size,
                          DvosLoadedKernel *out,
                          const char **err_out);
