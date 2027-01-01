#pragma once

#if defined(__ASSEMBLER__)
#define _DVOS_U64(x) x
#else
#include <stdint.h>
#define _DVOS_U64(x) x##ULL
#endif

/* User-approved canonical higher-half virtual memory layout (PML4-slot aligned) */
#define HHDM_BASE               _DVOS_U64(0xFFFF800000000000) /* PML4 256..271 (8 TiB headroom) */
#define MMIO_BASE               _DVOS_U64(0xFFFF900000000000) /* PML4 288 (512 GiB) */
#define KERNEL_STACK_BASE       _DVOS_U64(0xFFFFA00000000000) /* PML4 320 (512 GiB) */
#define KERNEL_HEAP_BASE        _DVOS_U64(0xFFFFC00000000000) /* PML4 384 (Phase 5 reservation) */
#define KERNEL_VIRT_BASE        _DVOS_U64(0xFFFFFFFF80000000) /* PML4 511, PDPT 510 (-mcmodel=kernel) */

/* Page sizes */
#define PAGE_SIZE_4K            _DVOS_U64(0x1000)
#define PAGE_SIZE_2M            _DVOS_U64(0x200000)
#define PML4_SLOT_SIZE          _DVOS_U64(0x8000000000)       /* 512 GiB */

/* Kernel bootstrap stack geometry (fixed, non-growing, guarded both sides) */
#define KERNEL_STACK_USABLE_SIZE _DVOS_U64(0x4000)            /* 16 KiB */
#define KERNEL_STACK_GUARD_SIZE  _DVOS_U64(0x1000)            /* 4 KiB each side */
#define KERNEL_STACK_SLOT_SIZE   _DVOS_U64(0x6000)            /* 24 KiB total slot */

/* 4-level x86_64 paging entry flags (PTE_NX requires IA32_EFER.NXE=1). */
#define PTE_PRESENT             (_DVOS_U64(1) << 0)
#define PTE_WRITABLE            (_DVOS_U64(1) << 1)
#define PTE_PWT                 (_DVOS_U64(1) << 3)
#define PTE_PCD                 (_DVOS_U64(1) << 4)
#define PTE_PS                  (_DVOS_U64(1) << 7)
#define PTE_NX                  (_DVOS_U64(1) << 63)
#define PTE_ADDR_MASK           _DVOS_U64(0x000FFFFFFFFFF000)

#if !defined(__ASSEMBLER__)

#define DVOS_IS_CANONICAL_HIGH(addr) (((addr) >> 47) == 0x1FFFFULL)
#define DVOS_PML4_INDEX(addr)        (((addr) >> 39) & 0x1FFULL)

_Static_assert(DVOS_IS_CANONICAL_HIGH(HHDM_BASE), "HHDM_BASE must be canonical higher-half");
_Static_assert(DVOS_IS_CANONICAL_HIGH(MMIO_BASE), "MMIO_BASE must be canonical higher-half");
_Static_assert(DVOS_IS_CANONICAL_HIGH(KERNEL_STACK_BASE), "KERNEL_STACK_BASE must be canonical higher-half");
_Static_assert(DVOS_IS_CANONICAL_HIGH(KERNEL_HEAP_BASE), "KERNEL_HEAP_BASE must be canonical higher-half");
_Static_assert(DVOS_IS_CANONICAL_HIGH(KERNEL_VIRT_BASE), "KERNEL_VIRT_BASE must be canonical higher-half");

_Static_assert((HHDM_BASE & (PML4_SLOT_SIZE - 1)) == 0, "HHDM_BASE must be 512 GiB aligned");
_Static_assert((MMIO_BASE & (PML4_SLOT_SIZE - 1)) == 0, "MMIO_BASE must be 512 GiB aligned");
_Static_assert((KERNEL_STACK_BASE & (PML4_SLOT_SIZE - 1)) == 0, "KERNEL_STACK_BASE must be 512 GiB aligned");
_Static_assert((KERNEL_HEAP_BASE & (PML4_SLOT_SIZE - 1)) == 0, "KERNEL_HEAP_BASE must be 512 GiB aligned");

_Static_assert(DVOS_PML4_INDEX(HHDM_BASE) == 256, "HHDM_BASE expected at PML4 slot 256");
_Static_assert(DVOS_PML4_INDEX(MMIO_BASE) == 288, "MMIO_BASE expected at PML4 slot 288");
_Static_assert(DVOS_PML4_INDEX(KERNEL_STACK_BASE) == 320, "KERNEL_STACK_BASE expected at PML4 slot 320");
_Static_assert(DVOS_PML4_INDEX(KERNEL_HEAP_BASE) == 384, "KERNEL_HEAP_BASE expected at PML4 slot 384");
_Static_assert(DVOS_PML4_INDEX(KERNEL_VIRT_BASE) == 511, "KERNEL_VIRT_BASE expected at PML4 slot 511");

_Static_assert(HHDM_BASE < MMIO_BASE, "HHDM_BASE must precede MMIO_BASE");
_Static_assert(MMIO_BASE < KERNEL_STACK_BASE, "MMIO_BASE must precede KERNEL_STACK_BASE");
_Static_assert(KERNEL_STACK_BASE < KERNEL_HEAP_BASE, "KERNEL_STACK_BASE must precede KERNEL_HEAP_BASE");
_Static_assert(KERNEL_HEAP_BASE < KERNEL_VIRT_BASE, "KERNEL_HEAP_BASE must precede KERNEL_VIRT_BASE");

_Static_assert((KERNEL_STACK_GUARD_SIZE + KERNEL_STACK_USABLE_SIZE + KERNEL_STACK_GUARD_SIZE) == KERNEL_STACK_SLOT_SIZE,
               "Kernel stack slot geometry mismatch");

#endif /* !defined(__ASSEMBLER__) */
