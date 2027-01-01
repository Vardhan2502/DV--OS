#include <stdbool.h>
#include <stdint.h>
#include "bootinfo.h"
#include "memmap.h"
#include "serial.h"

extern __attribute__((noreturn)) void cpu_halt_forever(void);
extern uint64_t cpu_read_rip(void);
extern uint64_t cpu_read_rsp(void);
extern uint64_t cpu_read_rflags(void);
extern uint64_t cpu_read_cr0(void);
extern uint64_t cpu_read_cr3(void);
extern void cpu_write_cr3(uint64_t cr3);
extern uint64_t cpu_read_efer(void);

/* Kernel boot stage marker in .data (1 = linked, 2 = kmain entered) */
volatile uint32_t g_kmain_stage = 1U;
volatile uint64_t g_kmain_bootinfo_virt = 0;

static const char *pixel_format_name(uint32_t fmt) {
    switch (fmt) {
        case DVOS_PIXEL_RGBX:
            return "RGBX";
        case DVOS_PIXEL_BGRX:
            return "BGRX";
        case DVOS_PIXEL_BITMASK:
            return "BITMASK";
        case DVOS_PIXEL_BLT_ONLY:
            return "BLT_ONLY";
        default:
            return "UNKNOWN";
    }
}

void kmain(const BootInfo *info) {
    g_kmain_stage = 2U;
    g_kmain_bootinfo_virt = (uint64_t)(uintptr_t)info;

    (void)serial_init();
    serial_puts("[KMAIN] Entered higher-half kernel (SysV ABI, IF=0)\n");

    if (!info) {
        serial_puts("[KMAIN] FAIL: null BootInfo pointer\n");
        cpu_halt_forever();
    }

    if (info->magic != DVOS_BOOTINFO_MAGIC ||
        info->version != DVOS_BOOTINFO_VERSION ||
        info->struct_size != sizeof(BootInfo)) {
        serial_puts("[KMAIN] FAIL: invalid BootInfo header magic=");
        serial_put_hex64(info->magic);
        serial_puts(" ver=");
        serial_put_dec(info->version);
        serial_puts(" size=");
        serial_put_dec(info->struct_size);
        serial_puts("\n");
        cpu_halt_forever();
    }

    serial_puts("[KMAIN] BootInfo magic=");
    serial_put_hex64(info->magic);
    serial_puts(" ver=");
    serial_put_dec(info->version);
    serial_puts(" size=");
    serial_put_dec(info->struct_size);
    serial_puts("\n");

    serial_puts("[KMAIN] GOP: ");
    serial_put_dec(info->fb_width);
    serial_puts("x");
    serial_put_dec(info->fb_height);
    serial_puts(" pps=");
    serial_put_dec(info->fb_pixels_per_line);
    serial_puts(" fmt=");
    serial_puts(pixel_format_name(info->fb_pixel_format));
    serial_puts(" fb_phys=");
    serial_put_hex64(info->fb_phys_base);
    serial_puts(" fb_virt=");
    serial_put_hex64(info->fb_virt_base);
    serial_puts("\n");

    bool failed = false;

    if (info->fb_virt_base < info->mmio_base ||
        info->fb_virt_base >= info->stack_region_base) {
        serial_puts("[KMAIN] FAIL: fb_virt outside dedicated MMIO region\n");
        failed = true;
    }

    uint64_t entries = 0;
    if (info->memmap_virt < info->hhdm_base ||
        info->memmap_desc_size < 40ULL ||
        info->memmap_size < info->memmap_desc_size ||
        info->memmap_virt > UINT64_MAX - info->memmap_size) {
        serial_puts("[KMAIN] FAIL: invalid UEFI memory map metadata\n");
        failed = true;
    } else {
        const uint8_t *map_bytes = (const uint8_t *)(uintptr_t)info->memmap_virt;
        for (uint64_t off = 0; off <= info->memmap_size - info->memmap_desc_size; off += info->memmap_desc_size) {
            /* Touch descriptor type via HHDM to verify the full memory map range is readable */
            volatile uint32_t desc_type = *(const volatile uint32_t *)(map_bytes + off);
            (void)desc_type;
            entries++;
        }
        serial_puts("[KMAIN] MemMap: virt=");
        serial_put_hex64(info->memmap_virt);
        serial_puts(" size=");
        serial_put_dec(info->memmap_size);
        serial_puts(" desc_size=");
        serial_put_dec(info->memmap_desc_size);
        serial_puts(" entries=");
        serial_put_dec(entries);
        serial_puts("\n");
    }

    uint64_t rip = cpu_read_rip();
    uint64_t rsp = cpu_read_rsp();
    uint64_t rflags = cpu_read_rflags();
    bool if_zero = ((rflags & (1ULL << 9)) == 0);

    serial_puts("[KMAIN] RIP=");
    serial_put_hex64(rip);
    serial_puts(" RSP=");
    serial_put_hex64(rsp);
    serial_puts(" RFLAGS=");
    serial_put_hex64(rflags);
    serial_puts(if_zero ? " (IF=0)\n" : " (IF=1)\n");

    if (rip < KERNEL_VIRT_BASE) {
        serial_puts("[KMAIN] FAIL: RIP is below KERNEL_VIRT_BASE\n");
        failed = true;
    }
    uint64_t stack_usable_lo = info->boot_stack_slot_virt + KERNEL_STACK_GUARD_SIZE;
    if (rsp < stack_usable_lo || rsp >= info->boot_stack_top_virt) {
        serial_puts("[KMAIN] FAIL: RSP is outside usable 16 KiB bootstrap stack window\n");
        failed = true;
    }
    if (!if_zero) {
        serial_puts("[KMAIN] FAIL: RFLAGS.IF is unexpectedly set at kmain entry\n");
        failed = true;
    }

    serial_puts("[KMAIN] PML4=");
    serial_put_hex64(info->init_pml4_phys);
    serial_puts(" kernel=[");
    serial_put_hex64(info->kernel_phys_base);
    serial_puts("+");
    serial_put_hex64(info->kernel_size);
    serial_puts("] pt_pool=[");
    serial_put_hex64(info->pt_pool_phys_base);
    serial_puts("+");
    serial_put_hex64(info->pt_pool_size);
    serial_puts("] used=");
    serial_put_hex64(info->pt_pool_used);
    serial_puts("\n");

    serial_puts("[KMAIN] Stack: slot=");
    serial_put_hex64(info->boot_stack_slot_virt);
    serial_puts(" top=");
    serial_put_hex64(info->boot_stack_top_virt);
    serial_puts(" acpi_rsdp=");
    serial_put_hex64(info->acpi_rsdp_phys);
    serial_puts(" rev=");
    serial_put_dec(info->acpi_revision);
    serial_puts("\n");

    serial_puts("[KMAIN] SMBIOS: phys=");
    serial_put_hex64(info->smbios_phys);
    serial_puts(" ver=");
    serial_put_dec(info->smbios_version);
    serial_puts(" log_level=");
    serial_put_dec(info->log_level);
    serial_puts(" cfg_flags=");
    serial_put_hex64(info->config_flags);
    serial_puts("\n");

    /* Finding 2.7: verify cmdline is bounded and NUL-terminated before printing. */
    if (info->cmdline_len >= DVOS_CMDLINE_MAX ||
        info->cmdline[info->cmdline_len] != '\0') {
        serial_puts("[KMAIN] FAIL: invalid or non-terminated cmdline\n");
        failed = true;
    } else {
        serial_puts("[KMAIN] cmdline (len=");
        serial_put_dec(info->cmdline_len);
        serial_puts("): \"");
        serial_puts(info->cmdline);
        serial_puts("\"\n");
    }

    /* Drop the temporary PML4[0] identity trampoline cleanly (dedicated PDPT, HHDM unaffected). */
    bool wx_ok = true;
    uint64_t pml4_entry0 = 1ULL;
    if (info->init_pml4_phys != 0 && info->init_pml4_phys < info->hhdm_max_phys) {
        volatile uint64_t *pml4 = (volatile uint64_t *)(uintptr_t)(info->hhdm_base + info->init_pml4_phys);
        pml4[0] = 0;
        cpu_write_cr3(cpu_read_cr3());
        pml4_entry0 = pml4[0];
    } else {
        wx_ok = false;
    }

    uint64_t cr0 = cpu_read_cr0();
    uint64_t efer = cpu_read_efer();
    bool wp_on = (cr0 & (1ULL << 16)) != 0;
    bool nxe_on = (efer & (1ULL << 11)) != 0;
    serial_puts("[KMAIN] Security: CR0.WP=");
    serial_put_dec(wp_on ? 1ULL : 0ULL);
    serial_puts(" EFER.NXE=");
    serial_put_dec(nxe_on ? 1ULL : 0ULL);
    serial_puts(" PML4[0]=");
    serial_put_hex64(pml4_entry0);
    serial_puts("\n");
    if (!wx_ok || pml4_entry0 != 0 || !wp_on || !nxe_on) {
        serial_puts("[KMAIN] FAIL: W^X / trampoline drop invariant violated\n");
        failed = true;
    }

    if (failed) {
        serial_puts("[KMAIN] FAIL: Phase 1/1.5 invariants violated; halting.\n");
        cpu_halt_forever();
    }

    serial_puts("[KMAIN] Phase 1.5 handoff complete. Halting.\n");
    cpu_halt_forever();
}
