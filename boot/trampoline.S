.intel_syntax noprefix
.text

/*
 * Enable CR0.WP (bit 16) and IA32_EFER.NXE (MSR 0xC0000080, bit 11).
 * Must be called only after confirming CPUID.80000001H:EDX.NX == 1.
 */
.global dvos_enable_nx_and_wp
dvos_enable_nx_and_wp:
    mov rax, cr0
    or rax, 0x10000
    mov cr0, rax
    mov ecx, 0xC0000080
    rdmsr
    or eax, 0x800
    wrmsr
    ret

/*
 * MS x64 ABI -> System V AMD64 ABI CR3 switch & higher-half jump trampoline.
 *   void dvos_jump_to_kernel(uint64_t pml4_phys,       // rcx
 *                            uint64_t stack_top_virt,  // rdx
 *                            uint64_t entry_virt,      // r8
 *                            uint64_t boot_info_virt); // r9
 *
 * Zero memory accesses occur between `mov cr3, rcx` and `call r8`.
 * Dedicated PML4[0] tree identity-maps BOOTX64.EFI as executable during CR3 load,
 * then kmain clears PML4[0] and reloads CR3.
 */
.global dvos_jump_to_kernel
dvos_jump_to_kernel:
    cli
    mov cr3, rcx
    mov rsp, rdx
    and rsp, -16
    xor rbp, rbp
    mov rdi, r9
    call r8
.Lhalt:
    cli
    hlt
    jmp .Lhalt
