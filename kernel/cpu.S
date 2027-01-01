.intel_syntax noprefix
.text

.global cpu_halt_forever
.type cpu_halt_forever, @function
cpu_halt_forever:
    cli
.Lhalt_loop:
    hlt
    jmp .Lhalt_loop

.global cpu_read_rip
.type cpu_read_rip, @function
cpu_read_rip:
    lea rax, [rip]
    ret

.global cpu_read_rsp
.type cpu_read_rsp, @function
cpu_read_rsp:
    mov rax, rsp
    ret

.global cpu_read_rflags
.type cpu_read_rflags, @function
cpu_read_rflags:
    pushfq
    pop rax
    ret

.global cpu_read_cr0
.type cpu_read_cr0, @function
cpu_read_cr0:
    mov rax, cr0
    ret

.global cpu_read_cr3
.type cpu_read_cr3, @function
cpu_read_cr3:
    mov rax, cr3
    ret

.global cpu_write_cr3
.type cpu_write_cr3, @function
cpu_write_cr3:
    mov cr3, rdi
    ret

.global cpu_read_efer
.type cpu_read_efer, @function
cpu_read_efer:
    mov ecx, 0xC0000080
    rdmsr
    shl rdx, 32
    or rax, rdx
    ret
