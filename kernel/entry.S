.intel_syntax noprefix
.section .text.entry, "ax", @progbits
.global _start
.type _start, @function
.extern kmain

// SysV AMD64 kernel entry point.
// Expects rdi = const BootInfo *info (HHDM virtual pointer).
// Aligns RSP to 16 bytes before calling kmain so kmain enters with RSP % 16 == 8.
_start:
    xor rbp, rbp
    and rsp, -16
    call kmain
.Lentry_halt:
    cli
    hlt
    jmp .Lentry_halt
