#include "menu.h"
#include "log.h"

__attribute__((noreturn)) void dvos_recovery_screen(EFI_SYSTEM_TABLE *st,
                                                    EFI_BOOT_SERVICES *bs,
                                                    const char *reason) {
    boot_log_msg(DVOS_LOG_ERROR, "[BOOT][ERROR] ");
    boot_log_msg(DVOS_LOG_ERROR, reason ? reason : "Unknown boot error");
    boot_log_msg(DVOS_LOG_ERROR, "\n");

    boot_con_clear();
    boot_con_set_attr(EFI_TEXT_ATTR(EFI_LIGHTRED, EFI_BLACK));
    boot_con_puts("========================================\n");
    boot_con_puts("  DV--OS Boot Failure / Recovery Screen\n");
    boot_con_puts("========================================\n\n");
    boot_con_set_attr(EFI_TEXT_ATTR(EFI_WHITE, EFI_BLACK));
    boot_con_puts("Reason: ");
    boot_con_puts(reason ? reason : "Unknown boot error");
    boot_con_puts("\n\n");
    boot_con_set_attr(EFI_TEXT_ATTR(EFI_YELLOW, EFI_BLACK));
    boot_con_puts("[R] Reboot   [H] Halt\n");
    boot_con_set_attr(EFI_TEXT_ATTR(EFI_LIGHTGRAY, EFI_BLACK));

    if (!st || !st->ConIn || !st->ConIn->ReadKeyStroke || !bs || !bs->Stall) {
        __asm__ volatile("cli\n1:\nhlt\njmp 1b");
        __builtin_unreachable();
    }

    for (;;) {
        EFI_INPUT_KEY key;
        if (st->ConIn->ReadKeyStroke(st->ConIn, &key) == EFI_SUCCESS) {
            CHAR16 c = key.UnicodeChar;
            if (c == 'r' || c == 'R') {
                if (st->RuntimeServices && st->RuntimeServices->ResetSystem) {
                    st->RuntimeServices->ResetSystem(EfiResetCold, EFI_SUCCESS, 0, NULL);
                }
                __asm__ volatile("cli\n1:\nhlt\njmp 1b");
                __builtin_unreachable();
            }
            if (c == 'h' || c == 'H') {
                boot_con_puts("\nSystem halted.\n");
                __asm__ volatile("cli\n1:\nhlt\njmp 1b");
                __builtin_unreachable();
            }
        }
        (void)bs->Stall(50000ULL);
    }
}
