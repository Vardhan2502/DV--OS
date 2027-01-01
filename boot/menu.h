#pragma once
#include "uefi.h"

/* Single-version fail-closed recovery screen: [R] Reboot, [H] Halt (no menu bypass). */
__attribute__((noreturn)) void dvos_recovery_screen(EFI_SYSTEM_TABLE *st,
                                                    EFI_BOOT_SERVICES *bs,
                                                    const char *reason);
