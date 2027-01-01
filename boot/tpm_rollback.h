#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "uefi.h"

#define DVOS_TPM_ROLLBACK_NV_INDEX 0x01800010U

/*
 * Reads an 8-byte big-endian uint64_t monotonic counter from TPM 2.0 NV index
 * DVOS_TPM_ROLLBACK_NV_INDEX via EFI_TCG2_PROTOCOL.SubmitCommand.
 * Returns true on success with *out_min_version set; false on any error.
 */
bool dvos_tpm_read_min_version(EFI_BOOT_SERVICES *bs, uint64_t *out_min_version, const char **out_err);
