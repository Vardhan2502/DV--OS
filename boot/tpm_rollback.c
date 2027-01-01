#include "tpm_rollback.h"

static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           ((uint32_t)p[3]);
}

static uint16_t get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint64_t get_be64(const uint8_t *p) {
    return ((uint64_t)get_be32(p) << 32) | (uint64_t)get_be32(p + 4);
}

bool dvos_tpm_read_min_version(EFI_BOOT_SERVICES *bs, uint64_t *out_min_version, const char **out_err) {
    if (!bs || !bs->LocateProtocol || !out_min_version) {
        if (out_err) *out_err = "Invalid arguments to dvos_tpm_read_min_version";
        return false;
    }
    *out_min_version = 0;

    EFI_TCG2_PROTOCOL *tcg2 = NULL;
    EFI_STATUS st = bs->LocateProtocol(&EFI_TCG2_PROTOCOL_GUID, NULL, (void **)&tcg2);
    if (EFI_ERROR(st) || !tcg2 || !tcg2->SubmitCommand) {
        if (out_err) *out_err = "TPM 2.0 EFI_TCG2_PROTOCOL unavailable";
        return false;
    }

    /* TPM2_NV_Read (0x0000014E) with TPM_ST_SESSIONS / TPM_RS_PW (empty auth) on NV index. */
    uint8_t cmd[35];
    put_be16(cmd + 0,  0x8002U);                    /* TPM_ST_SESSIONS */
    put_be32(cmd + 2,  (uint32_t)sizeof(cmd));      /* commandSize = 35 */
    put_be32(cmd + 6,  0x0000014EU);                /* TPM_CC_NV_Read */
    put_be32(cmd + 10, DVOS_TPM_ROLLBACK_NV_INDEX); /* authHandle = nvIndex */
    put_be32(cmd + 14, DVOS_TPM_ROLLBACK_NV_INDEX); /* nvIndex */
    put_be32(cmd + 18, 9U);                         /* authorizationSize */
    put_be32(cmd + 22, 0x40000009U);                /* TPM_RS_PW */
    put_be16(cmd + 26, 0U);                         /* nonceSize */
    cmd[28] = 0U;                                   /* sessionAttributes */
    put_be16(cmd + 29, 0U);                         /* hmacSize */
    put_be16(cmd + 31, 8U);                         /* size = 8 bytes (uint64_t counter) */
    put_be16(cmd + 33, 0U);                         /* offset = 0 */

    uint8_t resp[64];
    for (size_t i = 0; i < sizeof(resp); i++) {
        resp[i] = 0;
    }

    st = tcg2->SubmitCommand(tcg2, (uint32_t)sizeof(cmd), cmd, (uint32_t)sizeof(resp), resp);
    if (EFI_ERROR(st)) {
        if (out_err) *out_err = "TPM2_NV_Read SubmitCommand failed";
        return false;
    }

    uint16_t tag = get_be16(resp + 0);
    uint32_t resp_size = get_be32(resp + 2);
    uint32_t rc = get_be32(resp + 6);
    if (rc != 0U) {
        if (out_err) *out_err = "TPM2_NV_Read returned error code";
        return false;
    }
    if (tag != 0x8002U || resp_size < 24U || resp_size > sizeof(resp)) {
        if (out_err) *out_err = "TPM2_NV_Read malformed response";
        return false;
    }

    uint32_t param_size = get_be32(resp + 10);
    uint16_t data_size = get_be16(resp + 14);
    if (param_size < 10U || param_size > (resp_size - 14U) ||
        data_size != 8U || (16U + data_size) > resp_size) {
        if (out_err) *out_err = "TPM2_NV_Read unexpected NV counter size";
        return false;
    }

    *out_min_version = get_be64(resp + 16);
    return true;
}
