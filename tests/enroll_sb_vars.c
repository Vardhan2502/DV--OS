#include <stddef.h>
#include <stdint.h>
#include "uefi.h"
#include "serial.h"

/*
 * Test-only UEFI helper (never shipped in BOOTX64.EFI).
 * Enrolls \EFI\SB\db.auth, KEK.auth, and PK.auth into OVMF_VARS.secboot.4m.fd
 * using standard EFI_RUNTIME_SERVICES.SetVariable while firmware is in Setup Mode.
 */

typedef EFI_STATUS (EFIAPI *EfiSetVariableFn)(const CHAR16 *Name,
                                              const EFI_GUID *VendorGuid,
                                              uint32_t Attributes,
                                              UINTN DataSize,
                                              void *Data);

static const EFI_GUID EFI_GLOBAL_VARIABLE_GUID = {
    0x8be4df61, 0x93ca, 0x11d2, {0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c}
};

static const EFI_GUID EFI_IMAGE_SECURITY_DATABASE_GUID = {
    0xd719b2cb, 0x3d3a, 0x4596, {0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f}
};

#define EFI_VAR_ATTRS (0x00000001U | 0x00000002U | 0x00000004U | 0x00000020U)
/* NV | BS | RT | TIME_BASED_AUTHENTICATED_WRITE_ACCESS */

static int read_file(EFI_BOOT_SERVICES *bs, EFI_FILE_PROTOCOL *root,
                     const CHAR16 *path, void **out, UINTN *out_sz) {
    EFI_FILE_PROTOCOL *f = NULL;
    if (EFI_ERROR(root->Open(root, &f, path, EFI_FILE_MODE_READ, 0)) || !f) {
        return 0;
    }
    UINTN isz = 0;
    if (f->GetInfo(f, &EFI_FILE_INFO_ID, &isz, NULL) != EFI_BUFFER_TOO_SMALL) {
        (void)f->Close(f);
        return 0;
    }
    void *ib = NULL;
    if (EFI_ERROR(bs->AllocatePool(EfiLoaderData, isz, &ib)) || !ib) {
        (void)f->Close(f);
        return 0;
    }
    if (EFI_ERROR(f->GetInfo(f, &EFI_FILE_INFO_ID, &isz, ib))) {
        (void)bs->FreePool(ib);
        (void)f->Close(f);
        return 0;
    }
    UINTN fsz = (UINTN)((EFI_FILE_INFO *)ib)->FileSize;
    (void)bs->FreePool(ib);
    void *buf = NULL;
    if (fsz == 0 || EFI_ERROR(bs->AllocatePool(EfiLoaderData, fsz, &buf)) || !buf) {
        (void)f->Close(f);
        return 0;
    }
    UINTN got = fsz;
    if (EFI_ERROR(f->Read(f, &got, buf)) || got != fsz) {
        (void)bs->FreePool(buf);
        (void)f->Close(f);
        return 0;
    }
    (void)f->Close(f);
    *out = buf;
    *out_sz = fsz;
    return 1;
}

static int enroll_one(EFI_BOOT_SERVICES *bs, EFI_FILE_PROTOCOL *root,
                      EfiSetVariableFn set_var, const CHAR16 *path,
                      const CHAR16 *var_name, const EFI_GUID *guid) {
    void *buf = NULL;
    UINTN sz = 0;
    if (!read_file(bs, root, path, &buf, &sz)) {
        serial_puts("[ENROLL] FAIL: could not read auth file\n");
        return 0;
    }
    EFI_STATUS st = set_var(var_name, guid, EFI_VAR_ATTRS, sz, buf);
    (void)bs->FreePool(buf);
    if (EFI_ERROR(st)) {
        serial_puts("[ENROLL] FAIL: SetVariable returned ");
        serial_put_hex64(st);
        serial_puts("\n");
        return 0;
    }
    return 1;
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image_handle, EFI_SYSTEM_TABLE *st) {
    (void)serial_init();
    EFI_BOOT_SERVICES *bs = st->BootServices;
    EFI_RUNTIME_SERVICES *rt = st->RuntimeServices;
    if (bs->SetWatchdogTimer) (void)bs->SetWatchdogTimer(0, 0, 0, NULL);

    /* SetVariable is at offset 0x58 in EFI_RUNTIME_SERVICES */
    EfiSetVariableFn set_var = (EfiSetVariableFn)rt->SetVariable;
    EFI_LOADED_IMAGE_PROTOCOL *li = NULL;
    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *sfs = NULL;
    EFI_FILE_PROTOCOL *root = NULL;
    if (EFI_ERROR(bs->HandleProtocol(image_handle, &EFI_LOADED_IMAGE_PROTOCOL_GUID, (void **)&li)) ||
        EFI_ERROR(bs->HandleProtocol(li->DeviceHandle, &EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID, (void **)&sfs)) ||
        EFI_ERROR(sfs->OpenVolume(sfs, &root))) {
        serial_puts("[ENROLL] FAIL: ESP open failed\n");
        rt->ResetSystem(EfiResetShutdown, EFI_SUCCESS, 0, NULL);
    }

    int ok = 1;
    ok &= enroll_one(bs, root, set_var, u"\\EFI\\SB\\db.auth",  u"db",  &EFI_IMAGE_SECURITY_DATABASE_GUID);
    ok &= enroll_one(bs, root, set_var, u"\\EFI\\SB\\KEK.auth", u"KEK", &EFI_GLOBAL_VARIABLE_GUID);
    ok &= enroll_one(bs, root, set_var, u"\\EFI\\SB\\PK.auth",  u"PK",  &EFI_GLOBAL_VARIABLE_GUID);
    (void)root->Close(root);

    serial_puts(ok ? "[ENROLL] OK\n" : "[ENROLL] FAIL\n");
    rt->ResetSystem(EfiResetShutdown, EFI_SUCCESS, 0, NULL);
    for (;;) __asm__ volatile("cli\nhlt");
}
