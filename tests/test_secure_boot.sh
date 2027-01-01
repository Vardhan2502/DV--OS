#!/usr/bin/env bash
set -euo pipefail

# Tests Finding 1.1: Real UEFI Secure Boot with OVMF_CODE.secboot.4m.fd (q35,smm=on).
# Generates ephemeral PK/KEK/db keys + Ed25519 config key in /tmp (deleted on exit).
# Verifies:
#   1. Signed BOOTX64.EFI + signed dvos.cfg -> PASS (boots to higher-half kmain)
#   2. Unsigned BOOTX64.EFI                -> REJECTED by OVMF (no [BOOT], no [KMAIN])
#   3. 1-byte-modified signed BOOTX64.EFI  -> REJECTED by OVMF (no [BOOT], no [KMAIN])

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

TMP_DIR="$(mktemp -d /tmp/dvos-sb-test.XXXXXX)"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

SB_VARS="$TMP_DIR/OVMF_VARS.secboot.4m.fd"
OVMF_SB_CODE="/usr/share/edk2/x64/OVMF_CODE.secboot.4m.fd"
OVMF_VARS_SRC="/usr/share/edk2/x64/OVMF_VARS.4m.fd"
ENROLL_ESP="$TMP_DIR/enroll_esp"
TEST_ESP="$TMP_DIR/test_esp"
CFG_PRIV="$TMP_DIR/ed25519.pem"
CFG_PUB_HDR="$TMP_DIR/pubkey.h"

echo "=== Generating ephemeral Secure Boot PK/KEK/db + Ed25519 keys in $TMP_DIR ==="
GUID="$(cat /proc/sys/kernel/random/uuid)"
for name in PK KEK db; do
    openssl req -new -x509 -newkey rsa:2048 -nodes \
        -keyout "$TMP_DIR/$name.key" -out "$TMP_DIR/$name.crt" \
        -days 1 -subj "/CN=DVOS-Test-$name/" >/dev/null 2>&1
    cert-to-efi-sig-list -g "$GUID" "$TMP_DIR/$name.crt" "$TMP_DIR/$name.esl"
done
sign-efi-sig-list -k "$TMP_DIR/PK.key"  -c "$TMP_DIR/PK.crt"  PK  "$TMP_DIR/PK.esl"  "$TMP_DIR/PK.auth"  >/dev/null
sign-efi-sig-list -k "$TMP_DIR/PK.key"  -c "$TMP_DIR/PK.crt"  KEK "$TMP_DIR/KEK.esl" "$TMP_DIR/KEK.auth" >/dev/null
sign-efi-sig-list -k "$TMP_DIR/KEK.key" -c "$TMP_DIR/KEK.crt" db  "$TMP_DIR/db.esl"  "$TMP_DIR/db.auth"  >/dev/null

python3 tools/sign_cfg.py keygen --priv "$CFG_PRIV" --pub-header "$CFG_PUB_HDR"

echo "=== Building test-only Secure Boot enrollment EFI helper ==="
clang -target x86_64-unknown-windows -std=c11 -O2 -Wall -Wextra -Werror \
    -ffreestanding -fno-builtin -fno-stack-protector -mno-stack-arg-probe -mgeneral-regs-only \
    -Iinclude -Iboot -c tests/enroll_sb_vars.c -o "$TMP_DIR/enroll.obj"
clang -target x86_64-unknown-windows -std=c11 -O2 -ffreestanding -fno-builtin \
    -fno-stack-protector -mno-stack-arg-probe -mgeneral-regs-only \
    -c boot/memops.c -o "$TMP_DIR/memops.obj"
mkdir -p "$ENROLL_ESP/EFI/BOOT" "$ENROLL_ESP/EFI/SB"
lld-link /subsystem:efi_application /entry:efi_main /nodefaultlib \
    /out:"$ENROLL_ESP/EFI/BOOT/BOOTX64.EFI" "$TMP_DIR/enroll.obj" "$TMP_DIR/memops.obj"
cp "$TMP_DIR/PK.auth" "$TMP_DIR/KEK.auth" "$TMP_DIR/db.auth" "$ENROLL_ESP/EFI/SB/"
cp "$OVMF_VARS_SRC" "$SB_VARS"

echo "=== Enrolling PK/KEK/db into ephemeral OVMF_VARS.secboot.4m.fd ==="
set +e
ENROLL_OUT="$(timeout 15 qemu-system-x86_64 \
    -machine q35,smm=on -cpu max -m 512M -net none \
    -global driver=cfi.pflash01,property=secure,value=on \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_SB_CODE" \
    -drive if=pflash,format=raw,file="$SB_VARS" \
    -drive if=none,id=esp,format=raw,file="fat:ro:$ENROLL_ESP",readonly=on \
    -device virtio-blk-pci,drive=esp,bootindex=1 \
    -no-reboot -no-shutdown -serial file:/dev/stdout -display none 2>&1 | tr -d '\r')"
set -e
if ! grep -Fq "[ENROLL] OK" <<< "$ENROLL_OUT"; then
    echo "FAIL: Secure Boot variable enrollment failed" >&2
    echo "$ENROLL_OUT" >&2
    exit 1
fi
echo "PASS: PK/KEK/db enrolled (User Mode + Secure Boot active)"

echo "=== Building signed BOOTX64.EFI + signed dvos.cfg ==="
make clean >/dev/null
make PUBKEY_HEADER="$CFG_PUB_HDR" CFG_SIGN_KEY="$CFG_PRIV" \
    SB_KEY="$TMP_DIR/db.key" SB_CERT="$TMP_DIR/db.crt" all >/dev/null
sbverify --cert "$TMP_DIR/db.crt" build/esp/EFI/BOOT/BOOTX64.EFI >/dev/null
mkdir -p "$TEST_ESP"
cp -r build/esp/* "$TEST_ESP/"

run_sb_qemu() {
    local secs="$1"
    local out=""
    set +e
    out="$(timeout "$secs" qemu-system-x86_64 \
        -machine q35,smm=on -cpu max -m 512M -net none \
        -global driver=cfi.pflash01,property=secure,value=on \
        -drive if=pflash,format=raw,readonly=on,file="$OVMF_SB_CODE" \
        -drive if=pflash,format=raw,file="$SB_VARS" \
        -drive if=none,id=esp,format=raw,file="fat:ro:$TEST_ESP",readonly=on \
        -device virtio-blk-pci,drive=esp,bootindex=1 \
        -no-reboot -no-shutdown -serial file:/dev/stdout -display none 2>/dev/null | tr -d '\r')"
    set -e
    QEMU_OUT="$out"
}

echo "=== Case 1: Signed BOOTX64.EFI + signed dvos.cfg -> PASS ==="
run_sb_qemu 7
if ! grep -Fq "[KMAIN] Phase 1.5 handoff complete. Halting." <<< "$QEMU_OUT"; then
    echo "FAIL [case1]: signed bootloader did not reach kmain" >&2
    echo "$QEMU_OUT" >&2
    exit 1
fi
echo "PASS: case1"

echo "=== Case 2: Unsigned BOOTX64.EFI -> REJECTED by OVMF ==="
cp build/BOOTX64.EFI "$TEST_ESP/EFI/BOOT/BOOTX64.EFI"
run_sb_qemu 6
if grep -Eq "\[BOOT\]|\[KMAIN\]" <<< "$QEMU_OUT"; then
    echo "FAIL [case2]: unsigned BOOTX64.EFI executed!" >&2
    echo "$QEMU_OUT" >&2
    exit 1
fi
echo "PASS: case2 (unsigned bootloader blocked)"

echo "=== Case 3: 1-byte-modified signed BOOTX64.EFI -> REJECTED by OVMF ==="
cp build/esp/EFI/BOOT/BOOTX64.EFI "$TEST_ESP/EFI/BOOT/BOOTX64.EFI"
python3 -c 'p="'"$TEST_ESP/EFI/BOOT/BOOTX64.EFI"'"; b=bytearray(open(p,"rb").read()); b[0x1100]^=0xFF; open(p,"wb").write(b)'
run_sb_qemu 6
if grep -Eq "\[BOOT\]|\[KMAIN\]" <<< "$QEMU_OUT"; then
    echo "FAIL [case3]: tampered signed BOOTX64.EFI executed!" >&2
    echo "$QEMU_OUT" >&2
    exit 1
fi
echo "PASS: case3 (tampered signed bootloader blocked)"

echo "ALL UEFI SECURE BOOT TESTS PASSED (3/3)"
