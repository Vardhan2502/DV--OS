#!/usr/bin/env bash
set -euo pipefail

# Single-version strict bootloader tests (Monocypher Ed25519 + SHA-512 + W^X + no menu/fallback).
# Generates an ephemeral Ed25519 keypair in /tmp outside the repo (deleted on exit).

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

KEY_DIR="$(mktemp -d /tmp/dvos-ed25519-test.XXXXXX)"
PRIV_KEY="$KEY_DIR/test_ed25519.pem"
PUB_HDR="$KEY_DIR/test_pubkey.h"
CFG_PATH="build/esp/EFI/DVOS/dvos.cfg"
SIG_PATH="build/esp/EFI/DVOS/dvos.cfg.sig"
KERN_PATH="build/esp/EFI/DVOS/KERNEL.ELF"
CFG_BAK="$KEY_DIR/dvos.cfg.bak"
SIG_BAK="$KEY_DIR/dvos.cfg.sig.bak"
KERN_BAK="$KEY_DIR/KERNEL.ELF.bak"

cleanup() {
    rm -rf "$KEY_DIR"
}
trap cleanup EXIT

QEMU_ARGS=(
    -machine q35 -cpu max -m 512M -net none
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.4m.fd
    -drive if=pflash,format=raw,file=build/OVMF_VARS.4m.fd
    -drive if=none,id=esp,format=raw,file=fat:ro:build/esp,readonly=on
    -device virtio-blk-pci,drive=esp,bootindex=1
    -no-reboot -no-shutdown -serial file:/dev/stdout -display none
)

run_qemu() {
    local secs="$1"
    local out=""
    set +e
    out="$(timeout "$secs" qemu-system-x86_64 "${QEMU_ARGS[@]}" 2>/dev/null | tr -d '\r')"
    local rc=$?
    set -e
    if [[ "$rc" -ne 124 && "$rc" -ne 0 ]]; then
        echo "FAIL: qemu exited unexpectedly with status $rc" >&2
        exit 1
    fi
    QEMU_OUT="$out"
}

assert_contains() {
    if ! grep -Fq "$1" <<< "$QEMU_OUT"; then
        echo "FAIL [$2]: expected output to contain: $1" >&2
        echo "$QEMU_OUT" >&2
        exit 1
    fi
}

assert_not_contains() {
    if grep -Fq "$1" <<< "$QEMU_OUT"; then
        echo "FAIL [$2]: expected output NOT to contain: $1" >&2
        echo "$QEMU_OUT" >&2
        exit 1
    fi
}

restore_valid() {
    cp "$CFG_BAK" "$CFG_PATH"
    cp "$SIG_BAK" "$SIG_PATH"
    cp "$KERN_BAK" "$KERN_PATH"
}

echo "=== Generating ephemeral offline Ed25519 keypair outside repo ==="
python3 tools/sign_cfg.py keygen --priv "$PRIV_KEY" --pub-header "$PUB_HDR"

echo "=== Build single strict bootloader with pinned public key + signed dvos.cfg ==="
make clean >/dev/null
make PUBKEY_HEADER="$PUB_HDR" CFG_SIGN_KEY="$PRIV_KEY" inspect >/dev/null
cp "$CFG_PATH" "$CFG_BAK"
cp "$SIG_PATH" "$SIG_BAK"
cp "$KERN_PATH" "$KERN_BAK"

echo "=== Case 1: Valid signed config + matching kernel SHA-512 ==="
run_qemu 6
assert_contains "cfg_flags=0x0000000000000015" "case1"
assert_contains "[KMAIN] Security: CR0.WP=1 EFER.NXE=1 PML4[0]=0x0000000000000000" "case1"
assert_contains "[KMAIN] Phase 1.5 handoff complete. Halting." "case1"
assert_not_contains "Verbose Debug" "case1"
assert_not_contains "Auto-booting" "case1"
assert_not_contains "Keys: [Up/Down]" "case1"
assert_not_contains "ExitBootServices succeeded" "case1"
echo "PASS: case1"

echo "=== Case 2: Changed config (1 byte modified) rejected ==="
restore_valid
printf ' ' >> "$CFG_PATH"
run_qemu 5
assert_contains "dvos.cfg Ed25519 signature verification failed" "case2"
assert_not_contains "[M] Return to Menu" "case2"
assert_not_contains "[KMAIN]" "case2"
echo "PASS: case2"

echo "=== Case 3: Missing signature rejected ==="
restore_valid
rm -f "$SIG_PATH"
run_qemu 5
assert_contains "Valid 64-byte dvos.cfg.sig is required" "case3"
assert_not_contains "[M] Return to Menu" "case3"
assert_not_contains "[KMAIN]" "case3"
echo "PASS: case3"

echo "=== Case 4: Wrong signature (1 byte flipped) rejected ==="
restore_valid
python3 -c 'p="'"$SIG_PATH"'"; b=bytearray(open(p,"rb").read()); b[0]^=0xFF; open(p,"wb").write(b)'
run_qemu 5
assert_contains "dvos.cfg Ed25519 signature verification failed" "case4"
assert_not_contains "[M] Return to Menu" "case4"
assert_not_contains "[KMAIN]" "case4"
echo "PASS: case4"

echo "=== Case 5: Truncated signature (63 bytes) rejected ==="
restore_valid
python3 -c 'p="'"$SIG_PATH"'"; b=open(p,"rb").read()[:63]; open(p,"wb").write(b)'
run_qemu 5
assert_contains "Valid 64-byte dvos.cfg.sig is required" "case5"
assert_not_contains "[KMAIN]" "case5"
echo "PASS: case5"

echo "=== Case 6: Changed kernel (1 byte flipped) rejected by SHA-512 ==="
restore_valid
python3 -c 'p="'"$KERN_PATH"'"; b=bytearray(open(p,"rb").read()); b[-1]^=0x01; open(p,"wb").write(b)'
run_qemu 5
assert_contains "Kernel SHA-512 integrity check failed" "case6"
assert_not_contains "[M] Return to Menu" "case6"
assert_not_contains "[KMAIN]" "case6"
echo "PASS: case6"

echo "=== Case 7: Signed config missing sha512 (with require_sha512=0) rejected ==="
restore_valid
sed 's/^require_sha512=.*/require_sha512=0/; /^sha512=/d' "$CFG_BAK" > "$CFG_PATH"
python3 tools/sign_cfg.py sign --priv "$PRIV_KEY" --cfg "$CFG_PATH" --out "$SIG_PATH" >/dev/null
run_qemu 5
assert_contains "Kernel SHA-512 required but missing" "case7"
assert_not_contains "[M] Return to Menu" "case7"
assert_not_contains "[KMAIN]" "case7"
echo "PASS: case7"

echo "=== Case 8: Signed malformed config rejected ==="
restore_valid
printf "[boot]\ngarbage_without_equals\n" > "$CFG_PATH"
python3 tools/sign_cfg.py sign --priv "$PRIV_KEY" --cfg "$CFG_PATH" --out "$SIG_PATH" >/dev/null
run_qemu 5
assert_contains "missing '=' in dvos.cfg" "case8"
assert_not_contains "[M] Return to Menu" "case8"
assert_not_contains "[KMAIN]" "case8"
echo "PASS: case8"

echo "=== Case 9: Default all-zero public key fails closed ==="
make clean >/dev/null
make inspect >/dev/null
restore_valid
run_qemu 5
assert_contains "No trusted Ed25519 public key configured" "case9"
assert_not_contains "[KMAIN]" "case9"
echo "PASS: case9"

echo "ALL SINGLE-VERSION SIGNED BOOT TESTS PASSED (9/9)"
