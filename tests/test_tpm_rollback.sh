#!/usr/bin/env bash
set -euo pipefail

# Tests Finding 6.1: TPM 2.0 NV monotonic counter anti-rollback via swtpm + QEMU.
# Uses an ephemeral Ed25519 keypair and swtpm state dir outside the repo (deleted on exit).

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

TMP_DIR="$(mktemp -d /tmp/dvos-tpm-test.XXXXXX)"
PRIV_KEY="$TMP_DIR/ed25519.pem"
PUB_HDR="$TMP_DIR/pubkey.h"
TPM_DIR="$TMP_DIR/tpm_state"
TPM_SOCK="$TMP_DIR/swtpm.sock"
CFG_PATH="build/esp/EFI/DVOS/dvos.cfg"
SIG_PATH="build/esp/EFI/DVOS/dvos.cfg.sig"
SWTPM_PID=""

cleanup() {
    if [[ -n "$SWTPM_PID" ]]; then
        kill "$SWTPM_PID" 2>/dev/null || true
        wait "$SWTPM_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

start_swtpm_init() {
    swtpm socket --tpm2 --tpmstate "dir=$TPM_DIR" \
        --ctrl "type=unixio,path=$TPM_SOCK.ctrl" \
        --server "type=unixio,path=$TPM_SOCK" \
        --flags not-need-init >/dev/null 2>&1 &
    SWTPM_PID=$!
    for _ in $(seq 1 40); do
        [[ -S "$TPM_SOCK" ]] && return 0
        sleep 0.05
    done
    echo "FAIL: swtpm init socket did not appear" >&2
    exit 1
}

start_swtpm_qemu() {
    swtpm socket --tpm2 --tpmstate "dir=$TPM_DIR" \
        --ctrl "type=unixio,path=$TPM_SOCK.ctrl" \
        --flags not-need-init >/dev/null 2>&1 &
    SWTPM_PID=$!
    for _ in $(seq 1 40); do
        [[ -S "$TPM_SOCK.ctrl" ]] && return 0
        sleep 0.05
    done
    echo "FAIL: swtpm ctrl socket did not appear" >&2
    exit 1
}

stop_swtpm() {
    if [[ -n "$SWTPM_PID" ]]; then
        kill "$SWTPM_PID" 2>/dev/null || true
        wait "$SWTPM_PID" 2>/dev/null || true
        SWTPM_PID=""
    fi
    rm -f "$TPM_SOCK" "$TPM_SOCK.ctrl"
}

run_qemu_tpm() {
    local secs="$1"
    start_swtpm_qemu
    local out=""
    set +e
    out="$(timeout "$secs" qemu-system-x86_64 \
        -machine q35 -cpu max -m 512M -net none \
        -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.4m.fd \
        -drive if=pflash,format=raw,file=build/OVMF_VARS.4m.fd \
        -drive if=none,id=esp,format=raw,file=fat:ro:build/esp,readonly=on \
        -device virtio-blk-pci,drive=esp,bootindex=1 \
        -chardev "socket,id=chrtpm,path=$TPM_SOCK.ctrl" \
        -tpmdev emulator,id=tpm0,chardev=chrtpm \
        -device tpm-tis,tpmdev=tpm0 \
        -no-reboot -no-shutdown -serial file:/dev/stdout -display none 2>&1 | tr -d '\r')"
    local rc=$?
    set -e
    stop_swtpm
    if [[ "$rc" -ne 124 && "$rc" -ne 0 ]]; then
        echo "FAIL: qemu exited unexpectedly ($rc)" >&2
        echo "$out" >&2
        exit 1
    fi
    QEMU_OUT="$out"
}

assert_contains() {
    if ! grep -Fq "$1" <<< "$QEMU_OUT"; then
        echo "FAIL [$2]: missing '$1'" >&2
        echo "$QEMU_OUT" >&2
        exit 1
    fi
}

assert_not_contains() {
    if grep -Fq "$1" <<< "$QEMU_OUT"; then
        echo "FAIL [$2]: unexpected '$1'" >&2
        echo "$QEMU_OUT" >&2
        exit 1
    fi
}

echo "=== Initialize ephemeral keys & swtpm TPM 2.0 NV monotonic counter = 5 ==="
python3 tools/sign_cfg.py keygen --priv "$PRIV_KEY" --pub-header "$PUB_HDR"
mkdir -p "$TPM_DIR"
swtpm_setup --tpm2 --tpmstate "$TPM_DIR" --create-ek-cert --create-platform-cert >/dev/null 2>&1 || \
    swtpm_setup --tpm2 --tpmstate "$TPM_DIR" >/dev/null 2>&1
start_swtpm_init
python3 tests/tpm2_nv_helper.py --sock "$TPM_SOCK" --target-version 5
stop_swtpm

echo "=== Build with ENABLE_TPM_ROLLBACK=1 SECURITY_VERSION=5 ==="
make clean >/dev/null
make ENABLE_TPM_ROLLBACK=1 SECURITY_VERSION=5 PUBKEY_HEADER="$PUB_HDR" CFG_SIGN_KEY="$PRIV_KEY" inspect >/dev/null

echo "=== Case 1: security_version=5 == TPM counter (5) -> PASS ==="
run_qemu_tpm 7
assert_contains "cfg_flags=0x0000000000000015" "case1"
assert_contains "[KMAIN] Phase 1.5 handoff complete. Halting." "case1"
echo "PASS: case1"

echo "=== Case 2: security_version=6 > TPM counter (5) -> PASS ==="
sed 's/^security_version=.*/security_version=6/' "$CFG_PATH" > "$TMP_DIR/cfg6"
mv "$TMP_DIR/cfg6" "$CFG_PATH"
python3 tools/sign_cfg.py sign --priv "$PRIV_KEY" --cfg "$CFG_PATH" --out "$SIG_PATH" >/dev/null
run_qemu_tpm 7
assert_contains "[KMAIN] Phase 1.5 handoff complete. Halting." "case2"
echo "PASS: case2"

echo "=== Case 3: security_version=4 < TPM counter (5) -> FAIL CLOSED ==="
sed 's/^security_version=.*/security_version=4/' "$CFG_PATH" > "$TMP_DIR/cfg4"
mv "$TMP_DIR/cfg4" "$CFG_PATH"
python3 tools/sign_cfg.py sign --priv "$PRIV_KEY" --cfg "$CFG_PATH" --out "$SIG_PATH" >/dev/null
run_qemu_tpm 6
assert_contains "Boot blocked: security_version rollback detected" "case3"
assert_not_contains "[KMAIN]" "case3"
echo "PASS: case3"

echo "=== Case 4: No TPM attached with ENABLE_TPM_ROLLBACK=1 -> FAIL CLOSED ==="
sed 's/^security_version=.*/security_version=5/' "$CFG_PATH" > "$TMP_DIR/cfg5"
mv "$TMP_DIR/cfg5" "$CFG_PATH"
python3 tools/sign_cfg.py sign --priv "$PRIV_KEY" --cfg "$CFG_PATH" --out "$SIG_PATH" >/dev/null
set +e
QEMU_OUT="$(timeout 6 qemu-system-x86_64 \
    -machine q35 -cpu max -m 512M -net none \
    -drive if=pflash,format=raw,readonly=on,file=/usr/share/edk2/x64/OVMF_CODE.4m.fd \
    -drive if=pflash,format=raw,file=build/OVMF_VARS.4m.fd \
    -drive if=none,id=esp,format=raw,file=fat:ro:build/esp,readonly=on \
    -device virtio-blk-pci,drive=esp,bootindex=1 \
    -no-reboot -no-shutdown -serial file:/dev/stdout -display none 2>/dev/null | tr -d '\r')"
set -e
assert_contains "TPM 2.0 EFI_TCG2_PROTOCOL unavailable" "case4"
assert_not_contains "[KMAIN]" "case4"
echo "PASS: case4"

echo "ALL TPM 2.0 ROLLBACK TESTS PASSED (4/4)"
