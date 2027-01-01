#!/usr/bin/env python3
"""Initialize a TPM 2.0 NV monotonic counter on a local swtpm socket (test helper).

Talks raw TPM 2.0 wire protocol directly over a Unix domain socket — zero
external tpm2-tools package required. Used strictly by tests/test_tpm_rollback.sh.
"""

import argparse
import socket
import struct
import sys

NV_INDEX = 0x01800010
TPM_ST_NO_SESSIONS = 0x8001
TPM_ST_SESSIONS = 0x8002
TPM_CC_STARTUP = 0x00000144
TPM_CC_SHUTDOWN = 0x00000145
TPM_CC_NV_DEFINE_SPACE = 0x0000012A
TPM_CC_NV_INCREMENT = 0x00000134
TPM_CC_NV_READ = 0x0000014E
TPM_RH_OWNER = 0x40000001
TPM_RS_PW = 0x40000009
TPM_ALG_SHA256 = 0x000B

# TPMA_NV attributes for an 8-byte owner-created monotonic counter readable with empty auth:
#   TPMA_NV_OWNERWRITE (bit 1) | TPMA_NV_AUTHWRITE (bit 2) |
#   TPM_NT_COUNTER (1 << 4) | TPMA_NV_OWNERREAD (bit 17) | TPMA_NV_AUTHREAD (bit 18)
TPMA_NV_COUNTER_ATTRS = (1 << 1) | (1 << 2) | (1 << 4) | (1 << 17) | (1 << 18)


def _send(sock: socket.socket, cmd: bytes) -> bytes:
    sock.sendall(cmd)
    hdr = b""
    while len(hdr) < 10:
        chunk = sock.recv(10 - len(hdr))
        if not chunk:
            raise RuntimeError("swtpm socket closed early")
        hdr += chunk
    tag, size, rc = struct.unpack(">HII", hdr)
    rest = b""
    while len(rest) < size - 10:
        chunk = sock.recv(size - 10 - len(rest))
        if not chunk:
            raise RuntimeError("swtpm socket closed mid-response")
        rest += chunk
    if rc != 0:
        raise RuntimeError(f"TPM command failed: rc=0x{rc:08x} (tag=0x{tag:04x})")
    return hdr + rest


def _pw_session() -> bytes:
    pw = struct.pack(">IHBH", TPM_RS_PW, 0, 0, 0)
    return struct.pack(">I", len(pw)) + pw


def _cmd_startup(sock: socket.socket) -> None:
    cmd = struct.pack(">HIIH", TPM_ST_NO_SESSIONS, 12, TPM_CC_STARTUP, 0x0000)
    _send(sock, cmd)


def _cmd_shutdown(sock: socket.socket) -> None:
    cmd = struct.pack(">HIIH", TPM_ST_NO_SESSIONS, 12, TPM_CC_SHUTDOWN, 0x0001)  # SU_STATE
    _send(sock, cmd)


def _cmd_nv_define_counter(sock: socket.socket) -> None:
    # TPM2B_AUTH (empty)
    auth = struct.pack(">H", 0)
    # TPMS_NV_PUBLIC: nvIndex(4) + nameAlg(2) + attributes(4) + authPolicy(2+0) + dataSize(2)
    nv_pub = struct.pack(">IHIHH", NV_INDEX, TPM_ALG_SHA256, TPMA_NV_COUNTER_ATTRS, 0, 8)
    nv_pub_2b = struct.pack(">H", len(nv_pub)) + nv_pub
    body = struct.pack(">I", TPM_RH_OWNER) + _pw_session() + auth + nv_pub_2b
    cmd = struct.pack(">HII", TPM_ST_SESSIONS, 10 + len(body), TPM_CC_NV_DEFINE_SPACE) + body
    _send(sock, cmd)


def _cmd_nv_increment(sock: socket.socket) -> None:
    body = struct.pack(">II", NV_INDEX, NV_INDEX) + _pw_session()
    cmd = struct.pack(">HII", TPM_ST_SESSIONS, 10 + len(body), TPM_CC_NV_INCREMENT) + body
    _send(sock, cmd)


def _cmd_nv_read_u64(sock: socket.socket) -> int:
    body = struct.pack(">II", NV_INDEX, NV_INDEX) + _pw_session() + struct.pack(">HH", 8, 0)
    cmd = struct.pack(">HII", TPM_ST_SESSIONS, 10 + len(body), TPM_CC_NV_READ) + body
    resp = _send(sock, cmd)
    param_size, data_size = struct.unpack(">IH", resp[10:16])
    assert param_size >= 10 and data_size == 8
    return struct.unpack(">Q", resp[16:24])[0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sock", required=True)
    ap.add_argument("--target-version", type=int, required=True)
    args = ap.parse_args()

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(args.sock)
    try:
        _cmd_startup(s)
        _cmd_nv_define_counter(s)
        for _ in range(args.target_version):
            _cmd_nv_increment(s)
        val = _cmd_nv_read_u64(s)
        print(f"TPM NV counter 0x{NV_INDEX:08x} = {val}")
        _cmd_shutdown(s)
    finally:
        s.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
