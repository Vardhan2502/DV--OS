#pragma once
#include <stdint.h>

/*
 * Single pinned 32-byte Ed25519 public key compiled into BOOTX64.EFI (.rodata).
 *
 * Never commit a private key (or a dev signing keypair) to this repository.
 * Supply a real offline-generated public key header at build time via:
 *   make RELEASE=1 PUBKEY_HEADER=/path/outside/repo/pubkey.h
 *
 * The default all-zero key causes RELEASE=1 builds to fail closed.
 */
#ifdef DVOS_TRUSTED_PUBKEY_HEADER
#include DVOS_TRUSTED_PUBKEY_HEADER
#endif

#ifndef DVOS_TRUSTED_PUBKEY_BYTES
#define DVOS_TRUSTED_PUBKEY_BYTES { \
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, \
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, \
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, \
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00  \
}
#endif

static const uint8_t DVOS_TRUSTED_PUBKEY[32] = DVOS_TRUSTED_PUBKEY_BYTES;
