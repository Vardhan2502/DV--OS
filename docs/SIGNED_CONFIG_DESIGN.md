# Signed Boot Configuration & Secure Boot Design Proposal (Item 2)

> **Status:** Proposal only — **not implemented yet**.
> **Rule:** Do not write custom cryptography; do not commit private keys.

## 1. Goals & Trust Chain

Close Findings **1.1**, **1.2**, **1.3**, **3.1**, and **6.1** by establishing an unbroken, hardware/firmware-anchored trust chain:

```text
UEFI Firmware (PK / KEK / db enrolled in NVRAM)
  └─ verifies PE/COFF Authenticode signature on \EFI\BOOT\BOOTX64.EFI
       └─ contains pinned Ed25519 public key(s) in .rodata
            └─ verifies detached signature \EFI\DVOS\dvos.cfg.sig
               over the EXACT raw bytes of \EFI\DVOS\dvos.cfg
                 └─ checks security_version >= stored monotonic counter (when TPM/auth var ready)
                      └─ parses dvos.cfg (strict, no silent truncation, no fallback in RELEASE=1)
                           └─ reads kernel binary once into RAM buffer
                                └─ verifies vetted SHA-256 digest from signed dvos.cfg
                                     └─ parses ELF64 strictly & jumps to kmain
```

## 2. Vetted Cryptography Library Choice

Do **not** keep hand-rolled `boot/sha256.c` in production builds, and do **not** implement Ed25519/ECDSA/RSA by hand.

Recommended options for freestanding `x86_64` UEFI (`-ffreestanding -mgeneral-regs-only`, zero libc/heap):

| Option | Algorithm | Pros | Trade-offs |
| :--- | :--- | :--- | :--- |
| **Monocypher** (vendored, pinned release + checksum) | **Ed25519** (`crypto_ed25519_check` via `optional/monocypher-ed25519.{h,c}`) + BLAKE2b / SHA-512 | Tiny C source pair, zero dynamic allocation, no SSE required, audited, CC0/BSD-2-Clause | Uses SHA-512 internally for Ed25519; use BLAKE2b-256 or SHA-512 for kernel digests (or add a vetted SHA-256 separately if SHA-256 is required) |
| **BearSSL** or **Mbed TLS** (minimal config) | **ECDSA P-256** + SHA-256 *(does **not** support Ed25519)* | Standard FIPS algorithms, single vetted library for both signature and hash | Larger build surface; needs a stripped `config.h` with heap disabled; **not** compatible with a 64-byte Ed25519 signature design |
| **UEFI `EFI_PKCS7_VERIFY_PROTOCOL`** | PKCS#7 / Authenticode + SHA-256 | Reuses firmware crypto stack; zero crypto code inside `BOOTX64.EFI` | Protocol availability varies across firmware and OVMF builds |

**Recommended choice for DV--OS:** Because this design uses a `72`-byte detached **Ed25519** signature, vendor a pinned, checksum-verified **Monocypher** release with its **Ed25519 optional module** (`monocypher.{h,c}` + `optional/monocypher-ed25519.{h,c}`) inside `boot/vendor/`, keeping `Makefile` flags `-mgeneral-regs-only` and verifying zero `__chkstk` / zero SSE. Retire `boot/sha256.c` once Monocypher is integrated. *(Do not choose Mbed TLS or BearSSL for Ed25519 — neither supports Ed25519; pick those only if switching the format to ECDSA P-256.)*

## 3. Signed Configuration Format & Exact-Bytes Verification

Keep `dvos.cfg` human-readable and store its signature in a separate binary file:
- Config file: `\EFI\DVOS\dvos.cfg` (capped at `64 KiB`)
- Signature file: `\EFI\DVOS\dvos.cfg.sig` (fixed size, e.g., `72` bytes)

```text
struct DvosConfigSig {        // 72 bytes, little-endian
    char     magic[4];        // "DVSG"
    uint8_t  format_version;  // 1
    uint8_t  alg_id;          // 1 = Ed25519-SHA512 (or 2 = ECDSA-P256-SHA256)
    uint8_t  key_id;          // selects pinned key slot (supports key rotation)
    uint8_t  reserved;        // must be 0
    uint8_t  signature[64];   // raw Ed25519 / ECDSA-P256 (r||s) signature
};
```

**Domain-separated message signed offline** (prevents cross-protocol replay):
```text
M = "DV--OS-CFG-V1\0" || uint32_le(len(dvos_cfg_bytes)) || dvos_cfg_bytes
```

**Mandatory verification order (no parser runs on unverified bytes):**
1. Read exact raw bytes of `dvos.cfg` (`<= 64 KiB`) and `dvos.cfg.sig` (exact `72` bytes) into `EfiLoaderData` buffers.
2. Validate `magic`, `format_version`, `alg_id`, `reserved == 0`, and match `key_id` against the pinned public-key table in `BOOTX64.EFI`'s `.rodata`.
3. Call the vetted library's verify function over `M` (using the exact `dvos_cfg_bytes` buffer in memory — **no re-read from disk**, zero TOCTOU).
4. On any failure in `RELEASE=1`: zero buffers, log concise `[BOOT][ERROR]` code, show recovery screen with `allow_menu = false`, and halt forever.
5. Only **after** verification succeeds, pass that exact verified `dvos_cfg_bytes` buffer to `dvos_cfg_parse`.

## 4. What the Signed Config Covers

Because the signature covers the **entire raw bytes** of `dvos.cfg`, every field inside it is authenticated:
- `[boot] security_version=<u64>` — monotonic anti-rollback version (required in `RELEASE=1`).
- `[boot] gop=<auto|WxH>`, `timeout=<0..60>`, `default=<idx>`, `log_level=<...>`, `require_sha256=1`.
- `[entry] name=...`, `kernel=\EFI\DVOS\KERNEL.ELF`, `cmdline=...` (so attackers cannot inject `dvos.mode=debug` or alternate boot args).
- `[entry] sha256=<64 hex>` (or `blake2b=<64 hex>` if switching to Monocypher BLAKE2b) covering the entire raw `KERNEL.ELF` file bytes (code, data, `p_vaddr`, `e_entry`, sizes).

## 5. Key Management & Rotation

- Generate signing keypairs **offline** (outside the repository; private key stored in HSM / hardware token / encrypted offline storage — **never** in git or CI logs).
- Embed **2 public-key slots** (`key_id = 0`, `key_id = 1`) in `boot/trusted_keys.h` (`.rodata` array inside `BOOTX64.EFI`) so keys can rotate seamlessly:
  1. Ship a Secure-Boot-signed `BOOTX64.EFI` containing `[old_key, new_key]`.
  2. Switch release signing to `new_key` (`key_id = 1`).
  3. On the next bootloader release, remove `old_key` (and revoke old `BOOTX64.EFI` via `dbx` if needed).
- A build-time host script (`tools/sign_cfg.py` or vendor CLI, run outside the repo with an external key path) produces `dvos.cfg.sig`.

## 6. Protecting `BOOTX64.EFI` with UEFI Secure Boot

Without Secure Boot, an attacker with ESP write access can replace `BOOTX64.EFI` itself (and its embedded public keys).

1. **Key hierarchy:**
   - **PK** (Platform Key): owns the platform Secure Boot state (offline key).
   - **KEK** (Key Exchange Key): authorizes updates to `db` / `dbx`.
   - **db** (Allowed Signatures DB): contains DV--OS's PE/COFF signing certificate.
   - **dbx** (Revocation DB): revokes compromised older `BOOTX64.EFI` hashes/certs.
2. **Signing `BOOTX64.EFI`:** Sign the built PE32+ binary using standard tools (`sbsigntool` or `pesign`), never custom code:
   ```text
   sbsign --key /secure/path/db.key --cert /secure/path/db.crt \
          --output build/BOOTX64.EFI.signed build/BOOTX64.EFI
   ```
3. **QEMU verification:** Boot with `OVMF_CODE.secboot.fd` (with SMM enabled: `-machine q35,smm=on`) and an enrolled `OVMF_VARS.secboot.fd` containing test `PK`/`KEK`/`db`. Confirm:
   - Signed `BOOTX64.EFI` boots cleanly.
   - Unsigned or 1-byte-modified `BOOTX64.EFI` is rejected by OVMF before `efi_main` runs.
4. **Real hardware:** Enroll DV--OS keys (or sign via shim + MOK / Microsoft UEFI CA) and lock firmware setup with a BIOS password.

## 7. Anti-Rollback Storage Plan (Finding `6.1` — Still Open)

`security_version` in the signed `dvos.cfg` only prevents rollback once compared against **tamper-resistant monotonic storage**:
- **Primary option (TPM 2.0):** Store `min_security_version` in a TPM NV monotonic counter / write-locked NV index (accessible via `EFI_TCG2_PROTOCOL` or direct TPM commands before `ExitBootServices`).
- **Fallback (without TPM):** Store `min_security_version` in a UEFI **Authenticated Runtime Variable** (`EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS`) updated only by a signed update transaction.
- **Boot rule (`RELEASE=1`):** Reject `cfg.security_version < min_security_version` and fail closed. Only advance `min_security_version` after the new kernel confirms a healthy boot (prevents bricking on failed update).
