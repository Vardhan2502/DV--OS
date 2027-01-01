# DMA Protection (`8.2`), Real-Hardware Testing & Human Review Checklist

These items cannot be completed or proven purely inside a headless QEMU bootloader test and must remain explicitly tracked until executed.

## 1. DMA Protection / IOMMU (`8.2`)

**Why the bootloader doesn't blindly clear PCI Bus-Master bits:**
- Clearing `PCI_COMMAND.BME` before `ExitBootServices()` breaks active UEFI block/graphics drivers (e.g., `virtio-blk-pci`, NVMe, USB).
- After `ExitBootServices()`, the kernel owns PCI and memory topology.

**Target architecture (Kernel Phase 4 / v2+):**
1. Parse ACPI `DMAR` table (using `BootInfo.acpi_rsdp_phys` already handed off by `BOOTX64.EFI`).
2. Check Intel VT-d (`DMAR`) / AMD-Vi (`IVRS`) capability and discover DRHD register bases.
3. Map DRHD MMIO pages into `MMIO_BASE` (`UC`, `NX`).
4. Build safe default IOMMU domain tables (block all unauthorized PCI DMA to kernel/HHDM/bootinfo/stack pages) before enabling any device drivers.
5. Enable DMA remapping and verify with an unmapped DMA test on QEMU (`-device intel-iommu`).
6. On real hardware without IOMMU, document residual physical-DMA threat model.

## 2. Real-Hardware Bring-Up Checklist

Run on at least one non-QEMU x86_64 UEFI machine (USB ESP) before trusting `RELEASE=1`:
- [ ] Verify UEFI memory map stride (`desc_size`), >4 GiB RAM ranges, reserved/MMIO overlaps, and `HHDM` bounds.
- [ ] Confirm GOP resolution switching, `PixelsPerScanLine != HorizontalResolution` stride, and `RGBX`/`BGRX`/`BITMASK` handling.
- [ ] Confirm `EFI_TCG2_PROTOCOL` detects the physical TPM 2.0 and reads NV monotonic counter `0x01800010` accurately.
- [ ] Confirm Secure Boot rejects unsigned and 1-byte-modified `BOOTX64.EFI` with enrolled `PK`/`KEK`/`db`.
- [ ] Verify UEFI watchdog (`60s`) resets hardware if boot intentionally stalls before `ExitBootServices`.
- [ ] Test cold boot, warm reboot, power-loss recovery, and error-screen `[R]`/`[H]` behavior.
- [ ] Confirm `COM1` absence doesn't hang boot (verify `SERIAL_TX_POLL_LIMIT` bounded wait on hardware without UART).

## 3. Independent Human Security Review Checklist

- [ ] Review `boot/boot.c`, `boot/cfg.c`, `boot/elf.c`, `boot/paging.c`, `boot/tpm_rollback.c`, and `boot/trampoline.S`.
- [ ] Confirm `boot/vendor/` hashes match upstream Monocypher `4.0.3` (`boot/vendor/README.md`).
- [ ] Confirm no private keys, test certs, or dev pubkeys are tracked in git history (`.gitignore` covers `*.pem`, `*.key`, `*_private*`, `keys/`).
- [ ] Review TPM NV index attributes (`TPMA_NV_COUNTER`, auth/policy, lock bits) for production provisioning.
- [ ] Review Secure Boot key hierarchy (`PK` offline, `KEK`/`db`/`dbx` rotation procedure).
- [ ] Confirm live `#PF` W^X tests (RO write fault, NX execute fault) pass once Phase 3/4 IDT `#PF` handler is enabled.
