#pragma once
#include <stdint.h>
#include "uefi.h"
#include "bootinfo.h"

void dvos_gop_select_mode(EFI_BOOT_SERVICES *bs,
                          EFI_GRAPHICS_OUTPUT_PROTOCOL *gop,
                          uint32_t req_width,
                          uint32_t req_height,
                          uint32_t *cfg_flags);

void dvos_gop_draw_banner(uint64_t fb_phys_base,
                          uint32_t width,
                          uint32_t height,
                          uint32_t pps,
                          DvosPixelFormat fmt);
