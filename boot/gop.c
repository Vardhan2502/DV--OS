#include "gop.h"
#include "log.h"

static uint32_t pack_color(uint8_t r, uint8_t g, uint8_t b, DvosPixelFormat fmt) {
    if (fmt == DVOS_PIXEL_BGRX) {
        return ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
    }
    return ((uint32_t)b << 16) | ((uint32_t)g << 8) | (uint32_t)r;
}

void dvos_gop_select_mode(EFI_BOOT_SERVICES *bs,
                          EFI_GRAPHICS_OUTPUT_PROTOCOL *gop,
                          uint32_t req_width,
                          uint32_t req_height,
                          uint32_t *cfg_flags) {
    if (!gop || !gop->Mode || !gop->Mode->Info) {
        return;
    }
    if (req_width == 0 || req_height == 0) {
        boot_log_msg(DVOS_LOG_INFO, "[BOOT][INFO] GOP mode: auto (keeping firmware default)\n");
        return;
    }

    const EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *cur = gop->Mode->Info;
    if (cur->HorizontalResolution == req_width &&
        cur->VerticalResolution == req_height &&
        (cur->PixelFormat == PixelBlueGreenRedReserved8BitPerColor ||
         cur->PixelFormat == PixelRedGreenBlueReserved8BitPerColor)) {
        if (cfg_flags) {
            *cfg_flags |= DVOS_CFG_FLAG_GOP_PREFERRED;
        }
        boot_log_msg(DVOS_LOG_INFO, "[BOOT][INFO] GOP mode already matches requested resolution\n");
        return;
    }

    if (!gop->QueryMode || !gop->SetMode || !bs || !bs->FreePool) {
        if (cfg_flags) {
            *cfg_flags |= DVOS_CFG_FLAG_GOP_FALLBACK;
        }
        boot_log_msg(DVOS_LOG_WARN, "[BOOT][WARN] GOP QueryMode/SetMode unavailable; keeping default\n");
        return;
    }

    /* Finding 2.6: cap MaxMode iteration against malformed firmware values. */
    uint32_t max_mode = gop->Mode->MaxMode;
    if (max_mode > 256U) {
        max_mode = 256U;
    }
    uint32_t best_mode = max_mode;

    for (uint32_t m = 0; m < max_mode; m++) {
        UINTN sz = 0;
        EFI_GRAPHICS_OUTPUT_MODE_INFORMATION *mi = NULL;
        EFI_STATUS st = gop->QueryMode(gop, m, &sz, &mi);
        if (EFI_ERROR(st) || !mi) {
            continue;
        }
        if (mi->HorizontalResolution == req_width &&
            mi->VerticalResolution == req_height &&
            (mi->PixelFormat == PixelBlueGreenRedReserved8BitPerColor ||
             mi->PixelFormat == PixelRedGreenBlueReserved8BitPerColor)) {
            best_mode = m;
            (void)bs->FreePool(mi);
            break;
        }
        (void)bs->FreePool(mi);
    }

    if (best_mode < max_mode) {
        EFI_STATUS st = gop->SetMode(gop, best_mode);
        if (!EFI_ERROR(st)) {
            if (cfg_flags) {
                *cfg_flags |= DVOS_CFG_FLAG_GOP_PREFERRED;
            }
            boot_log_msg(DVOS_LOG_INFO, "[BOOT][INFO] GOP switched to preferred mode #");
            boot_log_dec_lvl(DVOS_LOG_INFO, best_mode);
            boot_log_msg(DVOS_LOG_INFO, "\n");
            return;
        }
    }

    if (cfg_flags) {
        *cfg_flags |= DVOS_CFG_FLAG_GOP_FALLBACK;
    }
    boot_log_msg(DVOS_LOG_WARN, "[BOOT][WARN] Requested GOP mode unavailable; using firmware default\n");
}

static void fill_rect(uint32_t *fb, uint32_t pps, uint32_t fb_w, uint32_t fb_h,
                      uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint32_t color) {
    if (x >= fb_w || y >= fb_h) {
        return;
    }
    uint32_t x_end = (x + w > fb_w) ? fb_w : (x + w);
    uint32_t y_end = (y + h > fb_h) ? fb_h : (y + h);
    for (uint32_t row = y; row < y_end; row++) {
        uint32_t *line = fb + (uint64_t)row * pps;
        for (uint32_t col = x; col < x_end; col++) {
            line[col] = color;
        }
    }
}

/* Minimal 5x7 glyphs for "DV-OS" banner label */
static void draw_glyph_5x7(uint32_t *fb, uint32_t pps, uint32_t fb_w, uint32_t fb_h,
                           uint32_t ox, uint32_t oy, uint32_t scale, uint32_t color,
                           const uint8_t rows[7]) {
    for (uint32_t r = 0; r < 7U; r++) {
        for (uint32_t c = 0; c < 5U; c++) {
            if ((rows[r] & (1U << (4U - c))) != 0) {
                fill_rect(fb, pps, fb_w, fb_h,
                          ox + c * scale, oy + r * scale, scale, scale, color);
            }
        }
    }
}

void dvos_gop_draw_banner(uint64_t fb_phys_base,
                          uint32_t width,
                          uint32_t height,
                          uint32_t pps,
                          DvosPixelFormat fmt) {
    if (fb_phys_base == 0 || width < 160U || height < 80U || pps < width) {
        return;
    }
    if (fmt != DVOS_PIXEL_BGRX && fmt != DVOS_PIXEL_RGBX) {
        return;
    }

    uint32_t *fb = (uint32_t *)(uintptr_t)fb_phys_base;
    uint32_t bg     = pack_color(0x14, 0x1C, 0x2B, fmt);
    uint32_t accent = pack_color(0x38, 0xBD, 0xF8, fmt);
    uint32_t fg     = pack_color(0xE2, 0xE8, 0xF0, fmt);

    uint32_t bar_h = 44U;
    fill_rect(fb, pps, width, height, 0, 0, width, bar_h, bg);
    fill_rect(fb, pps, width, height, 0, bar_h, width, 3U, accent);

    static const uint8_t g_D[7] = {0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E};
    static const uint8_t g_V[7] = {0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04};
    static const uint8_t g_dash[7] = {0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00};
    static const uint8_t g_O[7] = {0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E};
    static const uint8_t g_S[7] = {0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E};

    uint32_t scale = 3U;
    uint32_t x = 18U;
    uint32_t y = 12U;
    uint32_t step = 6U * scale;
    draw_glyph_5x7(fb, pps, width, height, x + step * 0U, y, scale, fg, g_D);
    draw_glyph_5x7(fb, pps, width, height, x + step * 1U, y, scale, fg, g_V);
    draw_glyph_5x7(fb, pps, width, height, x + step * 2U, y, scale, accent, g_dash);
    draw_glyph_5x7(fb, pps, width, height, x + step * 3U, y, scale, accent, g_dash);
    draw_glyph_5x7(fb, pps, width, height, x + step * 4U, y, scale, fg, g_O);
    draw_glyph_5x7(fb, pps, width, height, x + step * 5U, y, scale, fg, g_S);
}
