#pragma once
#include <stdint.h>

#define COM1_PORT 0x3F8
#define SERIAL_TX_POLL_LIMIT 100000U

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t val;
    __asm__ volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

/*
 * Initialize 16550 UART on COM1 (0x3F8) at 115200 baud, 8N1, FIFO enabled.
 * Performs an optional loopback self-test; returns 1 on success, 0 on fallback.
 */
static inline int serial_init(void) {
    outb(COM1_PORT + 1, 0x00); /* Disable all interrupts */
    outb(COM1_PORT + 3, 0x80); /* Enable DLAB */
    outb(COM1_PORT + 0, 0x01); /* Divisor low byte (115200 baud) */
    outb(COM1_PORT + 1, 0x00); /* Divisor high byte */
    outb(COM1_PORT + 3, 0x03); /* 8N1, clear DLAB */
    outb(COM1_PORT + 2, 0xC7); /* Enable FIFO, clear RX/TX, 14-byte threshold */
    outb(COM1_PORT + 4, 0x0B); /* DTR | RTS | OUT2 */

    /* Optional loopback self-test */
    outb(COM1_PORT + 4, 0x1E);
    outb(COM1_PORT + 0, 0xAE);
    int ok = (inb(COM1_PORT + 0) == 0xAE);
    outb(COM1_PORT + 4, 0x0F); /* Normal operation */
    return ok;
}

static inline void serial_write_byte(uint8_t b) {
    /* On hardware without a 16550 UART, reading LSR returns 0xFF immediately;
     * bail out on the first read instead of spinning SERIAL_TX_POLL_LIMIT times per byte. */
    uint8_t lsr = inb(COM1_PORT + 5);
    if (lsr == 0xFF) {
        return;
    }
    if ((lsr & 0x20) != 0) {
        outb(COM1_PORT + 0, b);
        return;
    }
    for (uint32_t i = 1; i < SERIAL_TX_POLL_LIMIT; i++) {
        lsr = inb(COM1_PORT + 5);
        if (lsr == 0xFF) {
            return;
        }
        if ((lsr & 0x20) != 0) {
            outb(COM1_PORT + 0, b);
            return;
        }
    }
    /* UART TX stayed busy or absent; drop byte instead of hanging boot */
}

static inline void serial_putc(char c) {
    if (c == '\n') {
        serial_write_byte('\r');
    }
    serial_write_byte((uint8_t)c);
}

static inline void serial_puts(const char *s) {
    if (!s) {
        return;
    }
    while (*s != '\0') {
        serial_putc(*s++);
    }
}

static inline void serial_put_hex64(uint64_t val) {
    static const char hex[] = "0123456789ABCDEF";
    serial_puts("0x");
    for (int shift = 60; shift >= 0; shift -= 4) {
        serial_putc(hex[(val >> shift) & 0xFULL]);
    }
}

static inline void serial_put_dec(uint64_t val) {
    char buf[20];
    int len = 0;
    if (val == 0) {
        serial_putc('0');
        return;
    }
    while (val > 0) {
        buf[len++] = (char)('0' + (val % 10));
        val /= 10;
    }
    while (len > 0) {
        serial_putc(buf[--len]);
    }
}
