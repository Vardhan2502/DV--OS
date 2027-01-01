#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cfg.h"
#include "elf.h"
#include "memmap.h"
#include "uefi.h"

/* Minimal mock UEFI allocator tracking active pages to catch leaks in tests. */
static uint64_t g_alloc_calls = 0;
static uint64_t g_free_calls = 0;

static EFI_STATUS EFIAPI mock_alloc_pages(uint32_t type, uint32_t mem_type,
                                          UINTN pages, EFI_PHYSICAL_ADDRESS *memory) {
    (void)type;
    (void)mem_type;
    if (!memory || pages == 0 || pages > 16384U) {
        return EFI_INVALID_PARAMETER;
    }
    void *ptr = NULL;
    if (posix_memalign(&ptr, 4096U, pages * 4096U) != 0 || !ptr) {
        return EFI_INVALID_PARAMETER;
    }
    memset(ptr, 0, pages * 4096U);
    *memory = (EFI_PHYSICAL_ADDRESS)(uintptr_t)ptr;
    g_alloc_calls++;
    return EFI_SUCCESS;
}

static EFI_STATUS EFIAPI mock_free_pages(EFI_PHYSICAL_ADDRESS memory, UINTN pages) {
    (void)pages;
    if (memory != 0) {
        free((void *)(uintptr_t)memory);
        g_free_calls++;
    }
    return EFI_SUCCESS;
}

static EFI_BOOT_SERVICES make_mock_bs(void) {
    EFI_BOOT_SERVICES bs;
    memset(&bs, 0, sizeof(bs));
    bs.AllocatePages = mock_alloc_pages;
    bs.FreePages = mock_free_pages;
    return bs;
}

static void expect_cfg_fail(const char *buf, size_t len, const char *label) {
    DvosBootConfig cfg;
    const char *err = NULL;
    bool ok = dvos_cfg_parse(buf, len, &cfg, &err);
    if (ok) {
        fprintf(stderr, "FAIL [%s]: expected cfg parse failure\n", label);
        exit(1);
    }
    assert(cfg.used_fallback);
    printf("PASS cfg reject: %s (%s)\n", label, err ? err : "?");
}

static void test_cfg_parser(void) {
    DvosBootConfig cfg;
    const char *err = NULL;

    /* Valid config */
    const char *good =
        "[boot]\n"
        "timeout=2\n"
        "log_level=info\n"
        "gop=1024x768\n"
        "require_sha512=1\n"
        "security_version=42\n"
        "[entry]\n"
        "name=Main\n"
        "kernel=/EFI/DVOS/KERNEL.ELF\n"
        "cmdline=console=com1\n"
        "sha512=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\n";
    assert(dvos_cfg_parse(good, strlen(good), &cfg, &err));
    assert(strcmp(cfg.entries[0].kernel, "\\EFI\\DVOS\\KERNEL.ELF") == 0);
    assert(cfg.require_sha512);
    assert(cfg.entries[0].has_sha512);
    assert(cfg.has_security_version && cfg.security_version == 42ULL);
    printf("PASS cfg accept: valid\n");

    const char *dup_sv = "[boot]\nsecurity_version=1\nsecurity_version=2\n[entry]\nkernel=\\EFI\\DVOS\\KERNEL.ELF\n";
    expect_cfg_fail(dup_sv, strlen(dup_sv), "duplicate security_version");

    const char *ovf_sv = "[boot]\nsecurity_version=99999999999999999999999\n[entry]\nkernel=\\EFI\\DVOS\\KERNEL.ELF\n";
    expect_cfg_fail(ovf_sv, strlen(ovf_sv), "overflow security_version");

    /* Finding 2.2: embedded NUL byte */
    const char with_nul[] = "[boot]\ntimeout=1\n\0[entry]\nkernel=\\EFI\\DVOS\\KERNEL.ELF\n";
    expect_cfg_fail(with_nul, sizeof(with_nul) - 1U, "embedded NUL");

    /* Finding 2.2: path traversal and outside \EFI\DVOS\ */
    const char *trav = "[entry]\nkernel=\\EFI\\DVOS\\..\\BOOT\\BOOTX64.EFI\n";
    expect_cfg_fail(trav, strlen(trav), "path traversal ..");

    const char *outside = "[entry]\nkernel=\\EFI\\OTHER\\KERNEL.ELF\n";
    expect_cfg_fail(outside, strlen(outside), "kernel outside \\EFI\\DVOS\\");

    const char *bad_chars = "[entry]\nkernel=\\EFI\\DVOS\\KERNEL$1.ELF\n";
    expect_cfg_fail(bad_chars, strlen(bad_chars), "disallowed path char");

    /* Finding 2.2: silent truncation rejected for overlong name/cmdline/kernel */
    char long_name[256];
    memset(long_name, 'A', sizeof(long_name));
    long_name[70] = '\0';
    char buf[512];
    int n = snprintf(buf, sizeof(buf), "[entry]\nname=%s\nkernel=\\EFI\\DVOS\\KERNEL.ELF\n", long_name);
    expect_cfg_fail(buf, (size_t)n, "overlong entry name");

    char long_cmd[300];
    memset(long_cmd, 'x', sizeof(long_cmd));
    long_cmd[260] = '\0';
    n = snprintf(buf, sizeof(buf), "[entry]\nkernel=\\EFI\\DVOS\\KERNEL.ELF\ncmdline=%s\n", long_cmd);
    expect_cfg_fail(buf, (size_t)n, "overlong cmdline");

    /* Finding 2.3: duplicate [boot] section and duplicate keys */
    const char *dup_boot = "[boot]\ntimeout=1\n[boot]\ntimeout=2\n[entry]\nkernel=\\EFI\\DVOS\\KERNEL.ELF\n";
    expect_cfg_fail(dup_boot, strlen(dup_boot), "duplicate [boot]");

    const char *dup_req = "[boot]\nrequire_sha512=1\nrequire_sha512=0\n[entry]\nkernel=\\EFI\\DVOS\\KERNEL.ELF\n";
    expect_cfg_fail(dup_req, strlen(dup_req), "duplicate require_sha512");

    const char *dup_kern = "[entry]\nkernel=\\EFI\\DVOS\\A.ELF\nkernel=\\EFI\\DVOS\\B.ELF\n";
    expect_cfg_fail(dup_kern, strlen(dup_kern), "duplicate kernel key");

    const char *esc_cmd = "[entry]\nkernel=\\EFI\\DVOS\\KERNEL.ELF\ncmdline=ok\x1b[31mred\n";
    expect_cfg_fail(esc_cmd, strlen(esc_cmd), "control char / ANSI escape in cmdline");
}

static void init_base_elf(uint8_t *buf, uint16_t phnum) {
    Elf64_Ehdr eh;
    memset(&eh, 0, sizeof(eh));
    eh.e_ident[0] = 0x7F;
    eh.e_ident[1] = 'E';
    eh.e_ident[2] = 'L';
    eh.e_ident[3] = 'F';
    eh.e_ident[4] = ELFCLASS64;
    eh.e_ident[5] = ELFDATA2LSB;
    eh.e_ident[6] = EV_CURRENT;
    eh.e_type = ET_EXEC;
    eh.e_machine = EM_X86_64;
    eh.e_version = EV_CURRENT;
    eh.e_entry = KERNEL_VIRT_BASE;
    eh.e_phoff = sizeof(Elf64_Ehdr);
    eh.e_phentsize = sizeof(Elf64_Phdr);
    eh.e_phnum = phnum;
    memcpy(buf, &eh, sizeof(eh));
}

static void test_elf_parser(const char *kernel_path) {
    EFI_BOOT_SERVICES bs = make_mock_bs();
    DvosLoadedKernel loaded;
    const char *err = NULL;

    /* 1. Finding 2.4: non-zero e_ident padding byte */
    uint8_t raw[4096];
    memset(raw, 0, sizeof(raw));
    init_base_elf(raw, 1);
    raw[15] = 0x42;
    assert(!dvos_load_kernel_elf(&bs, raw, sizeof(raw), &loaded, &err));
    printf("PASS elf reject: non-zero e_ident pad (%s)\n", err);

    /* 2. Finding 2.4: huge sparse virtual span (> 64 MiB) */
    memset(raw, 0, sizeof(raw));
    init_base_elf(raw, 2);
    Elf64_Phdr p0, p1;
    memset(&p0, 0, sizeof(p0));
    memset(&p1, 0, sizeof(p1));
    p0.p_type = PT_LOAD; p0.p_flags = PF_R | PF_X; p0.p_offset = 0x800; p0.p_vaddr = KERNEL_VIRT_BASE; p0.p_filesz = 16; p0.p_memsz = 16; p0.p_align = 0x1000;
    p1.p_type = PT_LOAD; p1.p_flags = PF_R | PF_W; p1.p_offset = 0x900; p1.p_vaddr = KERNEL_VIRT_BASE + 0x05000000ULL; p1.p_filesz = 16; p1.p_memsz = 16; p1.p_align = 0x1000;
    memcpy(raw + sizeof(Elf64_Ehdr), &p0, sizeof(p0));
    memcpy(raw + sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr), &p1, sizeof(p1));
    assert(!dvos_load_kernel_elf(&bs, raw, sizeof(raw), &loaded, &err));
    printf("PASS elf reject: oversized sparse span (%s)\n", err);

    /* 3. Finding 2.4: overlapping PT_LOAD segments */
    p1.p_vaddr = KERNEL_VIRT_BASE + 8;
    memcpy(raw + sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr), &p1, sizeof(p1));
    assert(!dvos_load_kernel_elf(&bs, raw, sizeof(raw), &loaded, &err));
    printf("PASS elf reject: overlapping PT_LOAD (%s)\n", err);

    /* 4. Finding 2.4: non-overlapping RX and RW segments sharing one 4 KiB page */
    p1.p_vaddr = KERNEL_VIRT_BASE + 0x100;
    memcpy(raw + sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr), &p1, sizeof(p1));
    assert(!dvos_load_kernel_elf(&bs, raw, sizeof(raw), &loaded, &err));
    printf("PASS elf reject: W+X shared 4 KiB page (%s)\n", err);

    /* 5. Real built KERNEL.ELF still loads cleanly */
    FILE *f = fopen(kernel_path, "rb");
    assert(f != NULL);
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    assert(sz > 0);
    uint8_t *kbuf = malloc((size_t)sz);
    assert(kbuf != NULL);
    assert(fread(kbuf, 1, (size_t)sz, f) == (size_t)sz);
    fclose(f);
    assert(dvos_load_kernel_elf(&bs, kbuf, (uint64_t)sz, &loaded, &err));
    free(kbuf);
    (void)mock_free_pages(loaded.phys_base, loaded.size / PAGE_SIZE_4K);
    assert(g_alloc_calls == g_free_calls);
    printf("PASS elf accept: real KERNEL.ELF (segs=%u, size=0x%llx)\n",
           loaded.seg_count, (unsigned long long)loaded.size);
}

int main(int argc, char **argv) {
    const char *kernel_path = (argc > 1) ? argv[1] : "build/KERNEL.ELF";
    test_cfg_parser();
    test_elf_parser(kernel_path);
    printf("ALL PARSER SECURITY TESTS PASSED\n");
    return 0;
}
