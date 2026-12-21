/*
 * elfload
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 k!M/pizslacker
 */

#include "elfload.h"

#include <assert.h>
#include <elf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void build_valid_ehdr(Elf64_Ehdr *eh, uint16_t phnum) {
    memset(eh, 0, sizeof(*eh));
    memcpy(eh->e_ident, ELFMAG, SELFMAG);
    eh->e_ident[EI_CLASS] = ELFCLASS64;
    eh->e_ident[EI_DATA]  = ELFDATA2LSB;
    eh->e_type            = ET_EXEC;
    eh->e_machine         = EM_X86_64;
    eh->e_version         = EV_CURRENT;
    eh->e_entry           = 0x401000;
    eh->e_phoff           = sizeof(Elf64_Ehdr);
    eh->e_phentsize       = sizeof(Elf64_Phdr);
    eh->e_phnum           = phnum;
}

static void build_pt_load(Elf64_Phdr *ph, uint64_t offset, uint64_t vaddr,
                          uint64_t filesz, uint64_t memsz, uint32_t flags) {
    memset(ph, 0, sizeof(*ph));
    ph->p_type   = PT_LOAD;
    ph->p_flags  = flags;
    ph->p_offset = offset;
    ph->p_vaddr  = vaddr;
    ph->p_paddr  = vaddr;
    ph->p_filesz = filesz;
    ph->p_memsz  = memsz;
    ph->p_align  = 4096;
}

static void build_pt_interp(Elf64_Phdr *ph, uint64_t offset, uint64_t filesz) {
    memset(ph, 0, sizeof(*ph));
    ph->p_type   = PT_INTERP;
    ph->p_flags  = PF_R;
    ph->p_offset = offset;
    ph->p_vaddr  = 0x300;
    ph->p_paddr  = 0x300;
    ph->p_filesz = filesz;
    ph->p_memsz  = filesz;
    ph->p_align  = 1;
}

static void test_malformed_headers(void) {
    uint8_t buf[sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr) + 64];
    memset(buf, 0, sizeof(buf));
    Elf64_Ehdr eh;

    /* 1. NULL / too short */
    assert(elfload_validate_ehdr(NULL, sizeof(buf)) == ELFLOAD_ERR_NULL);
    build_valid_ehdr(&eh, 1);
    assert(elfload_validate_ehdr(&eh, sizeof(Elf64_Ehdr) - 1) == ELFLOAD_ERR_TOO_SMALL);

    /* 2. Bad magic */
    build_valid_ehdr(&eh, 1);
    eh.e_ident[0] = 'X';
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_ERR_BAD_MAGIC);

    /* 3. Wrong ELF class (32-bit) */
    build_valid_ehdr(&eh, 1);
    eh.e_ident[EI_CLASS] = ELFCLASS32;
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_ERR_BAD_CLASS);

    /* 4. Wrong endianness (big-endian) */
    build_valid_ehdr(&eh, 1);
    eh.e_ident[EI_DATA] = ELFDATA2MSB;
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_ERR_BAD_DATA);

    /* 5. Wrong ELF version */
    build_valid_ehdr(&eh, 1);
    eh.e_version = 0;
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_ERR_BAD_VERSION);

    /* 6. Wrong machine (ARM64) */
    build_valid_ehdr(&eh, 1);
    eh.e_machine = EM_AARCH64;
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_ERR_BAD_MACHINE);

    /* 7. Wrong type (ET_REL rejected; ET_EXEC and ET_DYN accepted) */
    build_valid_ehdr(&eh, 1);
    eh.e_type = ET_REL;
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_ERR_BAD_TYPE);

    eh.e_type = ET_EXEC;
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_OK);

    eh.e_type = ET_DYN;
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_OK);

    /* 8. Wrong e_phentsize */
    build_valid_ehdr(&eh, 1);
    eh.e_phentsize = sizeof(Elf64_Phdr) - 8;
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_ERR_BAD_PHENTSIZE);

    /* 9. Zero program headers */
    build_valid_ehdr(&eh, 0);
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_ERR_NO_PHDRS);

    /* 10. e_phoff beyond file length */
    build_valid_ehdr(&eh, 1);
    eh.e_phoff = sizeof(buf) + 16;
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_ERR_PHDR_OOB);

    /* 11. e_phnum table overflows file length */
    build_valid_ehdr(&eh, 10);
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_ERR_PHDR_OOB);

    printf("[PASS] test_malformed_headers\n");
}

static void test_et_dyn_and_interp(void) {
    uint8_t buf[sizeof(Elf64_Ehdr) + 2 * sizeof(Elf64_Phdr) + 64];
    memset(buf, 0, sizeof(buf));

    Elf64_Ehdr eh;
    Elf64_Phdr ph[2];
    uint64_t data_off = sizeof(Elf64_Ehdr) + 2 * sizeof(Elf64_Phdr);

    /* 1. Valid static-PIE ET_DYN (single PT_LOAD, no PT_INTERP) */
    build_valid_ehdr(&eh, 1);
    eh.e_type  = ET_DYN;
    eh.e_entry = 0x1000;
    build_pt_load(&ph[0], sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr),
                  0x0, 16, 32, PF_R | PF_X);
    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), &ph[0], sizeof(ph[0]));
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_OK);
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_OK);

    /* 2. Dynamically linked ET_DYN with PT_INTERP must be rejected */
    build_valid_ehdr(&eh, 2);
    eh.e_type  = ET_DYN;
    eh.e_entry = 0x1000;
    build_pt_interp(&ph[0], data_off, 28);
    build_pt_load(&ph[1], data_off + 28, 0x0, 16, 32, PF_R | PF_X);
    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), ph, sizeof(ph));
    assert(elfload_validate_ehdr(&eh, sizeof(buf)) == ELFLOAD_OK);
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_ERR_HAS_INTERP);

    printf("[PASS] test_et_dyn_and_interp\n");
}

static void test_out_of_bounds_segments(void) {
    uint8_t buf[sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr) + 32];
    memset(buf, 0, sizeof(buf));

    Elf64_Ehdr eh;
    Elf64_Phdr ph;
    build_valid_ehdr(&eh, 1);

    /* 1. NULL inputs */
    assert(elfload_validate_phdrs(NULL, sizeof(buf), &eh) == ELFLOAD_ERR_NULL);
    assert(elfload_validate_phdrs(buf, sizeof(buf), NULL) == ELFLOAD_ERR_NULL);

    /* 2. Valid segment */
    build_pt_load(&ph, sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr),
                  0x401000, 16, 32, PF_R | PF_X);
    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_OK);

    /* 3. Zero-sized PT_LOAD leaves no loadable segments */
    build_pt_load(&ph, sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr),
                  0x401000, 0, 0, PF_R | PF_X);
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_ERR_NO_LOAD_SEGS);

    /* 4. p_offset past EOF */
    build_pt_load(&ph, sizeof(buf) + 8, 0x401000, 4, 4, PF_R | PF_X);
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_ERR_SEG_FILE_OOB);

    /* 5. p_offset + p_filesz past EOF */
    build_pt_load(&ph, sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr),
                  0x401000, 64, 64, PF_R | PF_X);
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_ERR_SEG_FILE_OOB);

    /* 6. p_filesz > p_memsz */
    build_pt_load(&ph, sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr),
                  0x401000, 16, 8, PF_R | PF_X);
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_ERR_FILESZ_GT_MEMSZ);

    /* 7. p_vaddr + p_memsz integer overflow */
    build_pt_load(&ph, sizeof(Elf64_Ehdr) + sizeof(Elf64_Phdr),
                  UINT64_MAX - 16, 8, 64, PF_R | PF_W);
    memcpy(buf + sizeof(eh), &ph, sizeof(ph));
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_ERR_SEG_VADDR_OVERFLOW);

    printf("[PASS] test_out_of_bounds_segments\n");
}

static void test_overlapping_segments(void) {
    uint8_t buf[sizeof(Elf64_Ehdr) + 2 * sizeof(Elf64_Phdr) + 64];
    memset(buf, 0, sizeof(buf));

    Elf64_Ehdr eh;
    Elf64_Phdr ph[2];
    uint64_t data_off = sizeof(Elf64_Ehdr) + 2 * sizeof(Elf64_Phdr);
    build_valid_ehdr(&eh, 2);

    /* 1. Disjoint page-aligned segments: 0x401000..0x402000 and 0x402000..0x403000 */
    build_pt_load(&ph[0], data_off,      0x401000, 16, 16, PF_R | PF_X);
    build_pt_load(&ph[1], data_off + 16, 0x402000, 16, 16, PF_R | PF_W);
    memcpy(buf, &eh, sizeof(eh));
    memcpy(buf + sizeof(eh), ph, sizeof(ph));
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_OK);

    /* 2. Direct overlap: 0x401000..0x403000 and 0x402000..0x404000 */
    build_pt_load(&ph[0], data_off,      0x401000, 16, 0x1500, PF_R | PF_X);
    build_pt_load(&ph[1], data_off + 16, 0x402000, 16, 0x1500, PF_R | PF_W);
    memcpy(buf + sizeof(eh), ph, sizeof(ph));
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_ERR_SEG_OVERLAP);

    /* 3. Same-page overlap (different vaddrs, same 4KB page) */
    build_pt_load(&ph[0], data_off,      0x401100, 16, 16, PF_R | PF_X);
    build_pt_load(&ph[1], data_off + 16, 0x401800, 16, 16, PF_R | PF_W);
    memcpy(buf + sizeof(eh), ph, sizeof(ph));
    assert(elfload_validate_phdrs(buf, sizeof(buf), &eh) == ELFLOAD_ERR_SEG_OVERLAP);

    printf("[PASS] test_overlapping_segments\n");
}

static void test_strerror(void) {
    assert(strcmp(elfload_strerror(ELFLOAD_OK), "ok") == 0);
    assert(elfload_strerror(ELFLOAD_ERR_HAS_INTERP) != NULL);
    assert(elfload_strerror(ELFLOAD_ERR_SEG_OVERLAP) != NULL);
    printf("[PASS] test_strerror\n");
}

int main(void) {
    test_malformed_headers();
    test_et_dyn_and_interp();
    test_out_of_bounds_segments();
    test_overlapping_segments();
    test_strerror();

    printf("\nAll elfload validation tests passed!\n");
    return 0;
}