/*
 * elfload
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 k!M/pizslacker
 */

#include "elfload.h"

#include <elf.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define PAGE_SIZE    4096ULL
#define PAGE_DOWN(x) ((x) & ~(PAGE_SIZE - 1ULL))

typedef struct {
    uint64_t start;
    uint64_t end;
} mem_range_t;

static int page_up_checked(uint64_t x, uint64_t *out) {
    if (x > UINT64_MAX - (PAGE_SIZE - 1ULL)) {
        return -1;
    }
    *out = (x + (PAGE_SIZE - 1ULL)) & ~(PAGE_SIZE - 1ULL);
    return 0;
}

int elfload_validate_ehdr(const Elf64_Ehdr *eh, size_t file_len) {
    if (!eh || file_len < sizeof(Elf64_Ehdr)) {
        return -1;
    }

    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) {
        return -1;
    }
    if (eh->e_ident[EI_CLASS] != ELFCLASS64) {
        return -1;
    }
    if (eh->e_ident[EI_DATA] != ELFDATA2LSB) {
        return -1;
    }
    if (eh->e_version != EV_CURRENT) {
        return -1;
    }
    if (eh->e_machine != EM_X86_64) {
        return -1;
    }
    if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN) {
        return -1;
    }
    if (eh->e_phentsize != sizeof(Elf64_Phdr)) {
        return -1;
    }
    if (eh->e_phnum == 0) {
        return -1;
    }

    /* Overflow-safe check that the program header table fits within file_len */
    if (eh->e_phoff > (uint64_t)file_len) {
        return -1;
    }
    uint64_t ph_bytes = (uint64_t)eh->e_phnum * (uint64_t)sizeof(Elf64_Phdr);
    if (ph_bytes > (uint64_t)file_len - eh->e_phoff) {
        return -1;
    }

    return 0;
}

int elfload_validate_phdrs(const uint8_t *file, size_t file_len,
                           const Elf64_Ehdr *eh) {
    if (!file || !eh) {
        return -1;
    }

    mem_range_t *ranges = calloc(eh->e_phnum, sizeof(mem_range_t));
    if (!ranges) {
        return -1;
    }
    size_t n_ranges = 0;

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        Elf64_Phdr ph;
        size_t ph_off = (size_t)eh->e_phoff + (size_t)i * sizeof(Elf64_Phdr);
        memcpy(&ph, file + ph_off, sizeof(ph));

        if (ph.p_type == PT_INTERP) {
            /* Dynamically linked binaries are not supported */
            free(ranges);
            return -1;
        }

        if (ph.p_type != PT_LOAD || ph.p_memsz == 0) {
            continue;
        }

        /* File segment must fit inside memory segment (.bss allowed) */
        if (ph.p_filesz > ph.p_memsz) {
            free(ranges);
            return -1;
        }

        /* Overflow-safe file bounds check */
        if (ph.p_offset > (uint64_t)file_len ||
            ph.p_filesz > (uint64_t)file_len - ph.p_offset) {
            free(ranges);
            return -1;
        }

        /* Overflow-safe virtual address check */
        if (ph.p_vaddr > UINT64_MAX - ph.p_memsz) {
            free(ranges);
            return -1;
        }

        uint64_t seg_start = PAGE_DOWN(ph.p_vaddr);
        uint64_t seg_end   = 0;
        if (page_up_checked(ph.p_vaddr + ph.p_memsz, &seg_end) != 0) {
            free(ranges);
            return -1;
        }

        /* Reject overlapping page-aligned PT_LOAD virtual address ranges */
        for (size_t j = 0; j < n_ranges; j++) {
            if (seg_start < ranges[j].end && ranges[j].start < seg_end) {
                free(ranges);
                return -1;
            }
        }

        ranges[n_ranges].start = seg_start;
        ranges[n_ranges].end   = seg_end;
        n_ranges++;
    }

    free(ranges);
    return (n_ranges > 0) ? 0 : -1;
}