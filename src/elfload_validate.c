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

const char *elfload_strerror(elfload_err_t err) {
    switch (err) {
    case ELFLOAD_OK:
        return "ok";
    case ELFLOAD_ERR_NULL:
        return "NULL input buffer or header";
    case ELFLOAD_ERR_TOO_SMALL:
        return "file smaller than Elf64_Ehdr";
    case ELFLOAD_ERR_BAD_MAGIC:
        return "invalid ELF magic bytes";
    case ELFLOAD_ERR_BAD_CLASS:
        return "unsupported ELF class (expected ELFCLASS64)";
    case ELFLOAD_ERR_BAD_DATA:
        return "unsupported byte order (expected little-endian ELFDATA2LSB)";
    case ELFLOAD_ERR_BAD_VERSION:
        return "unsupported ELF version (expected EV_CURRENT)";
    case ELFLOAD_ERR_BAD_MACHINE:
        return "unsupported architecture (expected EM_X86_64)";
    case ELFLOAD_ERR_BAD_TYPE:
        return "unsupported ELF type (expected ET_EXEC or ET_DYN)";
    case ELFLOAD_ERR_BAD_PHENTSIZE:
        return "e_phentsize does not match sizeof(Elf64_Phdr)";
    case ELFLOAD_ERR_NO_PHDRS:
        return "e_phnum is zero (no program headers)";
    case ELFLOAD_ERR_PHDR_OOB:
        return "program header table extends past end of file";
    case ELFLOAD_ERR_HAS_INTERP:
        return "dynamically linked binary (PT_INTERP is not supported)";
    case ELFLOAD_ERR_FILESZ_GT_MEMSZ:
        return "PT_LOAD segment has p_filesz greater than p_memsz";
    case ELFLOAD_ERR_SEG_FILE_OOB:
        return "PT_LOAD segment file range extends past end of file";
    case ELFLOAD_ERR_SEG_VADDR_OVERFLOW:
        return "PT_LOAD segment virtual address overflows 64-bit range";
    case ELFLOAD_ERR_SEG_OVERLAP:
        return "overlapping page-aligned PT_LOAD virtual address ranges";
    case ELFLOAD_ERR_NO_LOAD_SEGS:
        return "no loadable PT_LOAD segments with non-zero p_memsz";
    case ELFLOAD_ERR_OOM:
        return "out of memory during validation";
    default:
        return "unknown validation error";
    }
}

elfload_err_t elfload_validate_ehdr(const Elf64_Ehdr *eh, size_t file_len) {
    if (!eh) {
        return ELFLOAD_ERR_NULL;
    }
    if (file_len < sizeof(Elf64_Ehdr)) {
        return ELFLOAD_ERR_TOO_SMALL;
    }

    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) {
        return ELFLOAD_ERR_BAD_MAGIC;
    }
    if (eh->e_ident[EI_CLASS] != ELFCLASS64) {
        return ELFLOAD_ERR_BAD_CLASS;
    }
    if (eh->e_ident[EI_DATA] != ELFDATA2LSB) {
        return ELFLOAD_ERR_BAD_DATA;
    }
    if (eh->e_version != EV_CURRENT) {
        return ELFLOAD_ERR_BAD_VERSION;
    }
    if (eh->e_machine != EM_X86_64) {
        return ELFLOAD_ERR_BAD_MACHINE;
    }
    if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN) {
        return ELFLOAD_ERR_BAD_TYPE;
    }
    if (eh->e_phentsize != sizeof(Elf64_Phdr)) {
        return ELFLOAD_ERR_BAD_PHENTSIZE;
    }
    if (eh->e_phnum == 0) {
        return ELFLOAD_ERR_NO_PHDRS;
    }

    /* Overflow-safe check that the program header table fits within file_len */
    if (eh->e_phoff > (uint64_t)file_len) {
        return ELFLOAD_ERR_PHDR_OOB;
    }
    uint64_t ph_bytes = (uint64_t)eh->e_phnum * (uint64_t)sizeof(Elf64_Phdr);
    if (ph_bytes > (uint64_t)file_len - eh->e_phoff) {
        return ELFLOAD_ERR_PHDR_OOB;
    }

    return ELFLOAD_OK;
}

elfload_err_t elfload_validate_phdrs(const uint8_t *file, size_t file_len,
                                     const Elf64_Ehdr *eh) {
    if (!file || !eh) {
        return ELFLOAD_ERR_NULL;
    }

    mem_range_t *ranges = calloc(eh->e_phnum, sizeof(mem_range_t));
    if (!ranges) {
        return ELFLOAD_ERR_OOM;
    }
    size_t n_ranges = 0;

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        Elf64_Phdr ph;
        size_t ph_off = (size_t)eh->e_phoff + (size_t)i * sizeof(Elf64_Phdr);
        memcpy(&ph, file + ph_off, sizeof(ph));

        if (ph.p_type == PT_INTERP) {
            free(ranges);
            return ELFLOAD_ERR_HAS_INTERP;
        }

        if (ph.p_type != PT_LOAD || ph.p_memsz == 0) {
            continue;
        }

        if (ph.p_filesz > ph.p_memsz) {
            free(ranges);
            return ELFLOAD_ERR_FILESZ_GT_MEMSZ;
        }

        if (ph.p_offset > (uint64_t)file_len ||
            ph.p_filesz > (uint64_t)file_len - ph.p_offset) {
            free(ranges);
            return ELFLOAD_ERR_SEG_FILE_OOB;
        }

        if (ph.p_vaddr > UINT64_MAX - ph.p_memsz) {
            free(ranges);
            return ELFLOAD_ERR_SEG_VADDR_OVERFLOW;
        }

        uint64_t seg_start = PAGE_DOWN(ph.p_vaddr);
        uint64_t seg_end   = 0;
        if (page_up_checked(ph.p_vaddr + ph.p_memsz, &seg_end) != 0) {
            free(ranges);
            return ELFLOAD_ERR_SEG_VADDR_OVERFLOW;
        }

        for (size_t j = 0; j < n_ranges; j++) {
            if (seg_start < ranges[j].end && ranges[j].start < seg_end) {
                free(ranges);
                return ELFLOAD_ERR_SEG_OVERLAP;
            }
        }

        ranges[n_ranges].start = seg_start;
        ranges[n_ranges].end   = seg_end;
        n_ranges++;
    }

    free(ranges);
    return (n_ranges > 0) ? ELFLOAD_OK : ELFLOAD_ERR_NO_LOAD_SEGS;
}