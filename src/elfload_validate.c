/*
 * elfload
 * Copyright (C) k!M/pizslacker 2026
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

#include "elfload.h"

#include <stdlib.h>
#include <string.h>

#define PAGE_SIZE 4096UL
#define PAGE_DOWN(x) ((x) & ~(PAGE_SIZE - 1UL))
#define PAGE_UP(x)   (((x) + PAGE_SIZE - 1UL) & ~(PAGE_SIZE - 1UL))

typedef struct {
    uintptr_t start;
    uintptr_t end;
} mem_range_t;

static int cmp_ranges(const void *a, const void *b) {
    const mem_range_t *ra = (const mem_range_t *)a;
    const mem_range_t *rb = (const mem_range_t *)b;
    if (ra->start < rb->start) return -1;
    if (ra->start > rb->start) return 1;
    return 0;
}

int elfload_validate_ehdr(const Elf64_Ehdr *eh, size_t file_len) {
    if (!eh || file_len < sizeof(Elf64_Ehdr)) return -1;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) return -1;
    if (eh->e_ident[EI_CLASS] != ELFCLASS64) return -1;
    if (eh->e_ident[EI_DATA] != ELFDATA2LSB) return -1;
    if (eh->e_machine != EM_X86_64) return -1;
    if (eh->e_type != ET_EXEC) return -1;
    if (eh->e_phentsize != sizeof(Elf64_Phdr)) return -1;
    if (eh->e_phnum == 0) return -1;

    if (eh->e_phoff > file_len ||
        (size_t)eh->e_phnum > (file_len - eh->e_phoff) / sizeof(Elf64_Phdr)) {
        return -1;
    }
    return 0;
}

int elfload_validate_phdrs(const uint8_t *file, size_t file_len, const Elf64_Ehdr *eh) {
    if (!file || !eh || elfload_validate_ehdr(eh, file_len) != 0) {
        return -1;
    }

    mem_range_t *ranges = calloc(eh->e_phnum, sizeof(*ranges));
    if (!ranges) return -1;
    size_t n_ranges = 0;

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        Elf64_Phdr ph;
        memcpy(&ph, file + eh->e_phoff + (size_t)i * sizeof(ph), sizeof(ph));

        if (ph.p_type != PT_LOAD || ph.p_memsz == 0) {
            continue;
        }

        /* Reject filesz > memsz and out-of-bounds p_offset / p_filesz */
        if (ph.p_filesz > ph.p_memsz) {
            free(ranges);
            return -1;
        }
        if (ph.p_offset > file_len || ph.p_filesz > file_len - ph.p_offset) {
            free(ranges);
            return -1;
        }
        /* Overflow guard on p_vaddr + p_memsz and PAGE_UP */
        if (ph.p_memsz > UINTPTR_MAX - ph.p_vaddr ||
            ph.p_vaddr + ph.p_memsz > UINTPTR_MAX - (PAGE_SIZE - 1UL)) {
            free(ranges);
            return -1;
        }

        ranges[n_ranges].start = PAGE_DOWN(ph.p_vaddr);
        ranges[n_ranges].end   = PAGE_UP(ph.p_vaddr + ph.p_memsz);
        n_ranges++;
    }

    if (n_ranges == 0) {
        free(ranges);
        return -1;
    }

    qsort(ranges, n_ranges, sizeof(*ranges), cmp_ranges);
    for (size_t i = 1; i < n_ranges; i++) {
        if (ranges[i].start < ranges[i - 1].end) {
            free(ranges);
            return -1; /* Overlapping page-aligned PT_LOAD segments */
        }
    }

    free(ranges);
    return 0;
}
