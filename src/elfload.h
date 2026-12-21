/*
 * elfload
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 k!M/pizslacker
 */

#ifndef ELFLOAD_H
#define ELFLOAD_H

#include <elf.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    ELFLOAD_OK = 0,
    ELFLOAD_ERR_NULL,
    ELFLOAD_ERR_TOO_SMALL,
    ELFLOAD_ERR_BAD_MAGIC,
    ELFLOAD_ERR_BAD_CLASS,
    ELFLOAD_ERR_BAD_DATA,
    ELFLOAD_ERR_BAD_VERSION,
    ELFLOAD_ERR_BAD_MACHINE,
    ELFLOAD_ERR_BAD_TYPE,
    ELFLOAD_ERR_BAD_PHENTSIZE,
    ELFLOAD_ERR_NO_PHDRS,
    ELFLOAD_ERR_PHDR_OOB,
    ELFLOAD_ERR_HAS_INTERP,
    ELFLOAD_ERR_FILESZ_GT_MEMSZ,
    ELFLOAD_ERR_SEG_FILE_OOB,
    ELFLOAD_ERR_SEG_VADDR_OVERFLOW,
    ELFLOAD_ERR_SEG_OVERLAP,
    ELFLOAD_ERR_NO_LOAD_SEGS,
    ELFLOAD_ERR_OOM
} elfload_err_t;

const char *elfload_strerror(elfload_err_t err);

elfload_err_t elfload_validate_ehdr(const Elf64_Ehdr *eh, size_t file_len);
elfload_err_t elfload_validate_phdrs(const uint8_t *file, size_t file_len,
                                     const Elf64_Ehdr *eh);

#endif /* ELFLOAD_H */