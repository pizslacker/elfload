/*
 * elfload
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 k!M/pizslacker
 */

/* elfload.h */
#ifndef ELFLOAD_H
#define ELFLOAD_H

#include <elf.h>
#include <stddef.h>
#include <stdint.h>

/* Returns 0 if the ELF64 header and all PT_LOAD segments are valid,
 * or a negative error code otherwise. */
int elfload_validate_ehdr(const Elf64_Ehdr *eh, size_t file_len);
int elfload_validate_phdrs(const uint8_t *file, size_t file_len, const Elf64_Ehdr *eh);

#endif /* ELFLOAD_H */
