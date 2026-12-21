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
