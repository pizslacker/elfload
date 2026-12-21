/*
 * elfload
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 k!M/pizslacker
 */

#define _POSIX_C_SOURCE 200809L

#include "elfload.h"

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#define PAGE_SIZE    4096UL
#define PAGE_DOWN(x) ((x) & ~(PAGE_SIZE - 1UL))
#define PAGE_UP(x)   (((x) + PAGE_SIZE - 1UL) & ~(PAGE_SIZE - 1UL))
#define STACK_SIZE   (8UL * 1024UL * 1024UL) /* 8 MiB target stack */

static int read_file_all(const char *path, uint8_t **out_buf, size_t *out_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(fd);
        return -1;
    }

    size_t len = (size_t)st.st_size;
    uint8_t *buf = malloc(len);
    if (!buf) {
        close(fd);
        return -1;
    }

    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);

    if (got != len) {
        free(buf);
        return -1;
    }
    *out_buf = buf;
    *out_len = len;
    return 0;
}

static int phdr_prot(uint32_t p_flags) {
    int prot = 0;
    if (p_flags & PF_R) prot |= PROT_READ;
    if (p_flags & PF_W) prot |= PROT_WRITE;
    if (p_flags & PF_X) prot |= PROT_EXEC;
    return prot;
}

/* Computes the page-aligned [min_vaddr, max_vaddr) span covering all PT_LOAD segments. */
static int compute_load_span(const uint8_t *file, const Elf64_Ehdr *eh,
                             uintptr_t *out_min, uintptr_t *out_max) {
    const Elf64_Phdr *phdrs = (const Elf64_Phdr *)(file + eh->e_phoff);
    uintptr_t min_va = UINTPTR_MAX;
    uintptr_t max_va = 0;
    int found = 0;

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) {
            continue;
        }
        uintptr_t start = PAGE_DOWN(ph->p_vaddr);
        uintptr_t end   = PAGE_UP(ph->p_vaddr + ph->p_memsz);
        if (start < min_va) min_va = start;
        if (end   > max_va) max_va = end;
        found = 1;
    }

    if (!found || max_va <= min_va) {
        return -1;
    }
    *out_min = min_va;
    *out_max = max_va;
    return 0;
}

static int load_segments(const uint8_t *file, const Elf64_Ehdr *eh,
                         uintptr_t load_bias) {
    const Elf64_Phdr *phdrs = (const Elf64_Phdr *)(file + eh->e_phoff);

    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) {
            continue;
        }

        uintptr_t vaddr     = load_bias + ph->p_vaddr;
        uintptr_t seg_start = PAGE_DOWN(vaddr);
        uintptr_t seg_end   = PAGE_UP(vaddr + ph->p_memsz);
        size_t    map_len   = seg_end - seg_start;

        void *mapped = mmap((void *)seg_start, map_len,
                            PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (mapped == MAP_FAILED) {
            perror("mmap");
            return -1;
        }

        if (ph->p_filesz > 0) {
            memcpy((void *)vaddr, file + ph->p_offset, ph->p_filesz);
        }
        /* Remaining bytes up to p_memsz (.bss) are zeroed by MAP_ANONYMOUS */

        if (mprotect((void *)seg_start, map_len, phdr_prot(ph->p_flags)) < 0) {
            perror("mprotect");
            return -1;
        }
    }
    return 0;
}

static uint64_t find_phdr_vaddr(const uint8_t *file, const Elf64_Ehdr *eh,
                                uintptr_t load_bias) {
    const Elf64_Phdr *phdrs = (const Elf64_Phdr *)(file + eh->e_phoff);
    for (uint16_t i = 0; i < eh->e_phnum; i++) {
        if (phdrs[i].p_type == PT_PHDR) {
            return (uint64_t)(load_bias + phdrs[i].p_vaddr);
        }
        if (phdrs[i].p_type == PT_LOAD &&
            eh->e_phoff >= phdrs[i].p_offset &&
            eh->e_phoff < phdrs[i].p_offset + phdrs[i].p_filesz) {
            return (uint64_t)(load_bias + phdrs[i].p_vaddr +
                              (eh->e_phoff - phdrs[i].p_offset));
        }
    }
    return 0;
}

static uintptr_t push_bytes(uintptr_t sp, const void *src, size_t len) {
    sp -= len;
    memcpy((void *)sp, src, len);
    return sp;
}

/* Builds a 16-byte aligned SysV AMD64 initial stack in a fresh mmap region.
 * Returns the final %rsp value to hand to _start. */
static uintptr_t build_sysv_stack(int target_argc, char **target_argv,
                                  char **envp, const Elf64_Ehdr *eh,
                                  uint64_t phdr_vaddr, uint64_t entry_vaddr) {
    uint8_t *stack = mmap(NULL, STACK_SIZE,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stack == MAP_FAILED) {
        perror("mmap(stack)");
        return 0;
    }

    uintptr_t sp = (uintptr_t)(stack + STACK_SIZE);

    /* Count envp entries */
    int envc = 0;
    while (envp && envp[envc]) {
        envc++;
    }

    /* 1. Copy 16 random bytes for AT_RANDOM (stack canary seed) */
    uint8_t rand_bytes[16] = { 0 };
    if (getrandom(rand_bytes, sizeof(rand_bytes), 0) != (ssize_t)sizeof(rand_bytes)) {
        memset(rand_bytes, 0x5a, sizeof(rand_bytes));
    }
    uintptr_t at_random_addr = push_bytes(sp, rand_bytes, sizeof(rand_bytes));
    sp = at_random_addr;

    /* 2. Copy argv and envp strings onto the top of the stack */
    uintptr_t *argv_ptrs = calloc((size_t)target_argc + 1, sizeof(uintptr_t));
    uintptr_t *envp_ptrs = calloc((size_t)envc + 1, sizeof(uintptr_t));
    if (!argv_ptrs || !envp_ptrs) {
        free(argv_ptrs);
        free(envp_ptrs);
        return 0;
    }

    for (int i = target_argc - 1; i >= 0; i--) {
        sp = push_bytes(sp, target_argv[i], strlen(target_argv[i]) + 1);
        argv_ptrs[i] = sp;
    }
    for (int i = envc - 1; i >= 0; i--) {
        sp = push_bytes(sp, envp[i], strlen(envp[i]) + 1);
        envp_ptrs[i] = sp;
    }

    /* 3. Build auxiliary vector */
    Elf64_auxv_t auxv[] = {
        { AT_PHDR,   { .a_val = phdr_vaddr } },
        { AT_PHENT,  { .a_val = eh->e_phentsize } },
        { AT_PHNUM,  { .a_val = eh->e_phnum } },
        { AT_PAGESZ, { .a_val = PAGE_SIZE } },
        { AT_ENTRY,  { .a_val = entry_vaddr } },
        { AT_RANDOM, { .a_val = at_random_addr } },
        { AT_UID,    { .a_val = (uint64_t)getuid() } },
        { AT_EUID,   { .a_val = (uint64_t)geteuid() } },
        { AT_GID,    { .a_val = (uint64_t)getgid() } },
        { AT_EGID,   { .a_val = (uint64_t)getegid() } },
        { AT_NULL,   { .a_val = 0 } }
    };
    size_t n_auxv = sizeof(auxv) / sizeof(auxv[0]);

    /* 4. Align stack so that final %rsp (pointing at argc) is 16-byte aligned */
    size_t ptr_slots = 1 + (size_t)target_argc + 1 + (size_t)envc + 1 + (n_auxv * 2);
    size_t table_bytes = ptr_slots * sizeof(uint64_t);

    sp &= ~0xFUL;
    if ((sp - table_bytes) & 0xFUL) {
        sp -= 8;
    }

    /* 5. Push auxv, envp[], argv[], and argc from high to low */
    sp = push_bytes(sp, auxv, sizeof(auxv));

    uint64_t null_qword = 0;
    sp = push_bytes(sp, &null_qword, sizeof(null_qword));
    for (int i = envc - 1; i >= 0; i--) {
        uint64_t p = (uint64_t)envp_ptrs[i];
        sp = push_bytes(sp, &p, sizeof(p));
    }

    sp = push_bytes(sp, &null_qword, sizeof(null_qword));
    for (int i = target_argc - 1; i >= 0; i--) {
        uint64_t p = (uint64_t)argv_ptrs[i];
        sp = push_bytes(sp, &p, sizeof(p));
    }

    uint64_t argc64 = (uint64_t)target_argc;
    sp = push_bytes(sp, &argc64, sizeof(argc64));

    free(argv_ptrs);
    free(envp_ptrs);
    return sp;
}

/* Switch %rsp to the crafted SysV stack, zero %rdx (no rtld_fini), and jmp to _start. */
__attribute__((noreturn))
static void trampoline_to_entry(uint64_t entry, uintptr_t sp) {
    __asm__ volatile(
        "mov %0, %%rsp\n\t"
        "xor %%rdx, %%rdx\n\t"
        "jmp *%1\n\t"
        :
        : "r"(sp), "r"(entry)
        : "rdx", "memory"
    );
    __builtin_unreachable();
}

int main(int argc, char *argv[], char *envp[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <static-elf64-binary> [args...]\n", argv[0]);
        return 1;
    }

    uint8_t *file = NULL;
    size_t file_len = 0;
    if (read_file_all(argv[1], &file, &file_len) != 0) {
        fprintf(stderr, "elfload: failed to read %s\n", argv[1]);
        return 1;
    }

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)file;
    elfload_err_t err = elfload_validate_ehdr(eh, file_len);
    if (err != ELFLOAD_OK) {
        fprintf(stderr, "elfload: %s: %s\n", argv[1], elfload_strerror(err));
        free(file);
        return 1;
    }

    err = elfload_validate_phdrs(file, file_len, eh);
    if (err != ELFLOAD_OK) {
        fprintf(stderr, "elfload: %s: %s\n", argv[1], elfload_strerror(err));
        free(file);
        return 1;
    }

    uintptr_t load_bias = 0;
    if (eh->e_type == ET_DYN) {
        uintptr_t min_va = 0, max_va = 0;
        if (compute_load_span(file, eh, &min_va, &max_va) != 0) {
            fprintf(stderr, "elfload: %s: invalid PT_LOAD span\n", argv[1]);
            free(file);
            return 1;
        }
        size_t total_span = max_va - min_va;
        void *base = mmap(NULL, total_span, PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (base == MAP_FAILED) {
            perror("mmap(base)");
            free(file);
            return 1;
        }
        load_bias = (uintptr_t)base - min_va;
    }

    if (load_segments(file, eh, load_bias) != 0) {
        fprintf(stderr, "elfload: %s: failed to map PT_LOAD segments\n", argv[1]);
        free(file);
        return 1;
    }

    uint64_t phdr_vaddr = find_phdr_vaddr(file, eh, load_bias);
    uint64_t entry      = (uint64_t)(load_bias + eh->e_entry);

    uintptr_t sp = build_sysv_stack(argc - 1, &argv[1], envp, eh,
                                    phdr_vaddr, entry);
    if (sp == 0) {
        free(file);
        return 1;
    }

    free(file);
    trampoline_to_entry(entry, sp);
}