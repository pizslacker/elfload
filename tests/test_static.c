/*
 * elfload
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 k!M/pizslacker
 */

/* test_static.c */
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char *argv[]) {
    printf("Hello from glibc -static! argc=%d\n", argc);
    for (int i = 0; i < argc; i++) {
        printf("  argv[%d] = %s\n", i, argv[i]);
    }
    const char *home = getenv("HOME");
    printf("  HOME = %s\n", home ? home : "(unset)");
    return 0;
}
