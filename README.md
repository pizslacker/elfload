# elfload

A minimal, zero-dependency C99 static ELF64 loader for x86_64 Linux.

It validates headers and segments, maps `PT_LOAD` regions via `mmap`/`mprotect`, constructs a System V AMD64 initial process stack, and trampolines directly to `_start`—capable of running both freestanding assembly payloads and `glibc -static` binaries.

## Build, Test & Run
```bash
# Release build (compiled with -fPIE -pie so MAP_FIXED avoids colliding with the loader)
make

# Debug build with ASan + UBSan
make debug

# Run header, bounds, overflow, and overlap validation tests under ASan + UBSan
make test

# Assemble tests/hello.S and execute it through ./elfload
make run

# Compile tests/test_static.c with -static and run it through ./elfload
make run-static

# Remove build artifacts
make clean
```

## Example (static-PIE)
```bash
gcc -static-pie -O2 -o tests/test_static_pie tests/test_static.c
./elfload ./tests/test_static_pie foo bar
```

## Project Structure
```text
elfload/
├── .github/
│   └── workflows/
│       └── main.yml        # GitHub Actions CI (GCC + Clang matrix, tests, run, run-static)
├── src/
│   ├── elfload.h           # Pure ELF64 header/segment validation declarations
│   ├── elfload_validate.c  # Bounds, overflow, and page-aligned overlap checks
│   └── elfload.c           # Segment loader, ET_DYN load_bias, SysV stack, and trampoline
├── tests/
│   ├── hello.S             # Minimal freestanding x86_64 syscall payload
│   ├── test_elfload.c      # ASan/UBSan validation unit tests
│   └── test_static.c       # glibc -static / -static-pie integration test
├── elfload.1               # groff manual page
└── Makefile                # C99 PIE build, debug, test, run, run-static, and install
```

## What a Static Loader Actually Does

  1. Validate `Elf64_Ehdr`: Check magic (`\x7fELF`), `ELFCLASS64`, `ELFDATA2LSB`, `EM_X86_64`, and `ET_EXEC` (or `ET_DYN` for static-PIE with a base offset).
  2. Parse `Elf64_Phdr` table: Walk `e_phnum` entries starting at `e_phoff`. Ignore everything except `PT_LOAD` for the core loader.
  3. Map `PT_LOAD` segments:
    - Page-align `p_vaddr` down (`vaddr_aligned = p_vaddr & ~0xFFF`) and adjust the mapping size accordingly.
    - `mmap(..., PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0)` the full `p_memsz` span (which covers `.bss` automatically via zero-filled pages).
    - Copy `p_filesz` bytes from file offset `p_offset` into `p_vaddr`.
    - Call `mprotect()` to apply the exact `PF_R/PF_W/PF_X` permissions.
  4. Build the stack & jump to `e_entry`: Push `argc`, `argv[]`, `NULL`, `envp[]`, `NULL` (and minimal `auxv[]` if loading glibc static binaries), clear registers, and jump to `e_entry`.

### How the SysV Stack Trampoline Works

Freestanding binaries can be jumped to directly at `e_entry`, but `glibc -static` expects the same initial stack layout the Linux kernel provides before `_start` runs:

1. **Allocate a fresh stack**: An 8 MiB anonymous region is mapped with `MAP_STACK`.
2. **Seed AT_RANDOM**: 16 random bytes (via `getrandom()`) are pushed to the top of the stack for glibc's stack canary (`__stack_chk_guard`) and pointer mangling.
3. **Copy strings**: Target `argv` and `envp` strings are copied downward from high memory, recording their addresses.
4. **Build `auxv`**: Populates `AT_PHDR`, `AT_PHENT`, `AT_PHNUM`, `AT_PAGESZ`, `AT_ENTRY`, `AT_RANDOM`, `UID/GID` entries, and `AT_NULL`.
5. **Align & push tables**: Adjusts the stack pointer so the final `%rsp` (pointing at `argc`) is 16-byte aligned, then pushes `auxv`, `NULL`, `envp[]`, `NULL`, `argv[]`, and `argc`.
6. **Trampoline**: A short inline assembly block loads `%rsp`, zeroes `%rdx` (no dynamic linker `rtld_fini` callback), and executes `jmp *%entry` without returning.

Why `-fPIE -pie` on `elfload`? Compiling the loader itself as `PIE` keeps `elfload` mapped at a high address (`0x5555...`), so `MAP_FIXED` at a typical `ET_EXEC` address like `0x400000` won't collide with the loader's own `.text` segment.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

Copyright (C) k!M/pizslacker 2026
