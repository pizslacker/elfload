CC      := gcc
AS      := as
LD      := ld
CFLAGS  := -std=c99 -O2 -Wall -Wextra -Wpedantic -Wshadow -Isrc \
           -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE
LDFLAGS := -fPIE -pie
TARGET  := elfload

PREFIX  ?= /usr/local
BINDIR  := $(DESTDIR)$(PREFIX)/bin
MANDIR  := $(DESTDIR)$(PREFIX)/share/man/man1

SAN_FLAGS := -std=c99 -g3 -Wall -Wextra -Wpedantic -Wshadow -Isrc \
             -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE \
             -fsanitize=address,undefined

SRCS := src/elfload.c src/elfload_validate.c
OBJS := $(SRCS:.c=.o)

.PHONY: all debug test run run-static run-static-pie install uninstall clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)
	strip $(TARGET)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -fPIE -c -o $@ $<

tests/hello: tests/hello.S
	$(AS) -o tests/hello.o tests/hello.S && $(LD) -o tests/hello tests/hello.o

run: $(TARGET) tests/hello
	./$(TARGET) ./tests/hello

tests/test_static: tests/test_static.c
	$(CC) -static -O2 -Wall -Wextra -o $@ $<

run-static: $(TARGET) tests/test_static
	./$(TARGET) ./tests/test_static foo bar

tests/test_static_pie: tests/test_static.c
	$(CC) -static-pie -O2 -Wall -Wextra -o $@ $<

run-static-pie: $(TARGET) tests/test_static_pie
	./$(TARGET) ./tests/test_static_pie foo bar

debug: CFLAGS += -g3 -fsanitize=address,undefined
debug: LDFLAGS += -fsanitize=address,undefined
debug: clean all

test: tests/test_elfload.c src/elfload_validate.c src/elfload.h
	$(CC) $(SAN_FLAGS) -o test_elfload tests/test_elfload.c src/elfload_validate.c
	./test_elfload
	rm -f test_elfload

install: $(TARGET) elfload.1
	install -d $(BINDIR) $(MANDIR)
	install -m 755 $(TARGET) $(BINDIR)/$(TARGET)
	install -m 644 elfload.1 $(MANDIR)/elfload.1

uninstall:
	rm -f $(BINDIR)/$(TARGET) $(MANDIR)/elfload.1

clean:
	rm -f $(OBJS) $(TARGET) tests/hello.o tests/hello tests/test_static tests/test_static_pie test_elfload
