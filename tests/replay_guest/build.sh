#!/bin/sh
# build.sh OUTDIR: guest.elf (symbols, 64-bit) and guest.elf32 (what QEMU -kernel loads)
set -e
cd "$(dirname "$0")"
gcc -O1 -g -Wall -ffreestanding -fno-pic -no-pie -mno-red-zone -mcmodel=small -fno-stack-protector \
    -fcf-protection=none -fno-asynchronous-unwind-tables -nostdlib -static -z noexecstack \
    -Wl,--build-id=none -T link.ld -o "$1/guest.elf" boot.S guest.c
objcopy -O elf32-i386 "$1/guest.elf" "$1/guest.elf32"
