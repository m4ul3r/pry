#!/bin/sh
# build.sh OUTDIR [GUEST]: the program for one of the guests in check.py
set -e
cd "$(dirname "$0")"
common="-O1 -g -Wall -ffreestanding -fno-pic -no-pie -fno-stack-protector -fno-asynchronous-unwind-tables
        -nostdlib -static -z noexecstack -Wl,--build-id=none -Wl,--no-warn-rwx-segments"
case "${2:-x86_64}" in
x86_64) # guest.elf has the symbols, guest.elf32 is what QEMU loads
    gcc $common -mno-red-zone -mcmodel=small -fcf-protection=none -T link.ld -o "$1/guest.elf" boot.S guest.c
    objcopy -O elf32-i386 "$1/guest.elf" "$1/guest.elf32" ;;
arm64*)
    aarch64-linux-gnu-gcc $common -march=armv8-a -mno-outline-atomics -T arm.ld -o "$1/arm64.elf" arm64.S arm64.c ;;
arm32*)
    [ "$2" = arm32-lpae ] && common="$common -DLPAE"
    arm-linux-gnueabihf-gcc $common -march=armv7-a+neon-vfpv4 -marm -mfloat-abi=hard -T arm.ld -o "$1/arm32.elf" \
        arm32.S arm32.c ;;
esac
