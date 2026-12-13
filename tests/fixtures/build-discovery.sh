#!/bin/sh
# Regenerate the small ARM oracle. The benchmark gives Ghidra only the stripped file.
set -eu
cd "$(dirname "$0")"
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
clang-18 --target=armv7-none-eabi -mcpu=cortex-a9 -marm -nostdlib -static -O1 -fno-optimize-sibling-calls -fuse-ld=lld-18 -Wl,-z,max-page-size=256,--build-id=none discovery.c -o "$d/input.elf"
llvm-strip-18 --strip-all "$d/input.elf" -o discovery.elf
chmod 644 discovery.elf
llvm-nm-18 "$d/input.elf" | awk '$3 ~ /^(flag|parity|combine|lookup|extra|commit|tick|steps|leaf17|leaf18|leaf19|leaf20|indexed|increment|decrement|advance|retreat|threshold|select_min)$/ {print $3, $1}' > discovery.symbols
