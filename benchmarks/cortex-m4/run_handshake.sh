#!/usr/bin/env bash
# run_handshake.sh -- per-side cost of the three-message handshake (Table III)
# on an emulated Cortex-M4 (instructions retired, QEMU -icount shift=0).
# Uses the same toolchain conditions as run_m4.sh; Monocypher and ascon-c are
# taken from ../../src (run `make deps` there first).
set -e
OPT=${OPT:--O2}
X=../../src/ascon-c/crypto_hash/asconxof128/armv7m_lowsize
M=../../src/Monocypher/src
[ -d "$X" ] && [ -d "$M" ] || { echo "run 'make deps' in src/ first"; exit 1; }
XS=""
for c in "$X"/*.c; do [ "$(basename "$c")" = printstate.c ] && continue; XS="$XS $c"; done
for s in "$X"/*.S; do [ -e "$s" ] && XS="$XS $s"; done
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb $OPT -DNDEBUG \
  -nostartfiles --specs=picolibc.specs -T link.ld \
  -I. -I$M -I$M/optional -I$X -I../../src/ascon-c/tests \
  startup.c bench_handshake.c $XS $M/monocypher.c $M/optional/monocypher-ed25519.c \
  -o bench_handshake.elf
qemu-system-arm -M mps2-an386 -cpu cortex-m4 -nographic -icount shift=0 \
  -semihosting-config enable=on,target=native -kernel bench_handshake.elf \
  2>&1 | tee results_handshake.txt
echo; echo "-> results_handshake.txt"
