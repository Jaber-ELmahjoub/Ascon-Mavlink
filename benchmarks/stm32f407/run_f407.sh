#!/usr/bin/env bash
# run_f407.sh -- build, flash and run the real-hardware benchmark on an
# STM32F407G-DISC1 connected through its on-board ST-LINK (CN1, Mini-USB).
#
#   ./run_f407.sh                       # Ascon armv7m_lowsize, -O2 (paper)
#   VARIANT=opt32_lowsize ./run_f407.sh # portable C Ascon
#   SUDO= ./run_f407.sh                 # if udev rules let you use OpenOCD without sudo
#
# Output: results_f407_<variant>.csv (one row per measurement) and
#         results_f407_<variant>.txt (full log, including INFO lines).
# A full run takes about 2-4 minutes.
set -e
cd "$(dirname "$0")"
VARIANT=${VARIANT:-armv7m_lowsize}
OPT=${OPT:--O2}
SUDO=${SUDO-sudo}
ELF=build/$VARIANT/bench_f407.elf
LOG=results_f407_$VARIANT.txt
CSV=results_f407_$VARIANT.csv

[ -d ../../src/ascon-c ] && [ -d ../../src/Monocypher ] && [ -d ../cortex-m4/mbedtls ] || make deps
make VARIANT="$VARIANT" OPT="$OPT"

echo "flashing and running on the board (Ctrl-C to abort)..."
rm -f "$LOG"
$SUDO openocd -f board/stm32f4discovery.cfg \
  -c "program $ELF verify" \
  -c "arm semihosting enable" \
  -c "reset run" > "$LOG" 2>&1 &
OCD=$!

for i in $(seq 1 600); do                  # up to 10 minutes
  sleep 1
  if grep -q "##END##" "$LOG" 2>/dev/null; then break; fi
  if ! kill -0 $OCD 2>/dev/null; then echo "OpenOCD stopped:"; tail -20 "$LOG"; exit 1; fi
  [ $((i % 15)) -eq 0 ] && echo "  ... $(grep -c '^CSV,' "$LOG") rows so far"
done
$SUDO kill $OCD 2>/dev/null || true
wait $OCD 2>/dev/null || true

if ! grep -q "##END##" "$LOG"; then
  echo "timed out; last lines of the log:"; tail -20 "$LOG"; exit 1
fi
grep '^CSV,' "$LOG" | sed 's/^CSV,//' > "$CSV"
grep '^INFO,' "$LOG"
echo
python3 summarize.py "$CSV"
echo
echo "-> $CSV"
echo "-> $LOG"
