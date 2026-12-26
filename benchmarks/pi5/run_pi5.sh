#!/usr/bin/env bash
# run_pi5.sh -- Ascon-AEAD128 vs hardware-accelerated AES-128-GCM on a Raspberry Pi 5.
#
#   bash run_pi5.sh            # ~5-10 minutes
#
# Output: results_pi5.csv (one row per measurement), results_pi5.txt (full log)
set -e
cd "$(dirname "$0")"
SRC=../../src
MB=../cortex-m4/mbedtls

echo "== dependencies =="
sudo apt-get install -y build-essential git libssl-dev python3 >/dev/null
[ -d $SRC/ascon-c ] && [ -d $SRC/Monocypher ] || make -C $SRC deps
[ -d $MB ] || git clone --depth 1 -b v3.6.2 https://github.com/Mbed-TLS/mbedtls.git $MB

echo "== build =="
A=$SRC/ascon-c/crypto_aead/asconaead128/opt64
X=$SRC/ascon-c/crypto_hash/asconxof128/opt64
MO=$SRC/Monocypher/src
MBS=""
for f in aes gcm chacha20 poly1305 chachapoly platform_util cipher cipher_wrap constant_time; do
  MBS="$MBS $MB/library/$f.c"
done
gcc -O2 -mcpu=native -DNDEBUG -DASCON_INLINE_MODE=1 \
    -DMBEDTLS_CONFIG_FILE='"mbedtls_cfg.h"' -I. -I../cortex-m4 -I$MB/include -I$MB/library \
    -I$A -I$X -I$SRC/ascon-c/tests -I$MO -I$MO/optional \
    bench_pi5.c $A/aead.c $X/hash.c $MO/monocypher.c $MO/optional/monocypher-ed25519.c $MBS \
    -lcrypto -lm -o bench_pi5

LOG=results_pi5.txt
{
  echo "INFO,model,$(tr -d '\0' < /proc/device-tree/model 2>/dev/null || echo unknown)"
  echo "INFO,kernel,$(uname -r)"
  echo "INFO,os,$(. /etc/os-release && echo "$PRETTY_NAME")"
  echo "INFO,governor_before,$(cat /sys/devices/system/cpu/cpu2/cpufreq/scaling_governor)"
} > $LOG

echo "== CPU at full speed (performance governor) =="
for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do echo performance | sudo tee $g >/dev/null; done
echo "INFO,governor,$(cat /sys/devices/system/cpu/cpu2/cpufreq/scaling_governor)" >> $LOG
command -v vcgencmd >/dev/null && {
  echo "INFO,temp_before,$(vcgencmd measure_temp)" >> $LOG
  echo "INFO,throttled_before,$(vcgencmd get_throttled)" >> $LOG
}

echo "== run 1/2: OpenSSL with ARMv8 crypto + NEON (default) =="
BENCH_LABEL=default ./bench_pi5 | tee -a $LOG | grep -E "^INFO" || true
echo "   cooling down 60 s..."; sleep 60
echo "== run 2/2: OpenSSL forced to generic code (OPENSSL_armcap=0) =="
OPENSSL_armcap=0 BENCH_LABEL=armcap0 ./bench_pi5 | tee -a $LOG | grep -E "^INFO" || true

command -v vcgencmd >/dev/null && {
  echo "INFO,temp_after,$(vcgencmd measure_temp)" >> $LOG
  echo "INFO,throttled_after,$(vcgencmd get_throttled)" >> $LOG
}
grep '^CSV,' $LOG | sed 's/^CSV,//' | awk 'NR==1 || !/^label,/' > results_pi5.csv
grep -E "^INFO,(model|temp|throttled|governor)" $LOG
python3 summarize_pi5.py results_pi5.csv
echo "-> results_pi5.csv, results_pi5.txt"
