# Companion-computer benchmark: Raspberry Pi 5 (Cortex-A76)

Compares Ascon-AEAD128 (software) with AES-128-GCM using the ARMv8 AES/PMULL
instructions (OpenSSL), ChaCha20-Poly1305 (OpenSSL, NEON), and the portable-C
Mbed TLS builds used on the STM32F407; also the per-side handshake cost.

    bash run_pi5.sh

Runs twice: OpenSSL default (hardware crypto) and `OPENSSL_armcap=0` (generic
code). Sets the performance governor, pins to core 2, logs temperature and
throttling. Each point: 101 batches x 2000 calls, CLOCK_MONOTONIC_RAW; mean,
SD, median, min ns per call and mean cycles at the measured core frequency.
Output: `results_pi5.csv`, `results_pi5.txt`.
