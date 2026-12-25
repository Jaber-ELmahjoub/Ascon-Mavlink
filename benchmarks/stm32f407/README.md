# Real-hardware benchmark: STM32F407G-DISC1 (168 MHz)

Measures Ascon-AEAD128, ChaCha20-Poly1305 and AES-128-GCM (encrypt and decrypt
separately) and the per-side handshake cost with the Cortex-M4 DWT cycle
counter on a real STM32F407VG. This replaces the emulated instruction counts of
`../cortex-m4` (QEMU) with measured cycles.

## Setup (Ubuntu / WSL 2)

```bash
sudo apt install -y git make python3 gcc-arm-none-eabi picolibc-arm-none-eabi openocd stlink-tools
```
Board on CN1 (Mini-USB, ST-LINK). Under WSL, attach it first from an
administrator PowerShell: `usbipd attach --wsl --busid <BUSID>`.

## Run

```bash
./run_f407.sh                         # Ascon armv7m_lowsize, -O2 (paper setting)
VARIANT=opt32_lowsize ./run_f407.sh   # portable C Ascon
```
Takes 2-4 minutes. Output: `results_f407_<variant>.csv` and `.txt`.

## Method

* Clock: 8 MHz HSE crystal -> PLL -> 168 MHz; flash 5 wait states, ART
  accelerator (prefetch, I- and D-cache) on. The log reports the clock source
  and frequency read back from the RCC registers.
* Code in flash, data and stack in SRAM, no interrupts, no RTOS.
* Each call is timed individually with DWT_CYCCNT; 10 untimed warm-up calls,
  then n = 1000 timed calls (100 for the pairing-only key generation). The
  cost of reading the counter is subtracted. Reported: mean, sample SD, min,
  median, max (cycles) and mean in microseconds.
* AEAD: 10-byte MAVLink header as associated data, payload sizes 9-255 bytes.
  Decryption is checked (tag must verify); `verification_failures` must be 0.
* Handshake (per side): X25519 ephemeral key, X25519 shared secret,
  Ascon-XOF128 over ss || TH (128 B), Ed25519 sign of the 102-byte labelled
  transcript, Ed25519 verify of the peer's signature, and the whole sequence
  timed as one block.
* Results are printed through ARM semihosting by OpenOCD between
  measurements, never inside a timed region.
* Toolchain: arm-none-eabi-gcc, picolibc, `-mcpu=cortex-m4 -mthumb -O2`,
  ascon-c @446347f, Monocypher, Mbed TLS 3.6.2 (software AES tables).
