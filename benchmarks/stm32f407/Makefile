# Real-hardware benchmark for the STM32F407G-DISC1 (168 MHz, DWT cycles).
#
#   make              build bench_f407.elf
#   make flash-run    flash it, run it, collect results (same as ./run_f407.sh)
#
# Dependencies (fetched by `make deps`): ascon-c @446347f and Monocypher in
# ../../src, Mbed TLS 3.6.2 in ../cortex-m4/mbedtls (same as the QEMU runs).

VARIANT ?= armv7m_lowsize
OPT     ?= -O2
CC      := arm-none-eabi-gcc
LD      := arm-none-eabi-ld
OBJCOPY := arm-none-eabi-objcopy
SRC     := ../../src
ASCON   := $(SRC)/ascon-c
MONO    := $(SRC)/Monocypher/src
MB      := ../cortex-m4/mbedtls
AEAD    := $(ASCON)/crypto_aead/asconaead128/$(VARIANT)
XOF     := $(ASCON)/crypto_hash/asconxof128/$(VARIANT)
B       := build/$(VARIANT)

CFLAGS  := -mcpu=cortex-m4 -mthumb -mfloat-abi=soft $(OPT) -DNDEBUG \
           -ffunction-sections -fdata-sections -Wall -Wno-unused-function
LDFLAGS := -nostartfiles --specs=picolibc.specs -T link.ld -Wl,--gc-sections

AEAD_SRC := $(filter-out %/printstate.c,$(wildcard $(AEAD)/*.c)) $(wildcard $(AEAD)/*.S)
XOF_SRC  := $(filter-out %/printstate.c,$(wildcard $(XOF)/*.c)) $(wildcard $(XOF)/*.S)
MB_SRC   := $(addprefix $(MB)/library/,aes.c gcm.c chacha20.c poly1305.c chachapoly.c \
              platform_util.c cipher.c cipher_wrap.c constant_time.c)

all: $(B)/bench_f407.elf

deps:
	$(MAKE) -C $(SRC) deps
	@test -d $(MB) || git clone --depth 1 -b v3.6.2 https://github.com/Mbed-TLS/mbedtls.git $(MB)

# The AEAD and XOF trees each define the same permutation symbols. Link the
# XOF into one relocatable object and keep only crypto_hash global.
$(B)/xof.o: $(XOF_SRC)
	@mkdir -p $(B)/xof
	for f in $(XOF_SRC); do $(CC) $(CFLAGS) -I$(XOF) -I$(ASCON)/tests -c $$f \
	   -o $(B)/xof/$$(basename $$f).o || exit 1; done
	$(LD) -r -o $@.tmp $(B)/xof/*.o
	$(OBJCOPY) --keep-global-symbol=crypto_hash $@.tmp $@ && rm -f $@.tmp

$(B)/bench_f407.elf: bench_f407.c startup.c link.ld $(B)/xof.o
	$(CC) $(CFLAGS) -DBENCH_ASCON_IMPL='"$(VARIANT)"' -DBUILD_OPT='"$(OPT)"' \
	  -DMBEDTLS_CONFIG_FILE='"mbedtls_cfg.h"' \
	  -I. -I$(MB)/include -I$(MB)/library -I$(AEAD) -I$(ASCON)/tests \
	  -I$(MONO) -I$(MONO)/optional \
	  startup.c bench_f407.c $(AEAD_SRC) $(B)/xof.o $(MONO)/monocypher.c \
	  $(MONO)/optional/monocypher-ed25519.c $(MB_SRC) $(LDFLAGS) \
	  -Wl,-Map=$(B)/bench_f407.map -o $@
	arm-none-eabi-size $@

flash-run: all
	VARIANT=$(VARIANT) OPT="$(OPT)" ./run_f407.sh

clean:
	rm -rf build

.PHONY: all deps flash-run clean
