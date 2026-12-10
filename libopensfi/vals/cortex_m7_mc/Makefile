# Copyright 2026 Google LLC
# SPDX-License-Identifier: BSD-2-Clause-Patent

# Bare-metal 32-bit ARM Cortex-M7 (QEMU mps2-an500) openSFI MC firmware build.
ARM_CC   ?= arm-none-eabi-gcc
ARM_SIZE ?= arm-none-eabi-size
ROOT     := ../..
OUT_DIR  ?= ../../../build/cortex-m7

CFLAGS := -mcpu=cortex-m7 -mthumb -Os -ffreestanding -nostdlib \
          -ffunction-sections -fdata-sections -Wall -Wextra -Werror \
          -I$(ROOT)/include -I$(ROOT)/src/common

LDFLAGS := -T linker.ld -nostdlib -Wl,--gc-sections

SRCS := startup.c \
        mc_main.c \
        $(ROOT)/src/common/TransferList.c \
        $(ROOT)/src/common/UpciWire.c \
        $(ROOT)/src/common/SfiCrypto.c

ELF := $(OUT_DIR)/opensfi_mc_m7.elf

.PHONY: all clean

all: $(ELF)

$(ELF): $(SRCS) linker.ld
	@mkdir -p $(OUT_DIR)
	$(ARM_CC) $(CFLAGS) $(SRCS) -o $(ELF) $(LDFLAGS) -lgcc
	$(ARM_SIZE) $(ELF)

clean:
	rm -rf $(OUT_DIR)
