# qemu/Makefile — run the simulation at the DEVICE'S WIDTH.
#
# `app/host` proves the logic on a laptop, where a pointer is eight bytes and
# EITA_PTR's union is exactly as wide. The device is ILP32: the field stays
# eight bytes and the pointer becomes four. Two bugs this tree has already
# paid for were of that kind -- put_long_len's shift, and whatever is killing
# on-device simulation -- and neither was visible to any host test. This is
# the harness that can see them.
#
# What it cannot see: the bao1x core traps misaligned loads and stores and
# QEMU does not. An alignment fault passes here and faults there.

EVM   ?= ../eita-evm/c
LEANC ?= ../eita-evm/lean/c
HOST  ?= ../app/host
WAL   ?= ../app/wallet

RVCC  ?= riscv64-elf-gcc
# (not CC: make defines that one itself, so ?= would silently keep `cc`)
OBJCOPY ?= riscv64-elf-objcopy
SIZE  ?= riscv64-elf-size
QEMU  ?= qemu-system-riscv32

# The watchdog deadline, in CLINT ticks (10 MHz on -machine virt). Generous by
# default -- verifying a 50 KB bundle at this width is not fast -- and worth
# shortening (WATCHDOG_TICKS=30000000) when chasing a run that never returns.
WATCHDOG_TICKS ?= 1200000000

# -ffreestanding because there is no libc; EITA_RV32 selects the ILP32
# EvmState, which is the whole point of running this at all.
CFLAGS := -march=rv32imac_zicsr -mabi=ilp32 -O2 -g -std=c11 \
          -ffreestanding -fno-builtin -Wall -Wextra -Wno-unused-function \
          -DEITA_RV32 -DEITA_NO_LEAN_WRAPPER -DEITA_SIM_TRACE \
          $(if $(filter ../samples/safe_getthreshold.wit,$(WIT)),-DEXPECT_THRESHOLD_1,) \
          -I$(HOST) -I$(WAL) -I$(EVM) -I$(EVM)/rv32/include -I$(LEANC) \
          -DWATCHDOG_TICKS=$(WATCHDOG_TICKS) \
          $(EXTRA)

# EXTRA is for one-off diagnosis, e.g. EXTRA=-DEITA_HOST_TRACE to have every
# CALL frame announce itself. Changing it changes CFLAGS, and the objects
# depend on the Makefile, so a rebuild happens on its own.

LDFLAGS := -nostdlib -nostartfiles -T virt.ld -Wl,--gc-sections

SRC := sim_rv32.c runtime.c bundle.c \
       $(HOST)/wit_sim.c $(HOST)/wit_host.c $(HOST)/wit_create.c \
       $(HOST)/witness.c $(HOST)/wit_verify.c $(HOST)/wit_mpt.c \
       $(HOST)/wit_tx.c $(WAL)/txdecode.c \
       $(EVM)/storage_host.c $(EVM)/tx_state.c $(EVM)/world_slots.c \
       $(EVM)/generated/storage_effect.c $(EVM)/generated/host.c \
       $(EVM)/generated/sstore_gas.c $(EVM)/eita_compute.c \
       $(LEANC)/keccak.c
ASM := start.S $(EVM)/handlers-rv32.S

BUILD := build
ELF   := $(BUILD)/sim_rv32.elf

# The callback-marshalling differential: do the three host callbacks whose
# arguments are not all pointers arrive intact on rv32? Built from the same
# cbprobe.c the host builds, so the two can be compared directly.
PROBE_SRC := cbprobe_main.c cbprobe.c runtime.c \
       $(EVM)/eita_compute.c $(EVM)/tx_state.c $(EVM)/world_slots.c \
       $(EVM)/storage_host.c $(EVM)/generated/storage_effect.c \
       $(EVM)/generated/host.c $(EVM)/generated/sstore_gas.c \
       $(LEANC)/keccak.c
PROBE := $(BUILD)/cbprobe.elf

$(PROBE): $(PROBE_SRC) start.S $(EVM)/handlers-rv32.S virt.ld Makefile | $(BUILD)
	$(RVCC) $(CFLAGS) $(LDFLAGS) -o $@ $(PROBE_SRC) start.S $(EVM)/handlers-rv32.S -lgcc

probe: $(PROBE)
	@rm -f $(BUILD)/probe.txt
	@-$(QEMU) -machine virt -display none -bios none -kernel $(PROBE) \
	  -no-reboot -serial file:$(BUILD)/probe.txt < /dev/null >/dev/null 2>&1
	@cat $(BUILD)/probe.txt

.PHONY: run clean size probe
run: $(ELF)
	@echo "--- qemu-system-riscv32, machine virt ---"
	@rm -f $(BUILD)/serial.txt
	@-$(QEMU) -machine virt -display none -bios none -kernel $(ELF) \
	  -no-reboot -serial file:$(BUILD)/serial.txt < /dev/null >/dev/null 2>&1
	@cat $(BUILD)/serial.txt
	@grep -q '^PASS' $(BUILD)/serial.txt

$(ELF): $(SRC) $(ASM) virt.ld Makefile | $(BUILD)
	$(RVCC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRC) $(ASM) -lgcc
	@$(SIZE) $@

# Which bundle gets compiled in. The default is the committed sample, whose
# answer the harness also CHECKS; point WIT at another bundle to run that one
# instead, and the harness reports rather than asserts, because it has no
# expected answer for a bundle it has never seen.
WIT ?= ../samples/safe_getthreshold.wit

# The bundle is generated, so regenerate it when the sample moves -- or when
# WIT names a DIFFERENT sample. Depending on the file alone is not enough:
# pointing WIT at an older bundle leaves bundle.c newer than it, make does
# nothing, and the harness reports the previous bundle's result in full
# confidence. The stamp records which path was used, so a change of path
# is a change of dependency.
WIT_STAMP := $(BUILD)/wit.stamp

.PHONY: force
$(WIT_STAMP): force | $(BUILD)
	@echo "$(WIT)" > $@.new
	@cmp -s $@.new $@ || mv $@.new $@
	@rm -f $@.new

bundle.c: $(WIT) gen_bundle.py $(WIT_STAMP)
	python3 -I gen_bundle.py $(WIT) $@

$(BUILD):
	mkdir -p $(BUILD)

size: $(ELF)
	$(SIZE) -A $(ELF) | grep -E '^\.(text|rodata|data|bss)|Total'

clean:
	rm -rf $(BUILD)
