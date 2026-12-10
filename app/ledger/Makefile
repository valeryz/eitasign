# app/ledger — the Ledger-compatible host interface, built and tested here.
#
# Pure byte manipulation with no device dependency, which is why it is tested
# on this machine: the framing either matches what MetaMask's client sends and
# expects or it does not, and that is decidable without hardware.
CFLAGS ?= -O1 -g -std=c11 -Wall -Wextra \
          -fsanitize=address,undefined -fno-sanitize-recover=all
INC    := -I.

# The device build is a different ABI; compile-only, since correctness is the
# host's job and these sources have no target-specific arithmetic.
RV32_CC    ?= riscv64-elf-gcc
RV32_SIZE  ?= riscv64-elf-size
RV32_FLAGS ?= -march=rv32imac -mabi=ilp32 -O2 -ffreestanding -Wall -Wextra \
              -DEITA_RV32
# -ffreestanding still needs a string.h for memcpy/memset; the engine supplies
# the freestanding shims this target builds against.
EVM        ?= ../../eita-evm/c
LEANC      ?= ../../eita-evm/lean/c

BUILD := build

.PHONY: test apdu ethapp rv32 all clean
all: test

test: apdu ethapp

## The HID framing, both directions. The load-bearing check is a round trip
## over every APDU length 0..400, because the boundaries (57 fits one report,
## 58 does not, 116 fits two) are where framing goes wrong, and hand-picked
## lengths miss the one that matters.
apdu: $(BUILD)/test_apdu
	$(BUILD)/test_apdu

$(BUILD)/test_apdu: apdu.c test_apdu.c apdu.h | $(BUILD)
	$(CC) $(CFLAGS) $(INC) -o $@ apdu.c test_apdu.c

## The command layer, with stub hooks. The checks that matter are negative:
## a refused confirmation must return 0x6985 and NEVER reach the signer, a
## chunked transaction must reassemble into exactly the bytes the host sent,
## and an Lc that disagrees with the real length must not be trusted.
ethapp: $(BUILD)/test_ethapp
	$(BUILD)/test_ethapp

# eip712.c supplies the 0x19 0x01 hash the typed-data command signs. The
# command layer calls it rather than re-deriving it, so that what a host asks
# to sign and what the device would compute from fields come from one place.
$(BUILD)/test_ethapp: ethapp.c test_ethapp.c ethapp.h | $(BUILD)
	$(CC) $(CFLAGS) $(INC) -I../wallet -DEITA_NO_LEAN_WRAPPER -I$(LEANC) -o $@ \
	  ethapp.c test_ethapp.c ../wallet/eip712.c $(LEANC)/keccak.c

rv32: | $(BUILD)
	$(RV32_CC) $(RV32_FLAGS) -I. -I$(EVM)/rv32/include -c apdu.c -o $(BUILD)/apdu.rv32.o
	$(RV32_CC) $(RV32_FLAGS) -I. -I$(EVM)/rv32/include -c ethapp.c -o $(BUILD)/ethapp.rv32.o
	$(RV32_SIZE) -t $(BUILD)/apdu.rv32.o $(BUILD)/ethapp.rv32.o

$(BUILD):
	mkdir -p $(BUILD)

clean:
	rm -rf $(BUILD)
