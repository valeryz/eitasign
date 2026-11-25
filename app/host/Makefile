# app/host — the wallet's host layer, built and tested on this machine.
#
# The witness format and the refusal semantics are testable without a board and
# without the engine, which is where they should be tested: the claims are
# mostly negative (a malformed bundle is rejected, an unverified one cannot be
# read), and those are the ones nothing else exercises.
EVM   ?= ../../eita-evm/c
LEANC ?= ../../eita-evm/lean/c
CFLAGS ?= -O1 -g -std=c11 -Wall -Wextra -Wno-unused-function \
          -fsanitize=address,undefined -fno-omit-frame-pointer
INC    := -I. -I$(EVM) -I$(LEANC)
DEFS   := -DEITA_NO_LEAN_WRAPPER

# The engine's own build defines EITA_RV32, which changes sizeof(EvmState)
# (rv32_scratch), so the host and target compiles are separate by construction.
RV32_CC    ?= riscv64-elf-gcc
RV32_FLAGS ?= -march=rv32imac -mabi=ilp32 -O2 -ffreestanding -Wall -Wextra \
              -Wno-unused-function -DEITA_RV32 -DEITA_NO_LEAN_WRAPPER

.PHONY: test rv32 all mutants clean
all: test rv32

# Mutation testing, because "the tests pass" is not evidence that a proof
# verifier rejects forgeries. The first version of the MPT tests passed while
# killing only 4 of these 12. Run after touching wit_mpt.c.
mutants: | build
	cp wit_mpt.c build/base.c
	python3 -I mutants.py

test: build/test_witness
	./build/test_witness

SRCS := witness.c wit_verify.c wit_mpt.c

build/test_witness: test_witness.c $(SRCS) $(LEANC)/keccak.c witness.h | build
	$(CC) $(CFLAGS) $(DEFS) $(INC) -o $@ test_witness.c $(SRCS) $(LEANC)/keccak.c

# wit_host.c is not in the test binary (it needs the engine's storage path), so
# it is at least COMPILED here, for both targets. A header-only change that
# breaks it should not wait for a board.
rv32: | build
	$(RV32_CC) $(RV32_FLAGS) $(INC) -I$(EVM)/rv32/include -c witness.c    -o build/witness-rv32.o
	$(RV32_CC) $(RV32_FLAGS) $(INC) -I$(EVM)/rv32/include -c wit_verify.c -o build/wit_verify-rv32.o
	$(RV32_CC) $(RV32_FLAGS) $(INC) -I$(EVM)/rv32/include -c wit_mpt.c    -o build/wit_mpt-rv32.o
	$(RV32_CC) $(RV32_FLAGS) $(INC) -I$(EVM)/rv32/include -c wit_host.c   -o build/wit_host-rv32.o
	$(CC) $(CFLAGS) $(DEFS) $(INC) -c wit_host.c -o build/wit_host-host.o
	$(CC) $(CFLAGS) $(DEFS) $(INC) -c $(EVM)/generated/host.c -o build/host-gas.o
	@echo "host layer compiles for rv32imac and for the host OK"

build:
	mkdir -p build

clean:
	rm -rf build
