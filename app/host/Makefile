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

.PHONY: test conformance call create tx rv32 all mutants clean
all: test conformance call create tx rv32

# Mutation testing, because "the tests pass" is not evidence that a proof
# verifier rejects forgeries. The first version of the MPT tests passed while
# killing only 4 of these 12. Run after touching wit_mpt.c.
mutants: | build
	cp wit_mpt.c build/base.c
	python3 -I mutants.py

test: build/test_witness build/test_sim_reuse
	./build/test_witness
	./build/test_sim_reuse ../../samples/*.wit

SRCS := witness.c wit_verify.c wit_mpt.c

build/test_witness: test_witness.c $(SRCS) $(LEANC)/keccak.c witness.h | build
	$(CC) $(CFLAGS) $(DEFS) $(INC) -o $@ test_witness.c $(SRCS) $(LEANC)/keccak.c

# Conformance, which `test` cannot provide: the builder and the verifier share
# an author, so the tries test_witness.c builds would satisfy both halves of a
# shared misunderstanding of Ethereum's encoding. The vectors here come from
# ethereum/tests' published trie roots and from one real mainnet eth_getProof,
# with provenance in test_mpt_vectors.h. Needs no network at run time.
conformance: build/test_mpt_conformance
	./build/test_mpt_conformance

build/test_mpt_conformance: test_mpt_conformance.c test_mpt_support.h \
                            test_mpt_vectors.h $(SRCS) $(LEANC)/keccak.c witness.h | build
	$(CC) $(CFLAGS) $(DEFS) $(INC) -o $@ test_mpt_conformance.c $(SRCS) $(LEANC)/keccak.c

# The creation addresses, against EXTERNAL vectors only: EIP-1014's seven
# published CREATE2 examples and five real mainnet deployments whose resulting
# address the chain recorded in a receipt. A derived address wrong by one bit
# names a different contract, so none of this is checked against our own idea
# of the answer.
create: build/test_wit_create
	./build/test_wit_create

build/test_wit_create: test_wit_create.c wit_create.c wit_create.h | build
	$(CC) $(CFLAGS) $(DEFS) $(INC) -o $@ test_wit_create.c wit_create.c $(LEANC)/keccak.c

# The transaction encoder, against the CHAIN's own hashes: five real mainnet
# type-2 transactions re-encoded to the hash the network recorded. The encoder
# is the security boundary — it is what a signature commits to — so there is no
# useful way to check it against our own idea of the answer.
tx: build/test_wit_tx
	./build/test_wit_tx

build/test_wit_tx: test_wit_tx.c wit_tx.c wit_tx.h test_wit_tx_vectors.h witness.c | build
	$(CC) $(CFLAGS) $(DEFS) $(INC) -o $@ test_wit_tx.c wit_tx.c witness.c $(LEANC)/keccak.c

# The CALL family in wit_host.c, against a SCRIPTED engine: `eita_run` is
# replaced by a C function that does to the child frame what a contract would
# (SSTORE through the real callback, log, revert, run out of gas, nest), so the
# frame management — the gas plan, the per-kind context, the value transfer,
# the journal slice a reverting child gives back — is tested against the real
# storage_host.c effect path, the real TxState journal and the real emitted gas
# formulas. Everything but the bytecode is production code.
call: build/test_wit_call
	./build/test_wit_call

ENGINE_SRCS := $(EVM)/storage_host.c $(EVM)/tx_state.c $(EVM)/world_slots.c \
               $(EVM)/generated/storage_effect.c $(EVM)/generated/host.c \
               $(EVM)/eita_compute.c

build/test_wit_call: test_wit_call.c wit_host.c wit_host.h wit_create.c $(SRCS) \
                     $(ENGINE_SRCS) $(LEANC)/keccak.c | build
	$(CC) $(CFLAGS) $(DEFS) $(INC) -o $@ test_wit_call.c wit_host.c wit_create.c $(SRCS) \
	      $(ENGINE_SRCS) $(LEANC)/keccak.c

# wit_host.c is also COMPILED for both targets, so a header-only change that
# breaks the cross build does not wait for a board.
rv32: | build
	$(RV32_CC) $(RV32_FLAGS) $(INC) -I$(EVM)/rv32/include -c witness.c    -o build/witness-rv32.o
	$(RV32_CC) $(RV32_FLAGS) $(INC) -I$(EVM)/rv32/include -c wit_verify.c -o build/wit_verify-rv32.o
	$(RV32_CC) $(RV32_FLAGS) $(INC) -I$(EVM)/rv32/include -c wit_mpt.c    -o build/wit_mpt-rv32.o
	$(RV32_CC) $(RV32_FLAGS) $(INC) -I$(EVM)/rv32/include -c wit_host.c   -o build/wit_host-rv32.o
	$(RV32_CC) $(RV32_FLAGS) $(INC) -I$(EVM)/rv32/include -c wit_create.c -o build/wit_create-rv32.o
	$(RV32_CC) $(RV32_FLAGS) $(INC) -I$(EVM)/rv32/include -c wit_tx.c     -o build/wit_tx-rv32.o
	$(CC) $(CFLAGS) $(DEFS) $(INC) -c wit_host.c -o build/wit_host-host.o
	$(CC) $(CFLAGS) $(DEFS) $(INC) -c $(EVM)/generated/host.c -o build/host-gas.o
	@echo "host layer compiles for rv32imac and for the host OK"

build:
	mkdir -p build

clean:
	rm -rf build

# The join: the real engine, the real witness layer, a real bundle. This is
# the firmware's own path, run on a workstation so a failure here is a code
# failure and not a flashing one.
ASM_NATIVE := $(EVM)/handlers.S
sim: build/sim_check
	@echo "run: build/sim_check <bundle.wit> [sender]"

# The firmware reuses one static rig for every confirmation, and every other
# test here runs a single bundle per process — so nothing exercised the second
# run until this did.
build/test_sim_reuse: test_sim_reuse.c wit_sim.c wit_host.c wit_create.c $(SRCS) \
                 $(ENGINE_SRCS) $(ASM_NATIVE) ../wallet/txdecode.c wit_tx.c \
                 $(LEANC)/keccak.c | build
	$(CC) $(CFLAGS) $(DEFS) $(INC) -I../wallet -o $@ test_sim_reuse.c wit_sim.c \
	  wit_host.c wit_create.c $(SRCS) $(ENGINE_SRCS) $(ASM_NATIVE) \
	  ../wallet/txdecode.c wit_tx.c \
	  $(LEANC)/keccak.c

build/sim_check: sim_check.c wit_sim.c wit_host.c wit_create.c $(SRCS) \
                 $(ENGINE_SRCS) $(ASM_NATIVE) ../wallet/txdecode.c wit_tx.c \
                 $(LEANC)/keccak.c | build
	$(CC) $(CFLAGS) $(DEFS) $(INC) -I../wallet -o $@ sim_check.c wit_sim.c \
	  wit_host.c wit_create.c $(SRCS) $(ENGINE_SRCS) $(ASM_NATIVE) \
	  ../wallet/txdecode.c wit_tx.c \
	  $(LEANC)/keccak.c
