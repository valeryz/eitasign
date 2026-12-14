# app/wallet — the signing core: SHA-512/HMAC, BIP-32 derivation, addresses.
#
# Separate from app/host (the witness layer) because the claims are different
# in kind: these are POSITIVE and have published answers, so every one is
# checked against a vector somebody else computed. A key derivation that
# agrees only with itself is worth nothing.
EVM    ?= ../../eita-evm/c
LEANC  ?= ../../eita-evm/lean/c
SECP   ?= ../../eita-evm/vendor/secp256k1
SECP_A := $(SECP)/build/lib/libsecp256k1.a

# Build the vendored library if it is not there yet. Without this rule a fresh
# clone gets as far as the first link and stops: the submodule brings the
# SOURCE, and libsecp256k1.a is a build artifact nobody ships. RECOVERY is the
# one module this tree needs -- ecdsa_sign_recoverable is how a signature
# turns into the v byte Ethereum wants -- so the rest stay off and the build
# stays short. BUILD_SHARED_LIBS=OFF is not optional: cmake's default here
# is a .dylib, and the link wants the archive.
$(SECP_A):
	cmake -S $(SECP) -B $(SECP)/build -DCMAKE_BUILD_TYPE=Release \
	  -DBUILD_SHARED_LIBS=OFF \
	  -DSECP256K1_ENABLE_MODULE_RECOVERY=ON \
	  -DSECP256K1_BUILD_BENCHMARK=OFF -DSECP256K1_BUILD_TESTS=OFF \
	  -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF \
	  -DSECP256K1_BUILD_CTIME_TESTS=OFF -DSECP256K1_BUILD_EXAMPLES=OFF
	cmake --build $(SECP)/build -j

CFLAGS ?= -O1 -g -std=c11 -Wall -Wextra -Wno-unused-function \
          -fsanitize=address,undefined -fno-sanitize-recover=all
INC    := -I. -I$(EVM) -I$(LEANC) -I$(SECP)/include
DEFS   := -DEITA_NO_LEAN_WRAPPER

# The device build. ECMULT_WINDOW_SIZE is the number that matters here: the
# DEFAULT of 15 puts a 1,048,576-byte precomputed_ecmult table in the image —
# a quarter of the 4 MiB RRAM — and that table is for VARIABLE-base multiply,
# i.e. verification. Signing is k*G and touches only ecmult_gen, so window 4
# (512 bytes) costs signing nothing. Revisit only if the ecrecover precompile
# is ever enabled on-device.
#
# ECMULT_GEN_PREC_BITS is deliberately NOT passed: it does not exist in
# libsecp256k1 v0.8.0 (zero references), so passing it would look like tuning
# while doing nothing.
RV32_CC    ?= riscv64-elf-gcc
RV32_SIZE  ?= riscv64-elf-size
RV32_FLAGS ?= -march=rv32imac -mabi=ilp32 -O2 -ffreestanding -Wall -Wextra \
              -Wno-unused-function -DEITA_RV32 -DEITA_NO_LEAN_WRAPPER
SECP_RV32_DEFS := -DENABLE_MODULE_RECOVERY=1 -DUSE_FORCE_WIDEMUL_INT64=1 \
                  -DECMULT_WINDOW_SIZE=4

BUILD := build

.PHONY: test sha512 bip32 sign wallet selftest txsign txdecode eip712 safetx rv32 all clean
all: test

test: sha512 bip32 sign wallet selftest txsign txdecode eip712 safetx

## SHA-512 and HMAC: FIPS 180-4 and RFC 4231 vectors, then every message
## length 0..256 against Python's hashlib (an independent implementation),
## which is what actually covers the padding boundaries.
sha512: $(BUILD)/test_sha512
	$(BUILD)/test_sha512
	$(BUILD)/test_sha512 --sweep | python3 -I check-sha512.py

$(BUILD)/test_sha512: sha512.c test_sha512.c sha512.h | $(BUILD)
	$(CC) $(CFLAGS) $(INC) $(DEFS) -o $@ sha512.c test_sha512.c

## BIP-32: the official test vectors (1, 2 and 3 — vector 3 is the
## leading-zero key that catches implementations which trim it), plus
## privkey -> address against published pairs.
bip32: $(BUILD)/test_bip32
	$(BUILD)/test_bip32
	$(BUILD)/test_bip32 --derive | python3 -I check-bip32.py

$(BUILD)/test_bip32: bip32.c sha512.c test_bip32.c bip32.h sha512.h $(SECP_A) | $(BUILD)
	$(CC) $(CFLAGS) $(INC) $(DEFS) -o $@ bip32.c sha512.c test_bip32.c \
	  $(LEANC)/keccak.c $(SECP_A)

## Signing: EIP-155's own worked example, which publishes the signing data,
## its hash, the key and the resulting v/r/s — so the test first checks
## keccak256(signing data) against the published hash, and only then signs. A
## transcription error in the vector fails before it can become the thing the
## signer is held to.
sign: $(BUILD)/test_sign
	$(BUILD)/test_sign

$(BUILD)/test_sign: sign.c bip32.c sha512.c test_sign.c sign.h bip32.h | $(BUILD)
	$(CC) $(CFLAGS) $(INC) $(DEFS) -o $@ sign.c bip32.c sha512.c test_sign.c \
	  $(LEANC)/keccak.c $(SECP_A)

## The firmware-facing surface: two calls, and no private key crossing the FFI
## boundary. The check that matters is that a signature made at a path recovers
## to the address derived at that path — through secp256k1_ecdsa_recover, which
## the signing path does not use, so it is an independent route to the answer.
wallet: $(BUILD)/test_wallet
	$(BUILD)/test_wallet

$(BUILD)/test_wallet: wallet.c sign.c bip32.c sha512.c test_wallet.c wallet.h $(SECP_A) | $(BUILD)
	$(CC) $(CFLAGS) $(INC) $(DEFS) -o $@ wallet.c sign.c bip32.c sha512.c \
	  test_wallet.c $(LEANC)/keccak.c $(SECP_A)

## The board's own vector set, run on the host. Catches a typo in
## wallet_selftest.c's hand-entered tables here rather than on hardware, where
## it would look like a 32-bit arithmetic bug.
selftest: $(BUILD)/test_wallet_selftest
	$(BUILD)/test_wallet_selftest

$(BUILD)/test_wallet_selftest: wallet_selftest.c wallet.c sign.c bip32.c sha512.c \
                               test_wallet_selftest.c $(SECP_A) | $(BUILD)
	$(CC) $(CFLAGS) $(INC) $(DEFS) -o $@ wallet_selftest.c wallet.c sign.c \
	  bip32.c sha512.c test_wallet_selftest.c $(LEANC)/keccak.c $(SECP_A)

## The packed wire format the host sends, against real mainnet transactions.
## txsign.c puts a PARSER in front of an encoder the chain already validated,
## and a parser is exactly where a field lands in the wrong slot and still
## looks plausible — so the check is the same one: pack a real transaction,
## assemble it with its real signature, hash it, and require the hash the
## chain recorded.
txsign: $(BUILD)/test_txsign
	$(BUILD)/test_txsign

$(BUILD)/test_txsign: txsign.c test_txsign.c txsign.h $(SECP_A) | $(BUILD)
	$(CC) $(CFLAGS) $(INC) -I../host $(DEFS) -o $@ txsign.c test_txsign.c \
	  ../host/wit_tx.c $(LEANC)/keccak.c

## The decoder, and the proof that its reading is faithful. The mutation
## sweep is the point: every bit of a valid payload is flipped, and each flip
## must either be refused or produce a VISIBLY DIFFERENT transaction. A
## corruption that decoded to the same screen would mean the device could show
## one transaction while signing another.
txdecode: $(BUILD)/test_txdecode
	$(BUILD)/test_txdecode

$(BUILD)/test_txdecode: txdecode.c test_txdecode.c txdecode.h | $(BUILD)
	$(CC) $(CFLAGS) $(INC) -I../host $(DEFS) -o $@ txdecode.c test_txdecode.c \
	  ../host/wit_tx.c $(LEANC)/keccak.c

## EIP-712, against Safe's own published type hashes. The type STRINGS are
## what can be wrong here, and wrongly in a way nothing else catches: a
## misplaced space or a reordered field gives a valid hash that no Safe will
## accept, and the device would sign it cheerfully.
eip712: $(BUILD)/test_eip712
	$(BUILD)/test_eip712

$(BUILD)/test_eip712: eip712.c test_eip712.c eip712.h | $(BUILD)
	$(CC) $(CFLAGS) $(INC) $(DEFS) -o $@ eip712.c test_eip712.c $(LEANC)/keccak.c

## The out-of-band SafeTx preimage, against hashes a DEPLOYED Safe produced.
## The oracle is `getTransactionHash` on a real v1.3.0 Safe read through
## eth_call -- the contract that will accept or reject the signature -- and
## not a second EIP-712 implementation of our own. Archived Safe transactions
## would have been the obvious vectors and are the wrong ones: real Safes
## leave safeTxGas, baseGas, gasPrice, gasToken and refundReceiver at zero
## almost without exception, so they exercise half the fields and pass an
## encoder that transposes the rest.
safetx: $(BUILD)/test_safetx
	$(BUILD)/test_safetx

$(BUILD)/test_safetx: safetx.c eip712.c test_safetx.c safetx.h safetx_vectors.h | $(BUILD)
	$(CC) $(CFLAGS) $(INC) $(DEFS) -o $@ safetx.c eip712.c test_safetx.c \
	  $(LEANC)/keccak.c

## ...and the same sources for the board, which is a different ABI (ILP32) and
## a different libsecp256k1 configuration. Compile-only: correctness is the
## host's job, this answers "does it build, and how big is it".
rv32: | $(BUILD)
	$(RV32_CC) $(RV32_FLAGS) -I. -I$(EVM)/rv32/include -c sha512.c -o $(BUILD)/sha512.rv32.o
	$(RV32_CC) $(RV32_FLAGS) -I. -I$(EVM)/rv32/include -I$(SECP)/include \
	  -c bip32.c -o $(BUILD)/bip32.rv32.o
	$(RV32_CC) $(RV32_FLAGS) -I. -I$(EVM)/rv32/include -I$(SECP)/include \
	  -c sign.c -o $(BUILD)/sign.rv32.o
	$(RV32_CC) $(RV32_FLAGS) -I. -I$(EVM)/rv32/include -I$(SECP)/include \
	  -c wallet.c -o $(BUILD)/wallet.rv32.o
	$(RV32_CC) $(RV32_FLAGS) -I. -I$(EVM)/rv32/include -I$(SECP)/include \
	  -c wallet_selftest.c -o $(BUILD)/wallet_selftest.rv32.o
	printf 'int printf(const char *, ...);\n' > $(BUILD)/secp_printf.h
	$(RV32_CC) $(RV32_FLAGS) -include $(BUILD)/secp_printf.h \
	  -I$(SECP) -I$(SECP)/src -I$(SECP)/include -I$(EVM)/rv32/include \
	  $(SECP_RV32_DEFS) -c $(SECP)/src/secp256k1.c -o $(BUILD)/secp256k1.rv32.o
	$(RV32_CC) $(RV32_FLAGS) -include $(BUILD)/secp_printf.h \
	  -I$(SECP) -I$(SECP)/src -I$(SECP)/include -I$(EVM)/rv32/include \
	  $(SECP_RV32_DEFS) -c $(SECP)/src/precomputed_ecmult.c -o $(BUILD)/pre_ecmult.rv32.o
	$(RV32_CC) $(RV32_FLAGS) -include $(BUILD)/secp_printf.h \
	  -I$(SECP) -I$(SECP)/src -I$(SECP)/include -I$(EVM)/rv32/include \
	  $(SECP_RV32_DEFS) -c $(SECP)/src/precomputed_ecmult_gen.c -o $(BUILD)/pre_gen.rv32.o
	echo "rv32 signing core, text+data+bss per object:"
	$(RV32_SIZE) -t $(BUILD)/sha512.rv32.o $(BUILD)/bip32.rv32.o \
	  $(BUILD)/sign.rv32.o $(BUILD)/wallet.rv32.o \
	  $(BUILD)/wallet_selftest.rv32.o $(BUILD)/secp256k1.rv32.o \
	  $(BUILD)/pre_ecmult.rv32.o $(BUILD)/pre_gen.rv32.o

$(BUILD):
	mkdir -p $(BUILD)

clean:
	rm -rf $(BUILD)
