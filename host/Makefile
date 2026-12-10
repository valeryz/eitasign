# host/ — the witness-bundle producer and the gate it has to pass.
#
# The producer is Python (stdlib only); the gate is C, because the only
# standard worth holding it to is the device's own verifier. `make check`
# builds app/host/witness.c, wit_verify.c and wit_mpt.c UNMODIFIED and runs
# them over a bundle file. Nothing in this directory re-states what a correct
# bundle looks like.
APPHOST ?= ../app/host
EVM     ?= ../eita-evm/c
LEANC   ?= ../eita-evm/lean/c

# Same flags as app/host's Makefile: the sanitisers matter here because a
# producer bug shows up as the verifier reading past a section.
CFLAGS ?= -O1 -g -std=c11 -Wall -Wextra -Wno-unused-function \
          -fsanitize=address,undefined -fno-omit-frame-pointer
INC    := -I$(APPHOST) -I$(EVM) -I$(LEANC)
DEFS   := -DEITA_NO_LEAN_WRAPPER

PYTHON ?= python3
# A python.org build without its certificate bundle cannot reach an https RPC
# endpoint; PYTHON=/usr/bin/python3 is the usual fix on macOS. rpc.py falls
# back to the OS bundle, so either interpreter works.

BUNDLE ?= build/sepolia.wit
RPC    ?= $(ETH_RPC_URL)

.PHONY: all selftest check produce demo clean
all: selftest

# Offline: keccak against published vectors, RLP against published encodings,
# and the whole serialiser against a bundle THIS TREE DID NOT PRODUCE (the
# conformance vector in app/host/test_mpt_vectors.h, assembled by a script
# outside this repo), round-tripped through the builder and handed to the C
# verifier. No network, so this is the test that runs anywhere.
selftest: build/wit_check
	$(PYTHON) -I selftest.py --wit-check build/wit_check

# Fetch from a real node and write a bundle. Needs the network.
produce: | build
	$(PYTHON) -I make_witness.py $(ARGS) --out $(BUNDLE)

# The acceptance criterion, on an already-produced bundle.
check: build/wit_check
	./build/wit_check $(BUNDLE)

# Produce from Sepolia, then verify. This is the end-to-end claim.
demo: build/wit_check | build
	$(PYTHON) -I make_witness.py $(ARGS) --out $(BUNDLE)
	./build/wit_check $(BUNDLE)

build/wit_check: wit_check.c $(APPHOST)/witness.c $(APPHOST)/wit_verify.c \
                 $(APPHOST)/wit_mpt.c $(LEANC)/keccak.c | build
	$(CC) $(CFLAGS) $(DEFS) $(INC) -o $@ wit_check.c \
	      $(APPHOST)/witness.c $(APPHOST)/wit_verify.c $(APPHOST)/wit_mpt.c \
	      $(LEANC)/keccak.c

build:
	mkdir -p build

clean:
	rm -rf build
