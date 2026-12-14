# EitaSign — an Ethereum clear-signing wallet on RISC-V

A hardware wallet that does not ask you to trust a decoded summary of a transaction: it
**executes** the transaction on-device against a supplied witness and shows you the effect
it actually has on chain state, then signs.

The engine is [eita-evm](https://github.com/valeryz/eita-evm) — an EVM specified in Lean 4
with native handlers emitted from the spec — pinned here as a submodule.

## Try it in a minute

No board needed for this part. The same C that the firmware compiles also runs on a
laptop, so the central claim is checkable from a clean clone:

```sh
git clone --recurse-submodules https://github.com/valeryz/eitasign
cd eitasign/app/host && make sim
./build/sim_check ../../samples/safe_getthreshold.wit
```

`samples/safe_getthreshold.wit` is a real witness taken from Sepolia: four account proofs
and two storage proofs, each checked against the block's state root, and the block header
re-encoded to its own hash. Inside it is a call to a Safe — a proxy that `DELEGATECALL`s a
22 KB singleton. You should see:

```
bundle 37725 bytes, candidate transaction 43 bytes
status: ok
  outcome     success
  gas used    7224
  SLOAD       2
  calls       1 (max depth 1)
  returned    32 bytes: 0x...0001
```

Nothing there asked a node anything. The proofs were verified first, the EVM then executed
the call against that verified state, and `0x...0001` is the Safe's threshold — the same
answer `eth_call` gives on Sepolia, byte for byte. Corrupt any byte of the bundle and the
status is a refusal, not a wrong answer.

The signing core is checked the same way, against vectors somebody else computed:

```sh
cd ../wallet && make test      # sha512, bip32, signing, tx decode, eip-712, safe-tx
```


## What lives where

Everything that makes the engine run on RISC-V goes **upstream, additively**: nothing in
eita-evm is removed or rewritten, and the existing ARM64 / x86-64 / Lisp paths keep
working untouched. Only the wallet application lives in this repository.

**Upstream (`eita-evm/`, branch `rv32`, PR-able):**

- `lean/Evm/CL/RV32*.lean`, `lean/EmitRV32.lean` → `c/handlers-rv32.S`: the RISC-V printer
  for `Evm.CL.AsmCore`, as a lowering of the existing 4×64-limb semantics onto RV32
  register pairs with an explicit carry register — so the opcode-level proofs carry over.
- `lean/EmitHostC.lean` → `c/generated/host.c`: the gas formulas and fork rules, printed
  in C beside the existing Common Lisp emission (`emitHostCL`). Gas keeps one owner in
  Lean; no schedule constant is ever hand-written in the firmware.
- `c/`: an ILP32 build of `EvmState` (pointer fields widened so the emitted offsets and the
  `_Static_assert`s stay valid), rv32 cross-compilation targets, the Xous libc shim.
- Portable precompiles: the OpenSSL / mcl / blst dependencies replaced by implementations
  that build for rv32, host builds unchanged.
- Stateless execution: a world seam backed by a verified witness, and `eth_getProof`
  Merkle-proof verification — generic, useful to any stateless consumer, not wallet-specific.

**Here (the application):**

- `app/` — the Xous application: USB transport, the witness bundle reader, the effect
  renderer (balance and storage diffs decoded into ERC-20/721/swap language), the
  confirmation flow, and signing against the bao1x keystore.
- `host/` — the companion host tool: build a witness bundle for a candidate transaction
  from a node (`eth_getProof` per account and slot, the block header), and talk to the
  device.

## Hardware

bao1x (dabao) — 350 MHz VexRiscv RV32-IMAC, 2 MiB SRAM, 4 MiB RRAM, target
`riscv32imac-unknown-xous-elf` — plus a display and a couple of buttons in the style of a
Ledger device. The specific display and buttons are **not chosen yet**, so the
confirmation UI sits behind a trait: a serial implementation drives bring-up from the
host, and the on-device screen is a second implementation, not a rewrite.

## Trust boundary

The engine answers *"given this state root, here is what this transaction does."*
Anchoring that state root to the real chain is a separate problem: the root arrives from
the host today. A light-client anchor is later work, and the gap is stated here rather
than papered over.

A transaction the device cannot execute faithfully — an unimplemented precompile, a
witness that does not verify, a proof that does not reconstruct the root — **refuses to
sign**. It never renders a guess.
