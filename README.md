# EitaSign — an Ethereum clear-signing wallet on RISC-V

A hardware wallet that does not ask you to trust a decoded summary of a transaction: it
**executes** the transaction against a supplied witness and shows you the effect it
actually has on chain state, then signs.

Where that stands today, exactly: **it runs on the board.** The device takes a witness
bundle, verifies every account and storage proof back to a block hash it checks itself,
executes the contract's real bytecode on its own RISC-V core, and draws the effect before
you press anything. These were photographed off the panel and each figure checked against
the host simulator at the time:

| transaction | what the screen said | device = host |
|---|---|---|
| `setApprovalForAll` on a Uniswap V3 Positions contract | `you allow ALL to 0xc4c5…c815  ON` | gas 24,802 |
| 0.01 ETH to a Safe | two balances moving, one down and one up | gas 6,320 |
| `deposit()` on WETH | three changes, including `balanceOf[0x401d…8921] 0 → 5000000000000000` | gas 23,974 |
| an ERC-20 transfer for more than the balance | **REVERTED**, nothing moves | gas 14,580 |

The last row is the point as much as the first: the device knew the transaction would fail
before any gas was spent, by running it. The third is the clearest picture of what clear
signing *is* — nothing in those bytes says `balanceOf`, they say `d0e30db0`, and the device
worked out that slot `keccak(addr ‖ 3)` is a token balance by executing the contract that
owns it.

What it does **not** yet do is in [`docs/trusted-surface.md`](docs/trusted-surface.md),
and the short version is on the front page here rather than buried: EIP-712 typed data is
shown as hashes, not fields, so signing *from* a Safe is not clear-signed; the event count
on the device reads zero where the host counts one (`log_n` argument marshalling on rv32 —
gas, storage, calls and every balance change agree); and the keystore is in developer
mode, so the key on these boards must not hold value.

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

### On chain

The wallet's key exists only on the board: the root secret is wrapped by hardware-held key
material and recomputed every boot, so no other machine can derive this account. Its
Sepolia history is therefore a record of what the device itself signed —

| nonce | what | tx |
|---|---|---|
| 0-2 | plain transfers | [`0x9aa3c5fb…`](https://sepolia.etherscan.io/tx/0x9aa3c5fbc94d1b2aac14c910443a762281543bae557f534a878b75870359bfff) |
| 3 | `createProxyWithNonce` — deployed [a Safe](https://sepolia.etherscan.io/address/0xabE58ac25a6eb95e30cbBBD4c650ae974A1a8a91) | [`0x16fd2806…`](https://sepolia.etherscan.io/tx/0x16fd2806d0781b06e8d41c50dda3ffd9d06ffde07d2306e81e9711393d40fc90) |

Being able to *sign* was never the hard part, and that Safe deployment was signed before
the device could read a transaction that size — a 32-bit bug in RLP long-form lengths meant
every payload over 55 bytes decoded as garbage on the chip while decoding fine on the
laptop, so the screen fell back to a hash. That is fixed; a 626-byte transaction of exactly
that shape now decodes on the device and shows its fields. The keystore is still in
developer mode, so **this account must not hold value** — see
[`docs/trusted-surface.md`](docs/trusted-surface.md).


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

The first four are on [`rv32`](https://github.com/valeryz/eita-evm/tree/rv32) and open as
[PR #38](https://github.com/valeryz/eita-evm/pull/38).

**Belongs upstream, still sitting here:**

- Stateless execution — `app/host/witness.c`, `wit_verify.c`, `wit_mpt.c`, `wit_host.c`: a
  world seam backed by a verified witness, and `eth_getProof` Merkle-proof verification.
  None of it is wallet-specific and any stateless consumer could use it, so it is written
  to move; it has not moved yet. Only `wit_sim.c` — which decides what a *wallet* does with
  a bundle, and whose every decision is a refusal — is meant to stay.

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
