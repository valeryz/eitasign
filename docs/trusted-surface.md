# The trusted surface of the wallet

What a signature from this device actually rests on. The engine's own surface is
`eita-evm/docs/trusted-surface.md`; this page covers **the RISC-V backend and
the wallet layer added here**, and it is written so that nobody has to infer
which parts are proved from how confident the prose sounds.

Four categories, the engine's own vocabulary:

| | |
|---|---|
| **proved** | a machine-checked Lean theorem. The axioms it rests on are enumerated in `scripts/generated/axiom-audit.txt` and gated by `scripts/verify-axioms.sh` |
| **derived** | emitted from the Lean spec by a printer, with drift checked, so there is no second copy to diverge |
| **tested** | checked by executing it. Says nothing about inputs the tests do not reach |
| **trusted** | neither. A bug here is not ruled out by anything |

Last reviewed 2026-11-25.

---

## 1. Proved

### The call gas — `Evm.CL.GasEmitCall`

`spec-call-extra-gas` and `spec-call-stipend-gas` are **equal to
`Evm.Berlin.Vm.Effect.callGasPlan`'s `charge` and `stipend`**, for every fork
from Berlin on, over every combination of cold / value-bearing / new-account.

Axiom closure: `propext`, `Quot.sound`. No `native_decide`, no `sorry`, no
`bv_decide`. This is the smallest trust class in the tree.

Worth stating why it exists: the interpreter's call gadget fills `CallParams`
and charges whatever `CallResult.gas_used` says, so the HOST owns the 63/64
rule, the 9000 value surcharge, the 25000 new-account fee and the 2300 stipend.
Written by hand in C those four numbers would have been a new trusted item —
a parallel copy of EELS `calculate_message_call_gas` with example vectors for
evidence. Proving them against the spec instead is what kept the surface from
growing when CALL was implemented.

**Not covered, and so still trusted if ever reached:** the pre-Berlin eras that
`callExtraGas` also encodes (EIP-150's flat 700, Frontier's 40) are not proved
against their forks' `callGasPlan` — `wit_host.c` refuses any fork below
Berlin, so nothing executes them. EIP-7702 `delegatedCost` is taken as 0.
`callGasPlan.forward` is not proved equal to `retain63of64`.

### The rv32 arithmetic core

* `RV32.Carry.pair_add` / `pair_sub` — the two-half sequence IS 64-bit `BitVec`
  add/sub, and the two 32-bit carries are mutually exclusive.
* `RV32.Sem.addc32I_correct` — the five-instruction carry-in+carry-out sequence
  computes `p + q + c` and leaves the true carry.

Axiom closure: a per-theorem `_native.bv_decide`. Same class as the engine's
existing `LimbC.eqB_spec`, which `eita-evm/docs/trusted-surface.md` calls
proved.

### Structural claims about the emitter

All by `native_decide`, so they rest on `ofReduceBool` — a weaker claim than
the arithmetic above, but a real one: each is a decidable proposition evaluated
over the actual emitted streams, not a sample.

* `Items.items_match_the_emitted_text` — where a form is structured, it prints
  **exactly** the production text, over every instruction the handlers emit. It
  is what makes a theorem about `items` a theorem about the shipping file.
* `Lower.argHome_matches_sysv_arg_order` — the argument-register map is
  `OpInstrs.argRegs` positionally. The bug this pins cost a board run.
* `Lower.no_block_hazards` — no call block touches an argument register in a
  way the staging rules do not cover.
* `Lower.every_handler_lowers` — `handlersCovered = handlerTotal`: **all 150**
  handlers lower, with `Lower.no_uncovered_handlers` keeping the by-name set
  empty. Stated as an equality against the total, not as a lower bound, so a
  handler added upstream cannot arrive unlowered and still pass.
* `Run.reachable_tables_refuse_nothing` — **no opcode in any reachable
  dispatch table points at `_eita_unimplemented`**: Istanbul through Osaka
  plus the default table. This is a different question from coverage, and the
  stronger one — a fork-specific handler variant that is not in
  `coveredHandlers` at all never appears in `uncovered`, so coverage alone
  could read 150/150 with slots still refusing. Closing `uncovered` took the
  refusing-slot count from 66 to 15.
* `Run.pre_istanbul_refusals` — and the 15 that remain, by fork and opcode:
  EXP's pre-EIP-160 exponent schedule, SSTORE before EIP-2200, and
  SELFDESTRUCT in the three oldest forks. Reachable only through a fork
  `wit_host.c` refuses outright (it requires Berlin), so they are unreachable
  by policy rather than absent — pinned here so loosening that policy shows
  up as a failing theorem.
* `Lower.no_carry_clobber_hazards_in_gadgets` — no flag-neutral form destroys a
  carry another instruction still needs.
* `Regs.los_and_his_are_disjoint`, `Regs.los_are_distinct` — at most one
  destination of a split load can collide with its base, which is what makes
  `loadWords`' one-slot deferral sufficient.
* `Lower.every_gadget_instruction_lowers`, `x86_selection_never_writes_nos`,
  and the register budget in `Regs`.

---

## 2. Derived

`c/generated/host.{c,h}` — the gas formulas as freestanding C, printed from the
same `GasEmit.Expr` terms as the Lisp host, drift-checked by
`scripts/verify-host-emit.sh` and held to Lean's own `Expr.eval` by 745 vectors.
See the engine's page for the printer's own trusted parts (the checked
arithmetic prelude, and that `Nat` fits in 64 bits — which is not faith:
overflow calls a `noreturn` trap, so the gap is a loud stop).

`c/handlers-rv32.S` — emitted by `lake exe emitRV32 --interp`, drift-checked.
Derived in the sense that there is no second copy; **not** proved to compute
what the AsmCore program means. See §4.

---

## 3. Tested

### The witness layer — `app/host/` (~1,100 lines of C)

| file | what it does | evidence |
|---|---|---|
| `witness.c` | structural validation, binary-search lookups | 7 test groups: alignment, canonical order, duplicates, index ranges, truncation, the unverified-read refusal |
| `wit_verify.c` | header hash, RLP field extraction, header chain, code hash | one-bit changes to a block hash and to a claimed state root are caught |
| `wit_mpt.c` | the Merkle-Patricia walk | 8 structural test groups, **mutation-tested**: 11 of 12 single-line mutations of the checks fail at least one test; `make -C app/host mutants` |
| `wit_host.c` | the 15 callbacks, the refusal latch | compiled for both targets; the state-access callbacks are **not yet exercised by a run** |
| engine: the five SSTORE gas schedules | derived + **proved** | `Evm.CL.SstoreGasC` prints them as C for rv32 in place of the emitted assembly a 32-bit ABI cannot enter. Proved equal to `SstoreGasDenote.plan*` over all seven predicates and any refund counter (`propext`/`Quot.sound` only). The one unproved line — that the C expression implements `applyRow` — is pinned by 1350 emitted vectors, and the London schedule runs on the target in the self-test. See the engine's own page |
| `wit_tx.c` | EIP-1559 transaction encoding and the signing hash | **the chain's own hashes** (`make -C app/host tx`): five real mainnet type-2 transactions re-encoded to the transaction hash the network recorded — a 4-entry/9-key access list, a contract creation, 1 KB of calldata, and empty-calldata/empty-list. Mutation-tested: **8 of 8 killed** |
| `wit_create.c` | CREATE/CREATE2 address derivation, and describing a deployment | **external vectors only** (`make -C app/host create`): EIP-1014's seven published CREATE2 examples, and five real mainnet deployments whose address the chain recorded in a receipt — nonces 0, 218 (the first needing RLP's `0x81`) and 1378 (the first needing two bytes). Mutation-tested: 5 of 6 killed, the sixth redundant by construction and noted at its site |
| `wit_host.c` | the CALL family: gas plan, per-kind context, value transfer, revert | 20 test groups against a **scripted** `eita_run` (`make -C app/host call`): the gas plan term by term against the emitted formulas, all four kinds' address/caller/callvalue, static inheritance, the depth refusal, a reverting sub-frame's storage/log/balance/gas rollback, the caller's own OOG, the balance fail-fast, and every refusal path. The *frame management* is production code; the *bytecode* is not — no real program has run through a sub-call on either target |

The mutation result is the load-bearing claim here, and its history is the
reason to keep it: the first version of the MPT tests passed while killing only
**4** of those 12. They caught every value mismatch and not one structural
check — the profile of a verifier that works on honest input and accepts
forgeries. "The tests pass" was not evidence.

### The rv32 engine, executing

`make -C c rv32_qemu` runs the self-test on `qemu-system-riscv32`, and it passes
**15/15 checks over 33 programs** with `gas_used = 24`, matching the ARM64
reference line for line. That is 33 programs over about twenty opcodes, not a
test suite: the engine's 30k GeneralStateTests have never run against this
backend.

**On silicon: 15/15, on 2026-12-02.** A bao1x board running the packaged
app printed every check `ok` and `SELFTEST PASS (ADD program gas_used = 24)`,
matching the host and QEMU runs line for line — the arithmetic, the two jump
checks, the SSTORE schedule, and the signed-compare, EXP and CLZ checks that
close the uncovered set.

This is the evidence that was missing, and it is missing no longer for a
specific reason: QEMU *emulates* misaligned loads and stores while this core
traps them, so every earlier green QEMU run was silent on the one failure
class that cost the first board run. The three hand-written sequences
(`clz64`, `sltSigned256`, the aliased `mulReg`) had never faced it. Now they
have, including `sltSigned256`'s two stack spills — the only fused sequence
here that touches memory at all.

What the run does **not** establish: it executed 33 programs, so it exercised
the accesses on those programs' paths, not all 4,909 the audit counts. A
misaligned access on a path no self-test program reaches would still be
waiting. Silicon has upgraded the alignment claim from "two static analyses
agree" to "two static analyses agree and the covered paths run"; it has not
turned it into a proof.

Checks 10-14 (`SLT-signed`, `SGT-signed`, `EXP`, `gas(EXP)==81`, `CLZ`) exist
because coverage closing to 150/150 added three hand-written lowerings, and a
coverage proof says only that the emitter produced *something*. The signed
compare takes 12 of the 33 programs, because it is the sequence here with the
least behind it and the cases that can break it are specific: `INT256_MIN`
against 0 and against `INT256_MAX` both ways, `MIN` against `MIN` (equal *and*
both negative), `-1` against `MIN` (both negative, not equal, where the
unsigned answer must come through untouched), and 2^64 against 2^64-1 both
ways — a borrow across the limb 0/1 seam with two *positive* operands, so a
lowering that took the sign branch there would be caught. CLZ is probed at all
four limbs, at the limb 0/1 seam (2^63 and 2^64 → 192 and 191) and at zero.

---

### The signing core — `app/wallet/` — tested

Every claim in `app/wallet` is checked against a vector someone else computed,
because a key derivation that agrees only with itself is worth nothing:

* SHA-512 and HMAC-SHA512 — FIPS 180-4, RFC 4231 cases 1/2/6 (case 6's key is
  longer than the block, the case naive HMAC gets wrong), and every message
  length 0..256 against Python's `hashlib`. That sweep is what covers the
  padding boundaries; 111 bytes is where `0x80` leaves no room for the length
  field and padding must spill into a second block.
* BIP-32 — the **12 official test vectors**, including vector 3, whose master
  key has a leading zero byte and which breaks implementations that trim.
* ECDSA — **EIP-155's worked example**, r/s/v exact. The test checks the
  VECTOR before the code: `keccak256(signing data)` must equal the published
  signing hash, which caught a wrong hash I had from memory.
* RFC 6979 determinism — not for reproducibility but because this device has
  no entropy it can trust across a reset, and a repeated random nonce leaks
  the key outright.
* `wallet_sign` at a path recovers to `wallet_address` at that path, through
  `secp256k1_ecdsa_recover` — a route the signer does not use. This is the
  only check tying "the address the screen showed" to "the key that signed".

**On silicon (2026-12-02): `SIGNING SELFTEST PASS`**, and the board derived
`m/44'/60'/0'/0/0` to the same address as the host, byte for byte. That
agreement is the point: on rv32 libsecp256k1 compiles `field_10x26` /
`scalar_8x32` where the host uses `field_5x52` / `scalar_4x64`, so the host
suite cannot exercise the arithmetic the device actually runs.

**Still trusted, not proved.** None of this is verified in Lean — it is
libsecp256k1 (an audited library, but trusted here), a hand-written SHA-512,
and hand-written BIP-32, all held to published vectors. Vectors show agreement
on the cases chosen; they do not bound behaviour on the cases nobody chose.

**The root secret now comes from the keystore** (2026-12-02). The default
build wraps a fixed domain constant with hardware-held key material; AES key
wrapping is deterministic, so the board recomputes the same seed every boot
and nothing is stored on the flash. A board reported
`account m/44'/60'/0'/0/0 = 0x401df6a92be71fd51e3246774bf6d113cc808921`,
with no dev-seed warning in its log and an address distinct from the
dev-seed one — so `wrap_key` really is the source.

**It does not yet follow that the key cannot be extracted.** The same boot log
says `Chaff result is all-0` and `KEYSTORE.ZEROCHAFF`: this keystore is in
developer mode, so the wrapping key is not the secret a provisioned part
holds. The mechanism is right and the state is not, and until that changes
**this address must not hold value**.

The open question is narrow and cheap to answer: flash the same image to a
SECOND board. A different address means the seed is genuinely device-unique;
the same address means developer mode's wrapping key is a constant and the
device-bound property is absent, not merely weakened. Until that test is run,
"device-bound" here describes the design and not a measured property.

There is also no mnemonic, by choice: nothing to type and nothing to leak, at
the cost that the key cannot be restored if the board dies. The confirmation
UI has to say that rather than imply it.

---

### It signed a transaction the network accepted (2026-12-09)

Sepolia `0x9aa3c5fbc94d1b2aac14c910443a762281543bae557f534a878b75870359bfff`,
status 1, from `0x401df6a92be71fd51e3246774bf6d113cc808921` — the device's own
account — nonce 0, type 2, 0.01 ETH, signed by holding a button next to the
e-paper screen while MetaMask drove the device over USB as a Ledger.

The end-to-end path: a seed the keystore wraps with hardware-held material,
BIP-32 derivation, secp256k1 on the rv32 backend, an EIP-1559 encoding emitted
from Lean, the confirmation screen, the button, and the signature returned
over the Ledger HID protocol.

**What the network checked that nothing here could.** Two things were marked
in the source as assumptions, because Ledger's own specification for them is
404 at every URL:

* `ETHAPP_ASSUMES_PATH_FIRST` — that the derivation path precedes the
  transaction bytes in `SIGN_TRANSACTION`'s first chunk. Wrong, and the hash
  would have covered different bytes: the signature would have recovered to
  some other address, so the transaction would have come from a stranger or
  been rejected outright.
* `eth_v_for_tx` for typed transactions — the bare y-parity rather than
  EIP-155's form. Wrong, and it would not have validated.

Both are now confirmed, by Ethereum, which is the only authority that counts
for either.

**What it does not establish.** The screen said `FIELDS NOT READ - BLIND
SIGN`, and that was true: the device showed the hash it was about to sign and
could not say what the transaction did. This is a working hardware wallet and
not yet a clear-signing one. The engine, the witness layer and the
confirmation renderer are all built and tested; what is missing is the
decoder that turns a host's raw transaction into fields, together with the
re-encode cross-check that proves the decode faithful.

The key also remains a developer-mode one — see above — so this was a testnet
transaction and should stay that way until the keystore is provisioned.

---

## 4. Trusted — the honest list

### In the backend

1. **The rv32 lowering is not proved to be correct.** There are **zero
   simulation theorems** for rv32. `Sem.lean` is a hand-written 186-line
   machine model and nothing relates a lowered sequence to the meaning of the
   AsmCore program it came from. ARM64 has `AsmSem`; x86-64 has `X86Sem` with
   **54** `sim_*` theorems. What rv32 has instead is coverage (the `«unlowered»`
   marker), the assembler's opinion, two independent alignment analyses, and
   execution under QEMU and on silicon. That is testing.

   This is also the gap that matters most: it is where four of this week's five
   bugs lived.

2. **The alignment claim is two agreeing analyses, not a proof.**
   `Lower.stepAligned` is a decidable function whose SOUNDNESS — that a
   register it calls aligned really holds a multiple of four at run time — is
   not proved. `scripts/check-rv32-alignment.py` audits the emitted text
   backward by base provenance, and the two agree. Agreement between two
   analyses by the same author is evidence, not entailment. (It did find a real
   register-allocation bug, so it is not worthless evidence.)

3. **`callSaving` and the staging window.** That saving `ra` around a call and
   moving `a0:a1` into `x0`'s pair is the right lowering of the IR's calling
   convention is argued in comments and checked by execution, not proved.
   `stagesCall`'s recognition rule likewise.

4. **The three sequences that closed the uncovered set are the least
   evidenced code in the backend.** Closing `Lower.uncovered` to `[]` on
   2026-11-27 meant hand-writing what rv32imac has no instruction for:

   * `clz64` — a five-step branchless ladder plus an all-zero correction,
     standing in for AArch64 `clz` with no Zbb to fall back on. ARM64 gets
     this from one instruction whose meaning `AsmCore.clzNat` states; here it
     is 20-odd instructions and a claim.
   * `sltSigned256` — the 256-bit signed compare, which exists because `cset
     lt` reads N ≠ V and rv32 has one flag register, not two. It rests on an
     ARGUMENT — that the borrow chain already computes the unsigned answer and
     signed differs only when the operands' signs do — that is written in a
     comment and checked by five programs, not proved. It also spills two
     registers and branches, so it is the only fused sequence here that is not
     straight-line.
   * the aliased `mulReg` — `d` aliasing `a` or `b`, which EXP's
     square-and-multiply accumulator does; computes into a borrowed pair and
     moves.

   All three are `native_decide`-covered and differentially tested against the
   ARM64 engine on the host, under QEMU, and — since 2026-12-02 — on a bao1x
   board. None is proved. They are newer and
   more intricate than anything in item 1, and `sltSigned256` is the sequence
   in this backend most likely to be wrong in a way the self-test misses, even
   with the 12 programs now aimed at it.

5. **The hand-written `Sem.lean` model itself**, to the extent anything rests on
   it. It lowered `lw` with no alignment side condition because its author did
   not know the core trapped — the concrete reason
   `docs/sail-traceability-plan.md` exists.

### In the wallet

5. **Everything in `app/host/`.** Format validation, the MPT verifier, the
   callbacks, the refusal latch: C, tested, no proofs. In particular:
   - that a `WitStatus` returned by a lookup is always *checked* by its caller
     — the latch discipline is a convention, not a type;
   - that `wit_host_outcome` is called before halted/reverted is read. The
     void-returning hooks (`block_hash`, `log_n`) cannot trip out-of-gas, so a
     caller that skips the outcome check would show a witness miss as a
     revert. That is the worst failure mode in the design and nothing enforces
     it;
   - the latching discipline itself: that `access_gas` and the world hooks use
     the proved formula is now true, but nothing *forces* a future callback to
     do the same;
   - **that the signature follows the display.** The device signs what it
     ENCODES from the transaction's fields, not a byte string the producer
     sent, so display and signature are one object by construction rather than
     two paths that can disagree — and canonical encoding stops being a
     parsing problem. What remains trusted is that **no other code path hashes
     anything signable**: `witness.h`'s raw `wit_tx` blob is documented as
     cross-check-only (`wit_tx_crosscheck`), but that is a comment, not a
     type. A `keystore_sign(hash)` taking an arbitrary 32 bytes would make it
     easy to undo;
   - **the transaction types not implemented.** Only EIP-1559 (type 2). Legacy
     (with EIP-155's different chain-id folding), EIP-2930, EIP-4844 blob and
     EIP-7702 set-code transactions are each a different field list and are
     refused by name, which is a product limitation rather than a risk — but a
     *silently* unsupported type would be a risk, so each must stay a named
     refusal;
   - **what a described deployment leaves out.** `wit_create.c` derives the
     address and hashes the initcode, both on-device and both externally
     tested — but the constructor is NOT run, so its storage writes, logs,
     sub-calls and the code it actually deposits are unknown.
     `WitDeployment.constructor_evaluated` is a field rather than a comment so
     a renderer must read it, but nothing *forces* a renderer to say so, and
     presenting a deployment as a fully-understood transaction would be the
     lie this layer exists to prevent. This is strictly more than a blind
     signature and strictly less than clear signing;
   - the **mutable balance overlay** (`WitHost.balances`). Balances are the one
     piece of world state the host writes, because a CALL with value has to
     move ether and the bundle is read-only. It is seeded from the proved
     balances and journaled with `EITA_J_BALANCE`, but "every read goes through
     `balance_of` rather than `WitAccount.balance`" is a convention, and a
     future callback that reads the bundle field directly would see a stale
     balance with nothing complaining;
   - that `WIT_MAX_DEPTH` frames fit the device. The bound is 6 and the pool is
     the caller's; nothing checks the pool against the actual heap, and the
     nested `eita_run` recursion's C stack usage has **not** been measured on
     hardware;
   - the precompile refusal is an address RANGE (0x01–0x11 and 0x100), not the
     running fork's `Call.precompiles` table. It over-refuses on Berlin, which
     is safe, but it is a hand-maintained list that a future precompile at a
     new address would not be on.

6. **MPT conformance — much narrower than it was.** `test_mpt_conformance.c`
   reproduces **25 published trie roots** from `ethereum/tests` (secure-trie
   variants included), and byte-compares its encoder against
   `test_mpt_support.h`'s on 90 leaves and 37 branches so the roots pin the
   encoder the other tests build with. And it walks **one real `eth_getProof`
   response** — mainnet block 26494183 — end to end: header hash, state root
   parsed from those bytes, WETH's account, three storage slots (one zero,
   proved by absence), one non-existent account, and the code hash, with seven
   single-byte negative controls.

   What remains trusted: **one block and one contract is a witness, not a
   survey.** No proof depth beyond 9 nodes, no extension node from real data,
   no account with a large storage trie, and nothing from a non-mainnet chain.
   The `tested` category still applies — this is execution, not entailment.

7. **The witness producer.** Not on the device, and not trusted *for values* —
   every account and slot is proved against the anchor. It IS trusted for
   **completeness**: a bundle missing something the transaction touches is a
   refusal rather than a wrong answer, but a producer that omits the right
   things can make the device unable to sign. Denial, not deception.

8. **The anchor itself.** Nothing on the device establishes that the block hash
   it shows is a block on the canonical chain. The user is shown a number and a
   hash to check. A device fed an old or private block sees a consistent,
   fully-proved state that is not the one they care about.

### Underneath

9. `keccak256` — `eita-evm/lean/c/keccak.c`, hand-written C. Everything above
   reduces to it.
10. Xous, its loader, boot1, and the `cc`-crate build of the engine's C.
11. **The chip.** bao1x's VexRiscv has no RVFI port, so nothing connects the
    ISA contract to the RTL. `~/shift/riscv-proof-traceability.md` §8 is the
    plan that would.
12. QEMU, for the self-test result — and note it does **not** reproduce
    misaligned-access traps, which is precisely why item 2 is not optional.

---

## What would move the needle, in order

1. **Make `wit_host_outcome` impossible to skip** (item 5) — have the runner
   return a type that carries the refusal, instead of a flag the caller is
   trusted to read.
2. **The rv32 simulation theorems** (item 1), starting with the memory-access
   forms, per `docs/sail-traceability-plan.md`.
3. **More real proof vectors** (item 6) — a deeper trie, an extension node from
   real data, a second chain. Cheap now that the harness exists.

## On-device simulation works (2026-12-14)

Fixed, on hardware. The cause was in the emitted interpreter, not in the
wallet: `Evm/CL/RV32/Lower.lean` lowered `stpFpLr`/`ldpFpLr` to a frame save,
while the X86-64 instruction selection rv32 consumes lowers both to the empty
list — so every sp-relative displacement in the stream assumed `sp` was
untouched, and honouring the items put the saved `ra` at `sp+8` inside the
32-byte buffer handed to `host->sload`. All 49 sp-relative addresses in eight
handlers were 16 bytes too low. The `EITA_PTR` suspicion recorded here before
was wrong.

Verified three ways: the emitter reproduces the committed `handlers-rv32.S`
byte for byte before the change and differs by exactly the 32 deleted lines
after it; upstream's `make rv32_qemu` still passes all fifteen checks; and
`qemu/` executes a real Safe call under `qemu-system-riscv32` agreeing with
the host and with `eth_call`. On the board, a 37,725-byte witness is accepted
and the transaction signs.

**No proof covered it, and none easily could.** The twenty theorems over this
lowering are about registers, coverage, hazards and instruction counts; none
is about memory. `RV32/Sem.lean` does model memory (`mem : BitVec 32 → BitVec
8`, `store32`) but carries one theorem and `Run.lean` two. The corrupting
write is made by a C callback outside the modelled machine, so catching it
properly needs the spec to say "the host writes 32 bytes at `a3`" and then to
discharge a separation obligation: that a buffer a handler hands out is
disjoint from its own saved return address. That property is nowhere, for any
backend. The cheap version that would also have caught all 49 sites is a
differential theorem that both backends compute the same sp-relative
displacement for the same item — decidable, and `native_decide`-shaped like
the twenty that already exist.

## The keccak memo was thread-local, and nothing on the device has TLS (2026-12-14, FIXED)

This is the bug that stopped on-device simulation of every contract that
touches a mapping, which is every ERC-20 and every NFT.

`eita_compute.c` kept a 256-entry direct-mapped cache in front of the 64-byte
KECCAK256 that Solidity mapping slots are made of, declared `_Thread_local` so
two host threads could not corrupt each other's entry. A freestanding target
has no thread-local storage: nothing sets `tp`, so the table resolved off a
wild base. Under QEMU `tp` is zero and the first 64-byte hash faulted reading
`full` at offset 96 of entry 10 -- address 0x42a, which is how the diagnosis
was confirmed: 10 * 97 + 96 is exactly that, and 97 is `sizeof(KMemo)`.

One load. It sits inside the first mapping-slot hash, which is why
`getThreshold` on a Safe (no SHA3 in that frame) simulated correctly for days
while an ERC-20 approve did not come back.

Fixed upstream (eita-evm 96fbc8b): `EITA_RV32` or `EITA_NO_TLS` selects a
plain static table. Hosted builds keep the thread-local they had.

**What this cost, and the lesson that generalises.** The fault was invisible
for most of a day because the harness could not report it. `mtvec` was loaded
with a label that happened to sit on an odd half-word, so its low two bits --
which are the MODE field -- selected a reserved mode. Every trap went
somewhere between instructions instead of to the handler, and a load fault
became a wander rather than a report. "The simulation hangs" was really "the
simulation faults and the machine has nowhere to say so."

Three instruments were added, and the order matters: each one was necessary
before the next measurement meant anything.

* `trap_entry` is now `.p2align 2`. A fault reports.
* A machine-timer watchdog (`WATCHDOG_TICKS`) fires once and prints `mepc`,
  `mtval` and the interpreter's live pc/sp/gas. This is what finally named the
  faulting instruction. `-d exec` could not: it logs about six thousand blocks
  a second, so a seventy-second trace never left bundle verification, and
  every histogram taken from one was a histogram of startup.
* `EITA_WDT_SELFTEST` spins on purpose so the watchdog can be shown to fire.
  Without it the instrument's silence is indistinguishable from a healthy run,
  and it was in fact silent for three runs -- a label placed after the .bss
  loop's branch target, so the arming code was fall-through-only and never ran.

## Three host callbacks are mis-marshalled on rv32 (2026-12-14, OPEN)

Found immediately after the above, by the same method, and still open.

Three of the fifteen callbacks in `evm_state.h` take an argument that is not a
pointer: `log_n` (a `uint8_t` and a `uint64_t`), `keccak256` (a `uint64_t`),
`ext_code_copy` (two). The other twelve take pointers only.

That distinction decides whether rv32 marshals them. The backend consumes the
X86-64 selection, where every argument occupies exactly one register. On
rv32's ilp32 ABI a pointer is one register and a `uint64_t` is an aligned
PAIR, so a callback mixing the two has a different argument layout on the two
targets; an all-pointer callback does not. That is why fixing the frame bug
made twelve work and could not have made these three work.

`qemu/cbprobe.c` is the differential — one source, built for the host (the
oracle) and for rv32:

| | host | rv32 |
|---|---|---|
| gas | 1018 | 1018 |
| calls | 1 | 1 |
| `n_topics` | 1 | 1 |
| `topics` | ok | NULL |
| `topic0` | 0x42 | 0x0 |
| `data` | ok | NULL |
| `len` | 32 | 0 |

The call happens and charges the right gas; the arguments after `n_topics` do
not arrive. A contract emitting an event is not exotic — every ERC-20 transfer
does — so this is not a corner case.

Visible in the wallet as a host/device disagreement on one field: for an
0.01 ETH transfer to the Safe, `sim_check` on the host reports `LOG 1` and the
rv32 harness reports `LOG 0`, with gas, SLOAD, CALL counts and the returned
data all identical. Identical gas is what says the opcode ran on both.

**Mitigated, not fixed.** `cb_log_n` latches `WIT_E_UNSUPPORTED` rather than
dereferencing the null pointer it is handed, so a confirmation refuses instead
of faulting. The fix belongs in the emitted argument staging and wants a check
that the two backends agree on it.

**Upstream's rv32 selftest cannot see this.** Its fifteen checks are
arithmetic, gas and control flow; not one reaches a host callback. Both bugs
found today were in the host-callback seam, and that seam is exactly what the
selftest does not touch.

