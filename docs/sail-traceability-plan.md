# Tracing the proofs to Sail — plan and estimate

What it would take for "the RISC-V code this engine emits is correct" to be a
claim about the **official RISC-V specification** (sail-riscv, adopted by RISC-V
International) rather than about a machine model we wrote ourselves.

Written 2026-11-23. Numbers are measured from the tree; estimates are focused
engineering weeks and are flagged where they are guesses.

The project-independent version of this method — the chain, the prior art, the
estimating rates and the gotchas — is `~/shift/riscv-proof-traceability.md`.
This file is its instantiation for Eita on bao1x.

## The chain today

```
  EELS (prose)
    │  hand translation, clause by clause with citations          EXISTS
  Lean EVM spec (Evm.<Fork>.…)
    │  Effect proofs, fork refinement (8 sorries remain upstream) EXISTS
  AsmCore.Op / AInstr handler programs
    │  Op.denote over AsmCore.Mach, 37 theorems (1 sorry)         EXISTS
  AsmRun.step — the ARM-flavoured machine
    │  ★ LINK 1: rv32 lowering simulation            MISSING (0 theorems)
  RV32.Sem.step — 186 lines, hand-written, unvalidated
    │  ★ LINK 2: per-instruction equivalence to Sail          MISSING
  Sail-generated RV32 Lean model
    │  Sail → Lean translation                     TRUSTED, not provable here
  RISC-V ISA
```

Two links are missing, and a third gap is easy to overlook: the bytes the
assembler produces are not shown to be the instructions our model reasons
about. ARM64 and x86-64 close that with an encoder plus a byte-level
differential against clang (`verify-asm-encode.sh`, `verify-x86-asm.sh`); rv32
has neither.

For scale, the same position on the other two backends: ARM64 has `AsmSem`
(284 lines) with the gas routines proved program → plan → spec; x86-64 has
`X86Sem` (1,741 lines) with **54** `sim_*` theorems and byte-identity with
clang. rv32 has a 186-line model and **0** simulation theorems.

## Measured surfaces

| | count | note |
|---|---|---|
| `RvInsn` constructors | **32** | link 2: one equivalence each |
| …of those, pure ALU/immediate | ~17 | precedented (see below) |
| …of those, memory / branch / jump | ~15 | **no Lean precedent found** |
| lowering match arms | 115 | link 1, grouped into ~12 families |
| handlers that lower | 137 / 150 | the composition target |
| proof-facing core (`Asm`+`Carry`+`Sem`) | 483 lines | **mathlib-free already** |

That last row matters: those three files import only `Std.Tactic.BVDecide`, so
they can be shared with a package pinned to a different Lean toolchain without
any restructuring. `Items`/`Lower`/`Regs` pull in `Evm.CL.*` and mathlib and
stay on this side.

## Prior art we can lean on

* **`opencompl/riscv-lean`** (Cambridge, EF Verified zkEVM funding) is the same
  architecture we arrived at independently: a hand-polished *bitblastable*
  semantics with per-instruction equivalence theorems to the Sail model, by
  `rfl` / `bv_decide`, no sorries. Its `SailPureToInstructions.lean` is 969
  lines for ~60 instructions — about 16 lines per equivalence. But it is **RV64
  and ALU-only: no loads, stores or branches**, which is exactly our link-2
  hard part.
* **`axiom-crypto/sail-riscv-lean`** is a generated **RV32** model, Sail 0.20.2,
  Lean 4.34.0, BSD-2-Clause, vendored and CI-regenerated. The closest starting
  point to bao1x.
* **`BasisResearch/ship-your-interpreter`** proves a CompCert-style refinement
  down to a real RV64 ELF against the Sail Lean model, standard axioms only —
  evidence the monadic model *can* be reasoned through, at the cost of a
  proved-sound symbolic executor, per-address step lemmas, decode by `rfl`, and
  a reflective obligation checker.

## Stage 0 — make the claim checkable (≈ 2–3 days)

* Split `RV32/{Asm,Carry,Sem}.lean` into a standalone mathlib-free lake package
  (`rv32-core`) that both `eita-evm` and the satellite Sail package depend on
  by path. No code changes needed; it is already import-clean.
* Add an **encoder** `RvInsn → BitVec 32` (32 forms, mechanical). Needed by both
  link 2 (decode) and stage 3 (bytes).
* Emit `.option norvc` in the interpreter file. The C extension appears in **no**
  Lean model, and `-march=rv32imac` lets the assembler compress instructions
  behind our back; forcing 32-bit encodings removes that whole mismatch class
  for one line.

## Stage 1 — the lowering simulation (≈ 4–6 weeks) — *the keystone*

Independent of Sail; this is what makes the lowering correct relative to *a*
model, and it is the prerequisite for the Sail claim meaning anything.

1. **Unblock the mechanical obstacle (3–5 days).** `Sem.exec` recurses on a cons
   list, so it will not step until `add64I`'s appended `addc32I` blocks are
   unfolded and their shape guards (`D == P && D == Q`, `D == Q`) are discharged
   from distinctness hypotheses. Needs a small tactic / simp set, not new
   mathematics — `Carry.pair_add` already supplies the arithmetic.
2. **Family lemmas (1.5–2 weeks).** ~12: `add64`/`sub64` across the four
   carry-in/out combinations, `shift64`, `shiftedAdd`, loads/stores, the three
   fused compare forms, the data moves, the frame forms.
3. **Per-form instantiation and side conditions (1–1.5 weeks).** The aliasing
   and liveness hypotheses are already available as machine-checked facts
   (`no_carry_clobber_hazards`, `blockSafe`, the reuse of
   `X86Alias.no_alias_hazards`); this is plumbing them into the lemmas.
4. **Compose to per-handler statements (1–2 weeks).** x86-64 needed
   `X86CacheSound` (1,245 lines) for the register-cache refinement at this
   step; budget similarly.

Deliverable: rv32 reaches x86-64's position, and `docs/trusted-surface.md` can
say the lowering is *proved*, not *checked*.

## Stage 2 — equivalence to Sail (≈ 4–10 weeks) — *the traceability claim*

1. **Get an RV32 Sail Lean model building (2–5 days, risk: 2 weeks).** Start
   from axiom-crypto's; later regenerate from sail-riscv configured to bao1x's
   actual extension set (RV32IMAC + Zknd/Zkne, no Zbb). The RV32 export broke
   upstream in November on the v2 concurrency interface and the fix is fresh,
   so treat this as a spike with a real chance of upstream work.
2. **The ~17 pure forms (3–5 days).** Per-instruction theorems in opencompl's
   style; ~300 lines, mostly `rfl` and `bv_decide`.
3. **The ~15 stateful forms (2–6 weeks — the long pole).** Loads, stores,
   branches and jumps need a relation between our `RS` and the Sail model's
   state, and reasoning through Sail's monad. No RV32 Lean precedent exists;
   opencompl stopped before exactly these. Mitigations, in order of preference:
   specialise Sail's monad to its sequential instance first; restrict to the
   non-trapping path (aligned accesses, no page faults) with those as explicit
   side conditions; restrict memory to the region the engine touches.
4. **Write down what stays trusted (1 day).** Sail's open `undefined` issue
   (`sail#1819`: under the sequential interface `undefined` is pinned and proofs
   can rely on it), the Sail → Lean translation itself — which Intrinsic's
   OpenVM verification also assumes rather than proves — and the extension
   configuration matching the chip.

## Stage 3 — close the text-to-bytes gap (≈ 1–2 weeks)

* `Sail.decode (encode i) = <Sail ast for i>` per form (3–5 days).
* Differential: assemble the emitted file with GAS and compare every
  instruction against our encoder (2–3 days). This is the gate that caught an
  unencodable address on x86-64, and the reason stage 0 forces `.option norvc`.

## Total and sequencing

**≈ 3–5 months focused**, dominated by stage 2.3. Stages 0 → 1 depend on
nothing external. Stage 3 can follow stage 0 at any time. Stage 2 is the part
that makes the claim about *Sail*.

## Recommended first move: a vertical slice (≈ 1.5–3 weeks)

If the near-term goal is to **show the proofs can be traced to Sail**, do one
instruction family end to end rather than any stage completely. Take the carry
chain — `add`, `sltu`, `addi`, `bgeu` — and do stage 0, stage 2.1, stage 2.2
and stage 3 for those four forms only. We already have `addc32I_correct`, so
the result composes into a single complete claim:

> The five instructions we emit for a 64-bit add-with-carry, **as assembled
> bytes**, decode in the official Sail model to instructions whose Sail
> semantics agree with the model our Lean proof uses, and that proof shows the
> sequence computes `p + q + c` with the correct carry out.

That is a demonstrable, publishable artifact, and it prices the two unknowns —
does the RV32 Sail model build for us, and how tractable is its monad for a
load — before committing months to stage 2.

## Scope boundary, stated plainly

This chain covers the **emitted assembly**. It does not cover the hand-written
C substrate — `eita_compute.c`, `tx_state.c`, `world_slots.c`, `storage_host.c`,
the hashes, `u128.h` — which is roughly a fifth of the engine's text and is
backed by differential testing (17.8M cases against GMP for the 128-bit layer)
and CBMC upstream, not by proof. Nor the assembler and linker beyond stage 3,
Rust's `std`, the Xous kernel and loader, or the silicon.

If the goal becomes "the whole engine traced to Sail", the C substrate has to
shrink — i.e. more of it emitted from Lean (extending the `EffectIR`/`LimbC`
printers, or widening the lowering to cover what `eita_compute.c` does) rather
than verified where it sits. That is a strategic fork worth deciding before
stage 2, because it changes what stage 2 should cover.
