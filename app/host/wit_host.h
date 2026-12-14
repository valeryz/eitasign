/*
 * wit_host.h — the engine's host, implemented over a witness bundle.
 *
 * `EvmCallbacks` (evm_state.h) is written for a host that owns a world. This
 * supplies the same seventeen slots from the bundle instead, with witness.h's
 * rule throughout: a miss is a refusal, never a zero.
 *
 * ## What is reused, and what is new
 *
 * The storage path is NOT reimplemented. Upstream's `eita_cb_sload` /
 * `eita_cb_sstore` (storage_host.c) already run the emitted effect IR against
 * `world_slots` and `TxState`, which is where EIP-2929 warm/cold and EIP-2200
 * original-value accounting live — the last code anyone should rewrite by
 * hand. They reach the outside world through two function pointers in
 * `eita_sh_g`:
 *
 *   learn(addr)       -> the account id that keys the slot tables
 *   fault(addr, key)  called when a key is absent from a LAZY world
 *
 * Those two hooks ARE the witness seam. `learn` is a binary search in the
 * bundle (the account index is already a dense id, so it needs no interning),
 * and `fault` copies the proved slot value into the table. Nothing upstream
 * changes.
 *
 * ## Why the sload/sstore slots are still wrapped
 *
 * `eita_sh_fault`'s last word on a key that is still absent after the hook is
 * "absent = zero" (storage_host.c:46) — correct for a host that could have
 * fetched more and chose not to, wrong for a device that cannot fetch at all.
 * The emitted effect then returns an ordinary gas charge and the interpreter
 * reads a zero that nothing proved.
 *
 * So `fault` latches a refusal, and the vtable's sload/sstore slots are thin
 * wrappers that check the latch and, when set, return `gas_left + 1` to trip
 * the engine's out-of-gas path. See witness.h for why that charge and not a
 * sentinel, and for why the host must read `refusal` before halted/reverted.
 *
 * ## ctx
 *
 * `EvmState.cb_ctx` is handed to every callback, and upstream's storage path
 * requires it to be the frame's `TxArena *` (storage_host.c:19, `h->ar = ctx`).
 * `WitHost` therefore embeds the arena as its FIRST member, so the same
 * pointer is both: `(TxArena *)H == &H->ar`, and a callback recovers the host
 * with a cast. That is what lets this layer add a context without upstream
 * growing a user-data field.
 *
 * ## Sub-calls
 *
 * `cb_call` implements the CALL family by recursing into `eita_run` on a frame
 * taken from a caller-supplied pool (`wit_host_frames`). The gas plan, the
 * per-kind context, the value transfer and the reverting frame's journal slice
 * are all `Evm.Frontier.Vm.Call`'s, term by term — see wit_host.c, which
 * names the spec function beside each one. CREATE/CREATE2 and SELFDESTRUCT
 * still refuse; wit_host.c says what each would need.
 *
 * ## Fork scope
 *
 * The world hooks must return the fork's access gas, and the historical
 * schedules (pre-Berlin's flat 400/700, Tangerine, …) are a long tail a
 * signing device has no use for: it signs transactions for the chain as it is
 * now. So only EIP-2929 forks are implemented and anything else is refused
 * with WIT_E_FORK, rather than half-implemented.
 */
#ifndef EITA_WIT_HOST_H
#define EITA_WIT_HOST_H

#include "witness.h"
#include "wit_create.h"
#include "generated/host.h"
#include "tx_arena.h"
#include "tx_state.h"
#include "world_slots.h"
#include "storage_host.h"

#ifdef __cplusplus
extern "C" {
#endif

/* No gas constants here on purpose.
 *
 * Account access, the value surcharge and the new-account fee come from
 * `eita_spec_call_extra_gas` (c/generated/host.h), which `Evm.CL.GasEmitCall`
 * PROVES equal to `Evm.Berlin.Vm.Effect.callGasPlan.charge` for every fork
 * from Berlin on. The stipend comes from `eita_spec_call_stipend_gas`, proved
 * equal to the same plan's `stipend`. The 63/64 retention is
 * `eita_spec_retain_63_64`.
 *
 * This file briefly had `2600` and `100` written into it. That is a second
 * copy of a consensus number — the thing CONTRIBUTING rule 4 forbids and that
 * `scripts/check-derived-gas.py` refuses on the Lisp side — and it would have
 * put four gas numbers into the device's trusted surface. See
 * ../../docs/trusted-surface.md.
 *
 * BLOCKHASH's flat 20 is charged by the handler, not here. */

/* `Evm.Fork.berlin.ord`. Checked by wit_host_init, which refuses anything
 * below it: the pre-EIP-2929 access schedules are a tail a signing device has
 * no use for, and `GasEmitCall` only proves the formula from Berlin on.
 * (This said 12 until 2026-11-25 — arrowGlacier — so it wrongly refused
 * Berlin and London, the two earliest forks it actually supports.) */
#define WIT_FORK_MIN_BERLIN 10u

/* ------------------------------------------------------------------------- *
 * Sub-call frames
 *
 * `cb_call` runs the child by recursing into `eita_run` on a second
 * `EvmState`, so every nested frame needs its own state, stack, memory and
 * valid-JUMPDEST map. None of that can be allocated on demand — the engine
 * never grows `memory` (`memory_cap` is a hard ceiling whose breach is
 * out-of-gas, `AsmCore.memExpandInstrs`) and the device has no heap to spare —
 * so the caller hands over a POOL and the depth bound is the pool's length.
 *
 * ## The bound, and why it is this small
 *
 * The EVM's own limit is 1024 (`Evm.Frontier.Vm.Call.maxDepth`), and at that
 * limit a call FAILS: the caller is charged the access fee, gets its forwarded
 * gas back and pushes 0. Our bound is a different thing — the device cannot
 * EVALUATE the call — so exceeding it is `WIT_E_DEPTH`, a refusal. The two
 * must never be conflated: "this call failed" is a claim about Ethereum, and
 * we would be making it up.
 *
 * A frame costs, at worst:
 *
 *   stack       1024 * 32  = 32768 B   (the engine's hard `cmp x23, #1024`)
 *   jumpdests   code_size  <= 24576 B  (EIP-170's max contract size)
 *   memory      caller's choice
 *   EvmState               =   624 B
 *
 * so ~58 KiB plus memory per frame. The Xous userspace heap is 512 KiB by
 * default and the witness bundle is already in it, which puts the ceiling at
 * WIT_MAX_DEPTH = 6 — and 6 is also above what the transactions a hardware
 * wallet signs actually reach: a plain transfer nests 0, an ERC-20 approve +
 * router hop 2, a Uniswap V2 swap through the router 3-4. A caller with a
 * tighter budget passes a shorter pool; the effective bound is the shorter of
 * the two. Raising the ceiling is a one-line change here plus a bigger pool —
 * and, past 1024, would need `Call.maxDepth` emitted (see wit_host.c).
 * ------------------------------------------------------------------------- */
#define WIT_MAX_DEPTH    6u
#define WIT_FRAME_STACK  1024u     /* EvmState.stack entries; not negotiable */

/* One frame. `st` MUST be first, so `(EvmState *)f == &f->st` and a frame can
 * be handed anywhere an `EvmState *` is wanted.
 *
 * The caller fills `stack` / `memory` / `memory_cap` / `jumpdests` /
 * `jumpdests_cap` and leaves the rest zero; `wit_host_frames` zeroes `memory`
 * once and the host keeps it zeroed between frames from then on (EVM memory
 * reads as zero where nothing wrote). */
typedef struct WitFrame {
    EvmState  st;
    u256_t   *stack;           /* WIT_FRAME_STACK entries */
    uint8_t  *memory;
    uint64_t  memory_cap;
    uint8_t  *jumpdests;       /* at least the largest code this frame may run */
    uint64_t  jumpdests_cap;
    uint64_t  memory_dirty;    /* host-owned: bytes of `memory` to re-zero on reuse */
} WitFrame;

typedef struct WitHost {
    /* MUST be first: cb_ctx is this pointer, and the storage path reads it as
     * a TxArena *. */
    TxArena          ar;

    const WitBundle *w;
    EvmState        *state;     /* the live frame — a refusal reads gas_left */
    TxState         *ts;
    ws_world        *ws;
    EvmCallbacks     cb;

    /* The first refusal, latched. Once set it is never cleared, so the reason
     * reported is the reason that actually stopped the evaluation. */
    WitStatus        refusal;

    /* --- sub-call frames (wit_host_frames) ------------------------------ */
    WitFrame        *frames;     /* NULL until wit_host_frames; frames[d] is depth d+1 */
    uint32_t         n_frames;
    uint32_t         depth;      /* the running frame's depth; 0 = top level */

    /* The MUTABLE balances, one per bundle account, indexed by the witness
     * account index (which is already a dense id — see wit_host.c's `learn`).
     *
     * The bundle is read-only, so a value transfer has nowhere to land in it;
     * and `TxState` holds the accessed sets, transient storage, refunds and
     * the created set, but NOT balances — the Lisp host keeps those in its own
     * world, which is exactly the thing a signing device does not have. So the
     * overlay lives here, seeded from the proved balances at init, journaled
     * with `EITA_J_BALANCE` on every change, and read by BALANCE /
     * SELFBALANCE / the dead-account test instead of `WitAccount.balance`.
     * NULL means no transfer can happen, and a value-bearing call refuses. */
    u256_t          *balances;
    uint32_t         n_balances;

    /* Events whose contents did not arrive, counted separately from n_logs.
     * Nonzero means the rv32 callback marshalling bug (docs/trusted-surface.md,
     * qemu/cbprobe.c): the event fired and charged its gas, and its topics and
     * data were not readable. State effects are unaffected -- a LOG changes no
     * account and no slot -- but a screen must not imply it read what it did
     * not. */
    uint64_t         logs_unread;

    /* Set when this build does not install a LOG callback at all, so events
     * fire, charge their gas, and are not seen. See wit_host.c. A screen must
     * say so rather than report "0 events". */
    uint32_t         logs_unrecorded;

    /* The deployment a refused CREATE/CREATE2 would have made. Valid when
     * `n_creates > 0`. The address is DERIVED here (wit_create.c), so a
     * refusal can name the contract — which is the whole of what the device
     * can honestly say about a deployment it will not execute. Its
     * `constructor_evaluated` is 0 and a renderer must read it. */
    WitDeployment     deployment;
    /* Nonces consumed by creations in this transaction, so a second CREATE
     * from the same deployer would derive the next address. Zero today,
     * because the first CREATE refuses — kept so the counter exists where the
     * derivation reads it rather than being added later in the wrong place. */
    uint64_t          nonce_bumps;

    /* counters, for the confirmation screen and for tests */
    uint64_t         n_sload, n_sstore, n_faults, n_logs;
    uint64_t         n_calls, n_creates;
    uint32_t         max_depth;  /* the deepest frame actually entered */
} WitHost;

/* Wire up `eita_sh_g`, the vtable and the slot tables for one transaction.
 *
 * The caller owns all the memory: `ts` and the arena arrays are its own (the
 * engine never allocates them), and `ws` is the one malloc in the path —
 * world_slots grows per account, bounded by the bundle's slot count.
 *
 * Returns WIT_E_FORK for a fork older than Berlin, WIT_E_UNVERIFIED if the
 * bundle has not been verified. */
WitStatus wit_host_init(WitHost *H, const WitBundle *w, TxState *ts, ws_world *ws,
                        JournalEntry *journal, uint64_t journal_cap,
                        LogEntry *logs, uint64_t log_cap,
                        uint8_t *log_blob, uint64_t log_blob_cap);

/* Install the sub-call frame pool and the mutable balance overlay. Until this
 * is called, CALL / CALLCODE / DELEGATECALL / STATICCALL refuse with
 * WIT_E_NO_FRAMES rather than evaluating a call the device has no room for.
 *
 * `frames` must have `n_frames` entries, each with `stack` (WIT_FRAME_STACK
 * u256s), `memory` + `memory_cap` and `jumpdests` + `jumpdests_cap` filled in.
 * `balances` must have at least one entry per bundle account; it is seeded
 * from the bundle here, so call this after wit_host_init and before any run.
 *
 * Returns WIT_E_TOO_BIG if `n_frames` exceeds WIT_MAX_DEPTH or `n_balances` is
 * short of the bundle's account count, WIT_E_NO_FRAMES on a NULL pool. */
WitStatus wit_host_frames(WitHost *H, WitFrame *frames, uint32_t n_frames,
                          u256_t *balances, uint32_t n_balances);

/* Install `state->cb` / `state->cb_ctx` and point the host at this frame.
 * Call once per frame, before eita_run: the refusal path needs the frame whose
 * gas_left it is about to exhaust. */
void wit_host_bind_frame(WitHost *H, EvmState *state);

/* Move `value` from `from` to `to` in the mutable balance overlay, journaled
 * the same way a sub-call's transfer is.
 *
 * This is the TRANSACTION's own value transfer, which no frame performs: the
 * chain credits the recipient before the top-level code runs, so without this
 * a contract's own SELFBALANCE reports a balance it does not yet have, and a
 * confirmation screen diffed from the overlay shows no movement at all for a
 * transfer that plainly moves money.
 *
 * Returns WIT_E_NO_ACCOUNT when either party is outside the overlay (the
 * bundle does not cover them, so the move cannot be stated), and
 * WIT_E_BALANCE when `from` cannot afford it — which is a transaction the
 * chain would reject outright rather than an execution that reverts, and the
 * two must not be shown as the same thing. */
WitStatus wit_host_transfer(WitHost *H, const u256_t *from, const u256_t *to,
                            const u256_t *value);

/* Install the account's code and address into a frame, with code pointing
 * straight into the bundle (already padded — see witness.h), and build the
 * frame's valid-JUMPDEST map.
 *
 * Takes a WitFrame, not a bare EvmState, because the map needs somewhere to
 * live: JUMP/JUMPI load `EvmState.jumpdests` unconditionally and index it by
 * pc, so a frame set up without one faults on a near-null address. The map is
 * DERIVED (eita_jumpdest_map, EELS get_valid_jump_destinations) and must never
 * come from the bundle — a producer-supplied map could make an invalid jump
 * look valid, which is far worse than a refusal.
 *
 * Returns WIT_E_TOO_BIG if the code does not fit `f->jumpdests_cap`. */
WitStatus wit_host_set_code(WitHost *H, WitFrame *f, const u256_t *addr);

/* After eita_run: the outcome, with a refusal distinguished from a revert.
 * Returns WIT_OK when the run is a genuine EVM outcome (success OR revert) and
 * the effect may be shown; anything else means we do not know what the
 * transaction does and must not sign. */
WitStatus wit_host_outcome(const WitHost *H);

#ifdef __cplusplus
}
#endif
#endif /* EITA_WIT_HOST_H */
