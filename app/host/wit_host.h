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

    /* counters, for the confirmation screen and for tests */
    uint64_t         n_sload, n_sstore, n_faults, n_logs;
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

/* Install `state->cb` / `state->cb_ctx` and point the host at this frame.
 * Call once per frame, before eita_run: the refusal path needs the frame whose
 * gas_left it is about to exhaust. */
void wit_host_bind_frame(WitHost *H, EvmState *state);

/* Install the account's code and address into a frame, with code pointing
 * straight into the bundle (already padded — see witness.h). */
WitStatus wit_host_set_code(WitHost *H, EvmState *state, const u256_t *addr);

/* After eita_run: the outcome, with a refusal distinguished from a revert.
 * Returns WIT_OK when the run is a genuine EVM outcome (success OR revert) and
 * the effect may be shown; anything else means we do not know what the
 * transaction does and must not sign. */
WitStatus wit_host_outcome(const WitHost *H);

#ifdef __cplusplus
}
#endif
#endif /* EITA_WIT_HOST_H */
