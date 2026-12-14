/* wit_sim.h — run the candidate transaction against a verified witness.
 *
 * This is the join that was missing: the engine is on the device, the witness
 * layer is on the device, and nothing ran one against the other. Everything
 * here is ORCHESTRATION — opening a bundle, checking it, laying out memory,
 * setting up the top frame, calling `eita_run`. No check is reimplemented and
 * no value is recomputed: `wit_verify` does the cryptography, `wit_host` does
 * the state access, `eita_run` does the semantics. If this file ever starts
 * deciding something, it has grown past what it is allowed to be.
 *
 * The order matters and is not an accident:
 *
 *   1. open and VERIFY the bundle — every account proof against the block's
 *      state root, every slot against its storage root, every code blob
 *      against its code hash. An unverified bundle is a host's opinion.
 *   2. require the bundle's candidate transaction to be the SAME BYTES the
 *      host asked us to sign. A bundle for a different transaction would
 *      produce a true effect for something nobody is signing, which is a more
 *      convincing lie than no simulation at all.
 *   3. only then execute.
 */
#ifndef EITA_WIT_SIM_H
#define EITA_WIT_SIM_H
#include <stdint.h>
#include "witness.h"

typedef enum {
    SIM_OK = 0,          /* ran to a genuine EVM outcome; `reverted` says which */
    SIM_E_BUNDLE,        /* the bundle is malformed */
    SIM_E_UNVERIFIED,    /* a proof did not check out */
    SIM_E_TX_MISMATCH,   /* the bundle is for a different transaction */
    SIM_E_TX_UNREADABLE, /* the transaction itself could not be read */
    SIM_E_NO_ACCOUNT,    /* the recipient is not in the bundle */
    SIM_E_MEMORY,        /* no room to run */
    SIM_E_REFUSED,       /* the engine stopped on something we cannot model */
    /* Appended, never reordered: these values go over the wire to a host and
     * into a screen, and renumbering them would silently relabel both. */
    SIM_E_BALANCE,       /* the sender cannot afford the value being sent */
} SimStatus;

/* The most changes a screen will carry.
 *
 * A refusal boundary like the others: a transaction that touches more state
 * than this gets its count reported and the rest dropped, because a screen
 * that scrolls past what a person will read is not consent. */
#define SIM_MAX_CHANGES 8u

typedef enum {
    SIM_CH_BALANCE = 0,   /* the native balance of an account */
    SIM_CH_STORAGE = 1,   /* one storage slot of one account */
} SimChangeKind;

/* One thing the transaction changes.
 *
 * `before` is the value the WITNESS PROVED, not a value the engine was told:
 * every entry here is the difference between a proof and an execution, so a
 * host cannot put a change on this screen by asserting one. `after` is what
 * the engine left in the world.
 *
 * Addresses are kept as 20 bytes rather than u256 because that is what a
 * screen shows and what a comparison against the transaction's own fields
 * needs; the engine's own form is recovered where it is needed. */
/* What a storage slot was shown to BE.
 *
 * Not a guess and not a label from the host: the device recomputes the
 * mapping hash and compares. `SIM_ATTR_BALANCE` means it checked that
 * keccak256(pad32(who) || pad32(slot_index)) equals the key -- which is what
 * Solidity's `mapping(address => uint256)` at `slot_index` makes it, so the
 * slot IS that holder's balance and nothing else can collide with it short of
 * breaking keccak.
 *
 * `SIM_ATTR_NONE` is the ordinary case and the screen shows raw hex for it.
 * A device that invented an interpretation it could not derive would be doing
 * the thing this whole project exists not to do. */
/* The nested cases are told apart by the SELECTOR of the transaction being
 * signed -- four bytes the user is signing anyway, not a guess about what the
 * contract is. The slot match itself is still derived: keccak is recomputed
 * until it reproduces the key. What the selector decides is only the WORD on
 * the screen, and getting that word wrong matters: an ERC-721
 * setApprovalForAll has the same storage shape as an ERC-20 allowance, and
 * calling it "allowance" would show a user handing over every token in a
 * collection as though it were a spending limit. */
typedef enum {
    SIM_ATTR_NONE      = 0,
    SIM_ATTR_BALANCE   = 1,   /* mapping(address=>uint) at slot_index: who */
    SIM_ATTR_ALLOWANCE = 2,   /* nested, under approve(address,uint256) */
    SIM_ATTR_OPERATOR  = 3,   /* nested, under setApprovalForAll(address,bool) */
    SIM_ATTR_NESTED    = 4,   /* nested, under anything else: shape only */
} SimAttr;

typedef struct {
    uint8_t  kind;             /* SimChangeKind */
    uint8_t  account[20];      /* whose state moved */
    u256_t   key;              /* the slot, for STORAGE; zero for BALANCE */
    u256_t   before;
    u256_t   after;
    uint8_t  attr;             /* SimAttr */
    uint8_t  who[20];          /* the holder, or the allowance's owner */
    uint8_t  who2[20];         /* the allowance's spender */
    uint8_t  slot_index;       /* which declared mapping it is */
} SimChange;

/* What a confirmation screen is allowed to say about the run.
 *
 * Flat and by value: the renderer must not hold pointers into the bundle or
 * the arena, both of which are reused by the next transaction. */
typedef struct {
    uint32_t reverted;       /* a genuine EVM revert, not a refusal */
    uint64_t gas_used;       /* by execution; intrinsic gas is not included */
    uint64_t n_sload, n_sstore, n_logs, n_calls;
    uint32_t max_depth;
    /* The returned data, truncated. A view function's answer is the whole of
     * what makes a read-only call legible, and 32 bytes covers a word. */
    uint8_t  ret[32];
    uint32_t ret_len;        /* bytes actually returned, before truncation */
    int32_t  wit_status;     /* the WitStatus behind a refusal, for the log */
    int32_t  tx_status;      /* the TxDecStatus, when the transaction is at fault */
    /* What moved. Found by DIFFING the engine's final world against the
     * proved one, not by trusting anything the host said about it. */
    SimChange changes[SIM_MAX_CHANGES];
    uint32_t  n_changes;
    uint32_t  changes_dropped;   /* more than the screen will carry */
    /* Non-zero when events were NOT recorded on this build (wit_host.c).
     * n_logs is then 0 because nothing counted them, not because none fired,
     * and a screen must not report the first as the second. */
    uint32_t  logs_unrecorded;
} SimResult;

/* Run `host_tx` (the exact bytes the host asked to sign) against `bundle`.
 *
 * `sender` is the 20-byte address the device will sign as. It is not in the
 * transaction — a transaction names its sender only through the signature —
 * so it comes from the key, which is the only honest source for it. */
SimStatus eita_sim_run(const uint8_t *bundle, uint32_t bundle_len,
                       const uint8_t *host_tx, uint32_t host_tx_len,
                       const uint8_t sender[20], SimResult *out);

const char *eita_sim_status_str(SimStatus s);

/* The layout of SimResult, as the compiler that built THIS file sees it.
 *
 * Exists so the Rust mirror can be checked against the C at the width it
 * actually runs at. A field-order or padding disagreement between the two is
 * silent on a 64-bit host and wrong on the device -- this tree has already
 * paid for that lesson twice (a size_t shifted by 56, and an EvmState pointer
 * field that is 8 bytes wide and 4 bytes used), so the mirror is no longer
 * trusted to be right by inspection. */
void eita_sim_layout(uint32_t out[7]);
enum {
    SIM_LAY_SIZE = 0,        /* sizeof(SimResult) */
    SIM_LAY_OFF_CHANGES,     /* offsetof(SimResult, changes) */
    SIM_LAY_OFF_N,           /* offsetof(SimResult, n_changes) */
    SIM_LAY_OFF_DROPPED,     /* offsetof(SimResult, changes_dropped) */
    SIM_LAY_CHANGE_SIZE,     /* sizeof(SimChange) */
    SIM_LAY_OFF_BEFORE,      /* offsetof(SimChange, before) */
    SIM_LAY_OFF_ATTR,        /* offsetof(SimChange, attr) */
};

#endif /* EITA_WIT_SIM_H */
