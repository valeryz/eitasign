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
} SimStatus;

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

#endif /* EITA_WIT_SIM_H */
