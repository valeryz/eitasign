/* wit_sim.c — run the candidate transaction against a verified witness.
 * wit_sim.h is the design; this is the memory and the order of operations.
 */
#include "wit_sim.h"
#include "wit_host.h"
#include "wit_tx.h"
#include "txdecode.h"

#include <string.h>

/* The engine, from handlers-rv32.S / the generated handlers. */
void eita_run(EvmState *state);

/* Stage tracing, off unless -DEITA_SIM_TRACE.
 *
 * The firmware cannot carry printf, and when simulation stopped answering on
 * the board there was no way to ask how far it had got. Under the rv32
 * harness there is. Each stage prints before it runs, so the LAST line
 * printed names the stage that did not finish. */
#ifdef EITA_SIM_TRACE
int printf(const char *fmt, ...);
#define SIM_TRACE(...) printf(__VA_ARGS__)
#else
#define SIM_TRACE(...) ((void)0)
#endif
void eita_set_fork(uint64_t ord);

/* ---- the arena ---------------------------------------------------------
 *
 * One static rig, sized for what a hardware wallet should be willing to
 * evaluate rather than for the worst case the EVM permits. Every number here
 * is a REFUSAL BOUNDARY: past it the device says it cannot tell you what the
 * transaction does, which is the honest answer and the one a signing device
 * is allowed to give. Growing them to avoid a refusal is the wrong direction.
 *
 * FRAME_CODE has to hold the jumpdest map for the largest contract on the
 * path, one byte per code byte. The Safe singleton is 22 KB, so 24 KB is the
 * smallest number that does not refuse the most ordinary contract a user of
 * this device will meet.
 */
#define SIM_FRAMES   2u          /* sub-call frames; plus the top one */
#define FRAME_MEM    8192u
#define FRAME_CODE   24576u
#define TAB          64u         /* power of two: used as a mask */
#define MAX_ACCTS    16u
#define JOURNAL_CAP  256u
#define LOG_CAP      16u
#define LOG_BLOB     2048u

typedef struct {
    WitBundle    b;
    WitHost      H;
    TxState      ts;
    ws_world    *ws;
    JournalEntry journal[JOURNAL_CAP];
    LogEntry     logs[LOG_CAP];
    uint8_t      log_blob[LOG_BLOB];
    TsAddrEntry  aaddrs[TAB];
    TsSlotEntry  aslots[TAB];
    TsKvEntry    tstore[TAB];
    TsAddrEntry  created[TAB];
    TsKvEntry    origs[TAB];
    WitFrame     frames[SIM_FRAMES];
    u256_t       fstack[SIM_FRAMES][WIT_FRAME_STACK];
    uint8_t      fmem[SIM_FRAMES][FRAME_MEM];
    uint8_t      fjd[SIM_FRAMES][FRAME_CODE];
    u256_t       balances[MAX_ACCTS];
    WitFrame     top;
    u256_t       tstack[WIT_FRAME_STACK];
    uint8_t      tmem[FRAME_MEM];
    uint8_t      tjd[FRAME_CODE];
} SimRig;

static SimRig g_rig;

const char *eita_sim_status_str(SimStatus s) {
    switch (s) {
    case SIM_OK:            return "ok";
    case SIM_E_BUNDLE:      return "the witness bundle is malformed";
    case SIM_E_UNVERIFIED:  return "a proof in the witness did not check out";
    case SIM_E_TX_MISMATCH: return "the witness is for a different transaction";
    case SIM_E_TX_UNREADABLE: return "the transaction could not be read";
    case SIM_E_NO_ACCOUNT:  return "the recipient is not in the witness";
    case SIM_E_MEMORY:      return "no room to run this transaction";
    case SIM_E_REFUSED:     return "the engine could not evaluate this";
    default:                return "unknown";
    }
}

static void addr_from_bytes(u256_t *out, const uint8_t a[20]) {
    uint8_t be[32];
    memset(be, 0, 12);
    memcpy(be + 12, a, 20);
    for (int limb = 0; limb < 4; limb++) {
        uint64_t v = 0;
        const uint8_t *q = be + (3 - limb) * 8;
        for (int i = 0; i < 8; i++) v = (v << 8) | q[i];
        out->limb[limb] = v;
    }
}

SimStatus eita_sim_run(const uint8_t *bundle, uint32_t bundle_len,
                       const uint8_t *host_tx, uint32_t host_tx_len,
                       const uint8_t sender[20], SimResult *out) {
    SimRig *R = &g_rig;
    memset(out, 0, sizeof *out);

    SIM_TRACE("[sim] 1 open and verify the bundle\n");
    /* 1. structure, then cryptography. */
    memset(&R->b, 0, sizeof R->b);
    WitStatus st = wit_open(&R->b, bundle, bundle_len);
    if (st != WIT_OK) { out->wit_status = st; return SIM_E_BUNDLE; }
    st = wit_verify(&R->b);
    if (st != WIT_OK) { out->wit_status = st; return SIM_E_UNVERIFIED; }

    SIM_TRACE("[sim] 2 cross-check the transaction\n");
    /* 2. the bundle must be about the transaction being signed. Byte
     *    equality, not field equality: two encodings that decode alike can
     *    still hash differently, and the hash is what gets signed. */
    const uint8_t *btx = NULL;
    uint32_t btx_len = 0;
    st = wit_tx(&R->b, &btx, &btx_len);
    if (st != WIT_OK) { out->wit_status = st; return SIM_E_BUNDLE; }
    if (btx_len != host_tx_len || memcmp(btx, host_tx, btx_len) != 0)
        return SIM_E_TX_MISMATCH;

    SIM_TRACE("[sim] 3 decode the fields\n");
    /* 3. the fields, from the decoder that proves its reading by re-encoding. */
    EitaTxView view;
    WitTx tx;
    TxDecStatus dec = eita_tx_decode_full(host_tx, host_tx_len, &view, NULL, &tx);
    if (dec != TXDEC_OK) { out->tx_status = dec; return SIM_E_TX_UNREADABLE; }
    if (!tx.has_to) return SIM_E_NO_ACCOUNT;   /* creations are not evaluated */

    SIM_TRACE("[sim] 4 set up the rig\n");
    /* 4. the rig. */
    if (R->ws) { eita_ws_free(R->ws); R->ws = NULL; }
    memset(&R->ts, 0, sizeof R->ts);
    memset(R->journal, 0, sizeof R->journal);
    R->ws = eita_ws_new();
    if (!R->ws) return SIM_E_MEMORY;

    R->ts.epoch = 1;
    R->ts.addr_mask = R->ts.slot_mask = R->ts.tstore_mask = TAB - 1u;
    R->ts.created_mask = R->ts.orig_mask = TAB - 1u;
    R->ts.accessed_addrs = R->aaddrs;
    R->ts.accessed_slots = R->aslots;
    R->ts.tstorage = R->tstore;
    R->ts.created = R->created;
    R->ts.originals = R->origs;

    st = wit_host_init(&R->H, &R->b, &R->ts, R->ws, R->journal, JOURNAL_CAP,
                       R->logs, LOG_CAP, R->log_blob, LOG_BLOB);
    if (st != WIT_OK) { out->wit_status = st; return SIM_E_REFUSED; }

    for (uint32_t i = 0; i < SIM_FRAMES; i++) {
        R->frames[i].stack = R->fstack[i];
        R->frames[i].memory = R->fmem[i];
        R->frames[i].memory_cap = FRAME_MEM;
        R->frames[i].jumpdests = R->fjd[i];
        R->frames[i].jumpdests_cap = FRAME_CODE;
    }
    st = wit_host_frames(&R->H, R->frames, SIM_FRAMES, R->balances, MAX_ACCTS);
    if (st != WIT_OK) { out->wit_status = st; return SIM_E_MEMORY; }

    R->top.stack = R->tstack;
    R->top.memory = R->tmem;
    R->top.memory_cap = FRAME_MEM;
    R->top.jumpdests = R->tjd;
    R->top.jumpdests_cap = FRAME_CODE;

    SIM_TRACE("[sim] 5 bind the top frame and run\n");
    /* 5. the top frame: the recipient's code, run with the transaction's
     *    calldata. The code comes from the bundle and the jumpdest map is
     *    DERIVED from it here — never taken from a producer, which could
     *    otherwise make an invalid jump look valid. */
    st = wit_host_set_code(&R->H, &R->top, &tx.to);
    if (st != WIT_OK) { out->wit_status = st; return SIM_E_NO_ACCOUNT; }

    EvmState *s = &R->top.st;
    u256_t from;
    addr_from_bytes(&from, sender);

    s->stack = R->tstack;
    s->memory = R->tmem;
    s->memory_cap = FRAME_MEM;
    s->jumpdests = R->tjd;
    s->gas_left = tx.gas_limit;
    s->address = tx.to;
    s->caller = from;
    s->origin = from;
    s->callvalue = tx.value;
    s->calldata = tx.data;
    s->calldata_size = tx.data_len;
    s->chainid.limb[0] = tx.chain_id;
    s->gasprice = tx.max_fee;

    wit_host_bind_frame(&R->H, s);
    SIM_TRACE("[sim] 5b eita_run, code %u bytes, gas %u\n",
              (unsigned)s->code_size, (unsigned)tx.gas_limit);
    eita_run(s);
    SIM_TRACE("[sim] 5c eita_run returned\n");

    SIM_TRACE("[sim] 6 read the outcome\n");
    /* 6. what may be said about it. A refusal is NOT a revert: a revert is an
     *    outcome the chain would also produce, a refusal means we do not know
     *    what the transaction does — and the screen must not confuse them. */
    WitStatus outcome = wit_host_outcome(&R->H);
    out->wit_status = outcome;
    out->n_sload = R->H.n_sload;
    out->n_sstore = R->H.n_sstore;
    out->n_logs = R->H.n_logs;
    out->n_calls = R->H.n_calls;
    out->max_depth = R->H.max_depth;
    out->gas_used = (tx.gas_limit > s->gas_left) ? tx.gas_limit - s->gas_left : 0;

    if (outcome == WIT_E_REVERT) {
        out->reverted = 1;
    } else if (outcome != WIT_OK) {
        return SIM_E_REFUSED;
    }

    out->ret_len = (uint32_t)s->returndata_size;
    if (s->returndata && s->returndata_size) {
        uint32_t n = out->ret_len > 32u ? 32u : out->ret_len;
        memcpy(out->ret, s->returndata, n);
    }
    return SIM_OK;
}
