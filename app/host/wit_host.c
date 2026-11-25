/* wit_host.c — the seventeen callbacks, over a witness bundle.
 *
 * wit_host.h is the design. Two mechanics are worth reading before the code:
 *
 * ## Where the live gas is
 *
 * A refusal has to stop the run, and the obvious move — "zero the frame's
 * gas" — does not work: on rv32 `gas_left` lives in a register (s5) for the
 * whole frame and `EvmState.gas_left` is only written back at sync. But the
 * frame gadget that calls a host hook SAVES it first (`OpInstrs.x86SaveState`
 * stores x22 to EvmState+8), so inside a callback `state->gas_left` is
 * current, and a gas-returning callback can charge all of it and leave the
 * frame with nothing. The next charge then trips the engine's out-of-gas path.
 *
 * **That is promptness, not correctness.** The authority is the latch: the
 * void-returning hooks (`block_hash`, `log_n`) cannot influence gas at all,
 * and even a charged frame can reach STOP before the next charge. So
 * `wit_host_outcome` is NOT optional — it is the thing that decides whether we
 * learned what the transaction does.
 *
 * ## learn / fault take no context
 *
 * `eita_sh_learn_fn` and `eita_sh_fault_fn` (storage_host.h) are bare function
 * pointers with no ctx argument, and `eita_sh_g` is a single global: upstream
 * assumes one replay at a time. A signing device evaluates one transaction at
 * a time too, so a file-static host pointer matches the existing contract
 * rather than fighting it.
 */
#include "wit_host.h"

#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

/* The one host, for the hooks that take no context (see the header). */
static WitHost *g_host;

/* ---- helpers ----------------------------------------------------------- */

static void u256_zero(u256_t *v) { v->limb[0] = v->limb[1] = v->limb[2] = v->limb[3] = 0; }

/* 32 big-endian bytes as the engine's four little-endian limbs. */
static void u256_from_be(const uint8_t be[32], u256_t *out) {
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *p = be + (3 - i) * 8;     /* limb 0 is the LAST 8 bytes */
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        out->limb[i] = w;
    }
}

/* The address as the engine passes it and `storage_host.c` reads it: the low
 * 160 bits of a 256-bit word. Normalising here means a bundle address and a
 * frame address compare equal even if the producer left high bits set. */
static void addr_norm(const u256_t *in, u256_t *out) {
    out->limb[0] = in->limb[0];
    out->limb[1] = in->limb[1];
    out->limb[2] = in->limb[2] & 0xFFFFFFFFu;
    out->limb[3] = 0;
}

/* Latch the first refusal. Never clears: the reason reported is the reason the
 * evaluation actually stopped. */
static void latch(WitHost *H, WitStatus s) {
    if (H->refusal == WIT_OK) H->refusal = s;
}

/* A gas charge that leaves the frame with nothing, so the run stops soon.
 * Correctness rests on the latch, not on this number (see the header). */
static uint64_t refuse_gas(WitHost *H, WitStatus s) {
    latch(H, s);
    return H->state ? H->state->gas_left : 0;
}

/* The access gas for a world read (BALANCE, EXTCODE*), from the PROVED formula
 * rather than from constants written here: `eita_spec_call_extra_gas` with no
 * value and no new account is exactly the access term.
 * `eita_ts_access_addr` returns 1 when the address was newly warmed, i.e. it
 * was cold. */
static uint64_t access_gas(WitHost *H, const u256_t *addr) {
    uint64_t cold = eita_ts_access_addr(H->ts, &H->ar, addr) == 1 ? 1u : 0u;
    return eita_spec_call_extra_gas(cold, /*value_nonzero=*/0, /*new_acct=*/0,
                                    H->w->h->fork);
}

/* The account for a frame-supplied address, or a latched refusal. */
static const WitAccount *account_of(WitHost *H, const u256_t *addr, uint32_t *index) {
    u256_t a;
    addr_norm(addr, &a);
    const WitAccount *acct = NULL;
    WitStatus st = wit_find_account(H->w, &a, index, &acct);
    if (st != WIT_OK) { latch(H, st); return NULL; }
    return acct;
}

/* ---- the storage seam: learn and fault -------------------------------- */

/* The account id that keys the slot tables. The witness index is already a
 * dense id, so there is nothing to intern.
 *
 * A miss returns `n_accounts` — one past the end. That id has no table, so the
 * subsequent `eita_ws_get` returns NULL without allocating, `fault` refuses,
 * and nothing ever calls `eita_ws_touch` on it. (A sentinel like UINT64_MAX
 * would be unsafe: `eita_ws_touch` grows the directory to id + 1.) */
static uint64_t wit_sh_learn(const u256_t *addr) {
    WitHost *H = g_host;
    uint32_t index = 0;
    const WitAccount *a = account_of(H, addr, &index);
    if (!a) return H->w->h->n_accounts;
    return index;
}

/* A key absent from the lazy world: supply the proved value, or refuse.
 *
 * A PROVED ZERO is put into the table like any other value, so it stays
 * present and reads hit it (world_slots.h: "a lazy world keeps faulted
 * zeros"). That is what keeps "proved to be zero" distinguishable from "not in
 * the bundle" — the distinction the refusal rule is built on. */
static void wit_sh_fault(const u256_t *addr, const u256_t *key) {
    WitHost *H = g_host;
    (void)addr;                       /* the id is already bound */
    uint64_t id = eita_sh_g.id;
    H->n_faults++;
    if (id >= H->w->h->n_accounts) { latch(H, WIT_E_NO_ACCOUNT); return; }

    const u256_t *val = NULL;
    WitStatus st = wit_find_slot(H->w, (uint32_t)id, key, &val);
    if (st != WIT_OK) { latch(H, st); return; }

    eita_ws_put(H->ws, id, key->limb[0], key->limb[1], key->limb[2], key->limb[3],
                val->limb[0], val->limb[1], val->limb[2], val->limb[3]);
}

static void wit_sh_hook(uint64_t op, const u256_t *addr, const u256_t *key,
                        const u256_t *val, const u256_t *cur) {
    (void)op; (void)addr; (void)key; (void)val; (void)cur;   /* no observers here */
}

/* ---- the vtable ------------------------------------------------------- */

static uint64_t cb_sload(void *ctx, const u256_t *addr, const u256_t *slot, u256_t *out) {
    WitHost *H = (WitHost *)ctx;
    H->n_sload++;
    if (H->refusal != WIT_OK) return refuse_gas(H, H->refusal);
    uint64_t g = eita_cb_sload(ctx, addr, slot, out);
    if (H->refusal != WIT_OK) { u256_zero(out); return refuse_gas(H, H->refusal); }
    return g;
}

static uint64_t cb_sstore(void *ctx, const u256_t *addr, const u256_t *slot, const u256_t *val) {
    WitHost *H = (WitHost *)ctx;
    H->n_sstore++;
    if (H->refusal != WIT_OK) return refuse_gas(H, H->refusal);
    uint64_t g = eita_cb_sstore(ctx, addr, slot, val);
    if (H->refusal != WIT_OK) return refuse_gas(H, H->refusal);
    return g;
}

/* Transient storage is per-tx and entirely local: nothing to witness. */
static uint64_t cb_tload(void *ctx, const u256_t *slot, u256_t *out) {
    WitHost *H = (WitHost *)ctx;
    eita_ts_tload(H->ts, &H->state->address, slot, out);
    return 100u;                      /* EIP-1153 TLOAD */
}

static uint64_t cb_tstore(void *ctx, const u256_t *slot, const u256_t *val) {
    WitHost *H = (WitHost *)ctx;
    eita_ts_tstore(H->ts, &H->ar, &H->state->address, slot, val);
    return 100u;                      /* EIP-1153 TSTORE */
}

static uint64_t cb_balance(void *ctx, const u256_t *addr, u256_t *out) {
    WitHost *H = (WitHost *)ctx;
    u256_t a; addr_norm(addr, &a);
    const WitAccount *acct = account_of(H, addr, NULL);
    if (!acct) { u256_zero(out); return refuse_gas(H, H->refusal); }
    *out = acct->balance;
    return access_gas(H, &a);
}

static uint64_t cb_ext_code_size(void *ctx, const u256_t *addr, uint64_t *out) {
    WitHost *H = (WitHost *)ctx;
    u256_t a; addr_norm(addr, &a);
    uint32_t index = 0;
    const WitAccount *acct = account_of(H, addr, &index);
    if (!acct) { *out = 0; return refuse_gas(H, H->refusal); }
    const uint8_t *code; uint64_t len;
    WitStatus st = wit_find_code(H->w, index, &code, &len);
    if (st != WIT_OK) { *out = 0; return refuse_gas(H, st); }
    *out = len;
    return access_gas(H, &a);
}

static uint64_t cb_ext_code_hash(void *ctx, const u256_t *addr, u256_t *out) {
    WitHost *H = (WitHost *)ctx;
    u256_t a; addr_norm(addr, &a);
    const WitAccount *acct = account_of(H, addr, NULL);
    if (!acct) { u256_zero(out); return refuse_gas(H, H->refusal); }
    /* EXTCODEHASH of a non-existent account is zero, of an existing one its
     * codeHash. The bundle distinguishes the two with WIT_ACCT_EMPTY, proved
     * absent — which is why "not carried" cannot be read as "absent". */
    if (acct->flags & WIT_ACCT_EMPTY) u256_zero(out);
    else *out = acct->code_hash;
    return access_gas(H, &a);
}

static uint64_t cb_ext_code_copy(void *ctx, const u256_t *addr, uint8_t *dst,
                                 uint64_t src_off, uint64_t len) {
    WitHost *H = (WitHost *)ctx;
    u256_t a; addr_norm(addr, &a);
    uint32_t index = 0;
    const WitAccount *acct = account_of(H, addr, &index);
    if (!acct) { memset(dst, 0, (size_t)len); return refuse_gas(H, H->refusal); }
    const uint8_t *code; uint64_t clen;
    WitStatus st = wit_find_code(H->w, index, &code, &clen);
    if (st != WIT_OK) { memset(dst, 0, (size_t)len); return refuse_gas(H, st); }
    /* EXTCODECOPY zero-pads past the end of the code — EVM semantics, not a
     * witness question. */
    for (uint64_t i = 0; i < len; i++) {
        uint64_t j = src_off + i;
        dst[i] = (j < clen && j >= src_off) ? code[j] : 0;
    }
    return access_gas(H, &a);
}

/* Void: no gas to return, so a miss can only latch. See the header on why
 * `wit_host_outcome` is therefore mandatory. */
static void cb_block_hash(void *ctx, const u256_t *blk, u256_t *out) {
    WitHost *H = (WitHost *)ctx;
    u256_zero(out);
    if (blk->limb[1] | blk->limb[2] | blk->limb[3]) { latch(H, WIT_E_NO_BLOCKHASH); return; }
    WitStatus st = wit_find_block_hash(H->w, blk->limb[0], out);
    if (st != WIT_OK) { u256_zero(out); latch(H, st); }
}

/* The logs are the effect renderer's material — an ERC-20 `Transfer` is a log,
 * not a storage diff the user can read. Captured into the arena's log region,
 * which the engine already allocates per transaction. */
static void cb_log_n(void *ctx, const u256_t *self_addr, uint8_t n_topics,
                     const u256_t *topics, const uint8_t *data, uint64_t len) {
    WitHost *H = (WitHost *)ctx;
    TxArena *ar = &H->ar;
    if (ar->log_count >= ar->log_cap) { latch(H, WIT_E_TOO_BIG); return; }

    uint8_t *blob_base = (uint8_t *)ar->log_data + sizeof(LogEntry) * ar->log_cap;
    uint8_t *cur = ar->log_blob_ptr;
    if (!cur) cur = blob_base;
    if ((uint64_t)(cur - blob_base) + len > ar->log_blob_cap) { latch(H, WIT_E_TOO_BIG); return; }

    LogEntry *e = &ar->log_data[ar->log_count];
    memset(e, 0, sizeof *e);
    e->self_addr = *self_addr;
    e->n_topics = n_topics > 4 ? 4 : n_topics;
    for (uint8_t i = 0; i < e->n_topics; i++) e->topics[i] = topics[i];
    if (len) memcpy(cur, data, (size_t)len);
    e->data_ptr = (uint64_t)(uintptr_t)cur;
    e->data_len = len;
    ar->log_blob_ptr = cur + len;
    ar->log_count++;
    H->n_logs++;
}

static void cb_keccak256(const uint8_t *data, uint64_t len, u256_t *out) {
    uint8_t h[32];
    eita_keccak256(data, (size_t)len, h);
    u256_from_be(h, out);
}

/* Sub-calls, creation and selfdestruct recurse into the interpreter and need
 * their own frame management (depth, the 63/64 rule, value transfer, a
 * reverting frame's journal slice). Not implemented yet, and REFUSED rather
 * than approximated: a transaction whose effect depends on a sub-call we did
 * not run is a transaction we cannot describe. A top-level token transfer —
 * the first case this device needs — makes none. */
static int cb_call(void *ctx, struct CallParams *p, struct CallResult *r) {
    WitHost *H = (WitHost *)ctx;
    (void)p; (void)r;
    latch(H, WIT_E_UNSUPPORTED);
    return -1;
}
static int cb_create(void *ctx, struct CallParams *p, struct CallResult *r) {
    WitHost *H = (WitHost *)ctx;
    (void)p; (void)r;
    latch(H, WIT_E_UNSUPPORTED);
    return -1;
}
static uint64_t cb_selfdestruct(void *ctx, const u256_t *self, const u256_t *beneficiary) {
    WitHost *H = (WitHost *)ctx;
    (void)self; (void)beneficiary;
    return refuse_gas(H, WIT_E_UNSUPPORTED);
}

/* ---- setup ------------------------------------------------------------- */

WitStatus wit_host_init(WitHost *H, const WitBundle *w, TxState *ts, ws_world *ws,
                        JournalEntry *journal, uint64_t journal_cap,
                        LogEntry *logs, uint64_t log_cap,
                        uint8_t *log_blob, uint64_t log_blob_cap) {
    if (!w->verified) return WIT_E_UNVERIFIED;
    if (w->h->fork < WIT_FORK_MIN_BERLIN) return WIT_E_FORK;
    (void)log_blob;        /* the blob must follow `logs`; tx_arena_reset derives it */

    memset(H, 0, sizeof *H);
    H->w = w;
    H->ts = ts;
    H->ws = ws;
    H->refusal = WIT_OK;

    H->ar.journal_data = journal;
    H->ar.journal_cap  = journal_cap;
    H->ar.log_data     = logs;
    H->ar.log_cap      = log_cap;
    H->ar.log_blob_cap = log_blob_cap;
    H->ar.tx_state     = ts;
    tx_arena_reset(&H->ar);

    H->cb.sload         = cb_sload;
    H->cb.sstore        = cb_sstore;
    H->cb.tload         = cb_tload;
    H->cb.tstore        = cb_tstore;
    H->cb.balance       = cb_balance;
    H->cb.ext_code_size = cb_ext_code_size;
    H->cb.ext_code_hash = cb_ext_code_hash;
    H->cb.ext_code_copy = cb_ext_code_copy;
    H->cb.block_hash    = cb_block_hash;
    H->cb.log_n         = cb_log_n;
    H->cb.keccak256     = cb_keccak256;
    H->cb.call          = cb_call;
    H->cb.create        = cb_create;
    H->cb.selfdestruct  = cb_selfdestruct;
    H->cb.trace_step    = NULL;         /* production: the hot path is a load + cbz */

    /* The storage path's globals. LAZY is what routes an absent key to our
     * fault hook; no observer, no view, no watch filter. */
    g_host = H;
    memset(&eita_sh_g, 0, sizeof eita_sh_g);
    eita_sh_g.ws    = ws;
    eita_sh_g.ts    = ts;
    eita_sh_g.fork  = w->h->fork;
    eita_sh_g.flags = EITA_SH_LAZY;
    eita_sh_g.learn = wit_sh_learn;
    eita_sh_g.fault = wit_sh_fault;
    eita_sh_g.hook  = wit_sh_hook;
    eita_sh_g.keep_zero = 1;            /* a faulted zero stays present */
    return WIT_OK;
}

void wit_host_bind_frame(WitHost *H, EvmState *state) {
    H->state = state;
    state->cb     = &H->cb;
    state->cb_ctx = H;                  /* == &H->ar; see wit_host.h */
}

WitStatus wit_host_set_code(WitHost *H, EvmState *state, const u256_t *addr) {
    uint32_t index = 0;
    const WitAccount *acct = account_of(H, addr, &index);
    if (!acct) return H->refusal;
    const uint8_t *code; uint64_t len;
    WitStatus st = wit_find_code(H->w, index, &code, &len);
    if (st != WIT_OK) { latch(H, st); return st; }
    addr_norm(addr, &state->address);
    state->code = code;                 /* already padded: witness.h */
    state->code_size = len;
    return WIT_OK;
}

WitStatus wit_host_outcome(const WitHost *H) { return H->refusal; }
