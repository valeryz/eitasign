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
#include "wit_create.h"

#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);
/* The engine's own valid-JUMPDEST scan (eita_compute.c): out[pc] = 1 iff
 * code[pc] is JUMPDEST and pc is not inside a PUSH immediate. The ONE copy —
 * writing a second one here would be a second reading of EELS
 * get_valid_jump_destinations, and a jump map that is subtly wrong lets the
 * device run a program Ethereum would not. */
void eita_jumpdest_map(const uint8_t *code, uint64_t len, uint8_t *out);

#ifdef EITA_HOST_TRACE
int printf(const char *fmt, ...);
#define HOST_TRACE(...) printf(__VA_ARGS__)
#else
#define HOST_TRACE(...) ((void)0)
#endif

/* The one host, for the hooks that take no context (see the header). */
static WitHost *g_host;

/* ---- helpers ----------------------------------------------------------- */

static void u256_zero(u256_t *v) { v->limb[0] = v->limb[1] = v->limb[2] = v->limb[3] = 0; }

static int u256_is_zero(const u256_t *v) {
    return (v->limb[0] | v->limb[1] | v->limb[2] | v->limb[3]) == 0;
}

/* a < b, unsigned, most significant limb first. */
static int u256_lt(const u256_t *a, const u256_t *b) {
    for (int i = 3; i >= 0; i--)
        if (a->limb[i] != b->limb[i]) return a->limb[i] < b->limb[i];
    return 0;
}

/* a -= b. The caller must have checked b <= a (the EVM's own balance test). */
static void u256_sub_into(u256_t *a, const u256_t *b) {
    uint64_t borrow = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t x = a->limb[i], y = b->limb[i];
        uint64_t d = x - y;
        uint64_t nb = (x < y);
        uint64_t e = d - borrow;
        nb |= (d < borrow);
        a->limb[i] = e;
        borrow = nb;
    }
}

/* a += b; returns 1 on wrap past 2^256. */
static int u256_add_into(u256_t *a, const u256_t *b) {
    uint64_t carry = 0;
    for (int i = 0; i < 4; i++) {
        uint64_t x = a->limb[i], y = b->limb[i];
        uint64_t s = x + y;
        uint64_t c = (s < x);
        uint64_t t = s + carry;
        c |= (t < s);
        a->limb[i] = t;
        carry = c;
    }
    return carry != 0;
}

/* Nat subtraction, truncated at zero — the same `eita_c_sub` the emitted gas
 * formulas use (c/generated/host.c), so a charge can never wrap. */
static uint64_t sat_sub(uint64_t a, uint64_t b) { return a > b ? a - b : 0; }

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

/* ---- balances: the one piece of world state this host MUTATES ---------- */

/* The live balance of a bundle account. With no overlay installed nothing can
 * have changed it, so the proved value IS the live one. */
static const u256_t *balance_of(const WitHost *H, uint32_t index, const WitAccount *a) {
    return (H->balances && index < H->n_balances) ? &H->balances[index] : &a->balance;
}

/* EELS `is_account_dead` (`Evm.Frontier.Vm.Call.isDead`): absent from the
 * trie, or present with nonce, balance and code all zero. The balance read is
 * the LIVE one, because `Call.newAcct` tests `env.state` — the world as it is
 * at the call, not as the bundle was proved. */
static int is_dead(const WitHost *H, uint32_t index, const WitAccount *a, uint64_t code_len) {
    if (a->flags & WIT_ACCT_EMPTY) return 1;    /* proved EXCLUDED (wit_mpt.c) */
    if (a->nonce) return 0;
    if (!u256_is_zero(balance_of(H, index, a))) return 0;
    return code_len == 0;
}

/* Append an `EITA_J_BALANCE` entry: the journal type whose replay is the
 * host's (tx_state.h's registry, type 2). Bounds-checked rather than
 * abort()ed — `jpush` in tx_state.c dies on overflow, which a signing device
 * must not do when it can refuse instead. */
static WitStatus journal_balance(WitHost *H, const u256_t *addr, const u256_t *old) {
    TxArena *ar = &H->ar;
    if (ar->journal_cap && ar->journal_count >= ar->journal_cap) return WIT_E_TOO_BIG;
    JournalEntry *j = &ar->journal_data[ar->journal_count++];
    j->entry_type = EITA_J_BALANCE;
    j->addr    = *addr;
    u256_zero(&j->key);
    j->old_val = *old;
    return WIT_OK;
}

/* The transaction's own value transfer. A frame does not perform it: the
 * chain moves the money as part of processing the transaction, before the
 * top-level code runs. Written here rather than in wit_sim.c because the
 * balance overlay, the journal and the u256 arithmetic all already live here,
 * and a second copy of any of them is exactly the surface growth this tree is
 * not allowed. */
WitStatus wit_host_transfer(WitHost *H, const u256_t *from, const u256_t *to,
                            const u256_t *value) {
    if (u256_is_zero(value)) return WIT_OK;
    if (!H->balances) return WIT_E_NO_FRAMES;

    u256_t f, t;
    addr_norm(from, &f);
    addr_norm(to, &t);
    uint32_t fi = 0, ti = 0;
    if (!account_of(H, &f, &fi) || !account_of(H, &t, &ti)) return WIT_E_NO_ACCOUNT;
    if (fi >= H->n_balances || ti >= H->n_balances) return WIT_E_NO_ACCOUNT;

    /* Affordability BEFORE anything is journaled, so a refusal leaves the
     * overlay exactly as it was. */
    if (u256_lt(&H->balances[fi], value)) return WIT_E_BALANCE;

    WitStatus st;
    if ((st = journal_balance(H, &f, &H->balances[fi])) != WIT_OK) return st;
    if ((st = journal_balance(H, &t, &H->balances[ti])) != WIT_OK) return st;
    u256_sub_into(&H->balances[fi], value);
    if (u256_add_into(&H->balances[ti], value)) return WIT_E_TOO_BIG;
    return WIT_OK;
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
    /* No pc: the interpreter keeps it in a register and only writes it back
     * on the way out, so state->pc reads 0 for the whole run. */
    HOST_TRACE("[host] sload %u gas %u slot %08x\n",
               (unsigned)H->n_sload,
               (unsigned)(H->state ? H->state->gas_left : 0),
               (unsigned)slot->limb[0]);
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

/* BALANCE and SELFBALANCE (the latter passes EvmState.address) read the live
 * overlay, not the proved field: a CALL that moved value must be visible to
 * the frame that moved it. */
static uint64_t cb_balance(void *ctx, const u256_t *addr, u256_t *out) {
    WitHost *H = (WitHost *)ctx;
    u256_t a; addr_norm(addr, &a);
    uint32_t index = 0;
    const WitAccount *acct = account_of(H, addr, &index);
    if (!acct) { u256_zero(out); return refuse_gas(H, H->refusal); }
    *out = *balance_of(H, index, acct);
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
    uint32_t index = 0;
    const WitAccount *acct = account_of(H, addr, &index);
    if (!acct) { u256_zero(out); return refuse_gas(H, H->refusal); }
    /* EELS: `if account == EMPTY_ACCOUNT: 0 else keccak(code)`, and
     * EMPTY_ACCOUNT covers an account that is in the trie but has nonce,
     * balance and code all zero — not only one proved absent. (This tested
     * `WIT_ACCT_EMPTY` alone until the balance overlay arrived, which made the
     * difference observable: a transfer into an empty account changes its
     * EXTCODEHASH from 0 to keccak("").) The bundle distinguishes absent from
     * not-carried with WIT_ACCT_EMPTY, which is why "not carried" cannot be
     * read as "absent". */
    const uint8_t *code; uint64_t clen;
    WitStatus st = wit_find_code(H->w, index, &code, &clen);
    if (st != WIT_OK) { u256_zero(out); return refuse_gas(H, st); }
    if (is_dead(H, index, acct, clen)) u256_zero(out);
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

    /* A topic count with no topics, or a length with no data, cannot be a
     * log -- and dereferencing either would fault inside a confirmation.
     *
     * This is not defensive programming for its own sake: on rv32 the emitted
     * code hands this callback the WRONG REGISTERS, because the backend
     * consumes the x86-64 instruction selection where every argument is one
     * 64-bit slot, while rv32's ilp32 ABI gives a pointer one register and a
     * uint64_t an aligned pair. log_n is one of only three callbacks that mix
     * the two (with keccak256 and ext_code_copy); the other twelve take
     * pointers only and so have the same layout on both. qemu/cbprobe.c
     * demonstrates it against the host as oracle. Until the lowering is
     * fixed, this turns a null dereference into a refusal -- which is a
     * screen that says the device cannot evaluate the transaction, and not a
     * device that dies while someone is looking at it. */
    if ((n_topics && !topics) || (len && !data)) {
        /* The event happened; its contents did not arrive. Counted and
         * flagged, not recorded and not refused.
         *
         * Refusing would be the wrong trade. A LOG changes no account and no
         * storage slot -- it is an observation, not a state transition -- so
         * every number a confirmation screen shows is exactly as true with an
         * unreadable event as without one. Refusing the whole transaction
         * would hide a correct balance diff behind a defect in a part of the
         * engine that cannot affect it.
         *
         * What must not happen is the device implying it read something it
         * did not, so `logs_unread` is reported alongside the count and the
         * screen says the contents were not read. */
        H->n_logs++;
        H->logs_unread++;
        return;
    }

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

/* ---- the CALL family --------------------------------------------------- *
 *
 * `OpInstrs.callFamilyCore` has already popped the arguments, charged the
 * memory expansion for both ranges, synced pc/gas_left/sp into `EvmState` and
 * filled `CallParams`. After we return it copies `CallResult.output` into
 * `returndata` and into the caller's memory, pushes `success & 0xff`, and
 * charges `CallResult.gas_used` with `subs x22, x22, x0 ; b.lo _eita_oog`.
 *
 * Everything between those two points is `Evm.Frontier.Vm.Call.start` /
 * `.childMsg` / `.resume`, and each step below names the piece it is.
 *
 * NOTE the gadget never looks at our int return value. A refusal therefore has
 * to be written into `CallResult`, which is also why `CallResult` must be
 * cleared on every path: the gadget zeroes only `CallParams.salt`, so a
 * callback that returns without writing it hands the gadget an uninitialised
 * output pointer. */

enum { WIT_K_CALL = 0, WIT_K_CALLCODE = 1, WIT_K_DELEGATECALL = 2, WIT_K_STATICCALL = 3 };

/* A charge the caller cannot pay, so the gadget's `b.lo _eita_oog` fires. See
 * witness.h on why `gas_left + 1` rather than a sentinel; the UINT64_MAX case
 * cannot be made to borrow, and there `gas_left` itself drains the frame. */
static uint64_t unpayable(const WitHost *H) {
    uint64_t g = H->state ? H->state->gas_left : 0;
    return g == UINT64_MAX ? g : g + 1u;
}

static int call_refuse(WitHost *H, struct CallResult *r, WitStatus s) {
    latch(H, s);
    memset(r, 0, sizeof *r);
    r->gas_used = unpayable(H);
    return -1;
}

/* The precompile addresses of every fork this host accepts: 0x01..0x11 and
 * Osaka's 0x100 (`Evm.Frontier.Vm.Call.precompiles`). A precompile runs native
 * code the device does not carry, so calling one is a refusal.
 *
 * The whole union is refused rather than the running fork's own table: on
 * Berlin, 0x0a..0x11 are not precompiles and this over-refuses them — which
 * costs nothing, because no contract lives at those addresses, and the
 * alternative error (treating a real address as a precompile, or a precompile
 * as a real address) would run the wrong program. */
static int is_precompile_addr(const u256_t *a) {
    if (a->limb[1] | a->limb[2] | a->limb[3]) return 0;
    uint64_t lo = a->limb[0];
    return (lo >= 1u && lo <= 0x11u) || lo == 0x100u;
}

/* What a frame must put back if it reverts. The journal slice is the
 * authority; the log region is ours, and nothing journals it. */
typedef struct {
    uint64_t journal;
    uint64_t log_count;
    uint8_t *log_blob_ptr;
} WitMark;

static void mark(const WitHost *H, WitMark *m) {
    m->journal      = H->ar.journal_count;
    m->log_count    = H->ar.log_count;
    m->log_blob_ptr = H->ar.log_blob_ptr;
}

/* Restore everything a reverting frame touched, back to `m`.
 *
 * The one revert path: `eita_sh_revert_storage` replays the host-owned SSTORE
 * entries natively, this replays the host-owned balance entries over the SAME
 * slice (two reverse passes over disjoint entry types compose to one, because
 * each entry holds an absolute old value for its own key), and
 * `eita_ts_revert` then does the native types and rewinds `journal_count`
 * last — the order tx_state.h's "Journaling and revert" requires. Type 3
 * (selfdestruct) cannot appear: cb_selfdestruct refuses. */
/* The journal type the Lisp host writes for an un-created account. It has no
 * constant in tx_state.h's registry (which stops at 8) because only the Lisp
 * replay produces it; storage_host.h documents it as "type 10". */
#define WIT_J_UNCREATE 10u

static void frame_revert(WitHost *H, const WitMark *m) {
    /* Count what the native pass ought to restore, so its own report can be
     * checked rather than believed. */
    uint64_t expect = 0, uncreate = 0;
    for (uint64_t n = H->ar.journal_count; n > m->journal; n--) {
        uint8_t ty = H->ar.journal_data[n - 1].entry_type;
        if (ty == WIT_J_UNCREATE) { uncreate++; break; }   /* the pass stops here too */
        if (ty == EITA_J_SSTORE) expect++;
    }

    const uint64_t restored = eita_sh_revert_storage(&H->ar, m->journal);

    /* An un-create entry in the slice means the native pass stopped early BY
     * DESIGN: dropping an account's whole table requires the entries below it
     * to be replayed afterwards, in order, by the host — and that two-phase
     * replay is not written, because CREATE refuses. If CREATE ever lands
     * without it, this must be a refusal and not a quiet under-restore. */
    if (uncreate) latch(H, WIT_E_REVERT);

    /* Two independent checks that the slice really was rolled back.
     *
     * The POSTCONDITION — no type-0 entry survived un-retyped — is the
     * stronger one, because it inspects the journal rather than trusting the
     * pass's accounting. The returned COUNT is the second, and they are
     * checked separately so that a disagreement between them is also caught.
     *
     * Upstream eita-evm#32 (merged 2026-11-25) is what makes these pass: the
     * native pass used to key each entry from a 64-entry direct-mapped cache
     * and skip silently on an eviction, leaving the reverted frame's value in
     * the slot table. They stay as defence in depth — the failure they catch
     * is state we failed to roll back, which must never reach a display.
     *
     * HOW WELL TESTED, precisely. `revert/uncreate` proves the REFUSAL: with
     * both the un-create guard and the post-condition scan removed, that test
     * fails. Neither alone is killed by a mutation, because for an un-create
     * slice they are redundant — which is the point of defence in depth, but
     * means neither is individually pinned. The COUNT check is not triggerable
     * at all while the upstream pass is correct: it exists for a regression
     * there, and is listed as untestable rather than claimed as tested. Same
     * judgement as the 32-byte reference length in wit_mpt.c and the 160-bit
     * mask in wit_create.c. */
    for (uint64_t n = H->ar.journal_count; n > m->journal; n--) {
        if (H->ar.journal_data[n - 1].entry_type == EITA_J_SSTORE) {
            latch(H, WIT_E_REVERT);
            break;
        }
    }
    if (!uncreate && restored != expect) latch(H, WIT_E_REVERT);

    for (uint64_t n = H->ar.journal_count; n > m->journal; n--) {
        JournalEntry *j = &H->ar.journal_data[n - 1];
        if (j->entry_type != EITA_J_BALANCE) continue;
        uint32_t index = 0;
        const WitAccount *a = account_of(H, &j->addr, &index);
        if (!a || !H->balances || index >= H->n_balances) { latch(H, WIT_E_REVERT); continue; }
        H->balances[index] = j->old_val;
    }

    eita_ts_revert(H->ts, &H->ar, m->journal);

    /* The logs of a reverted frame never happened. They are the effect
     * renderer's material, so leaving them would describe a transfer that the
     * chain will not make. */
    H->ar.log_count    = m->log_count;
    H->ar.log_blob_ptr = m->log_blob_ptr;
}

/* `Evm.Frontier.Vm.Call.childMsg`: the child's frame. `code` is always the
 * POPPED address's (`codeOf`); the ADDRESS the frame runs as is `target k self
 * to` — the parent's for CALLCODE and DELEGATECALL, which is precisely what
 * makes their storage the parent's, since the storage path keys on
 * EvmState.address. */
static WitStatus frame_setup(WitHost *H, WitFrame *f, const EvmState *parent,
                            const struct CallParams *p, int kind,
                            const u256_t *self, const u256_t *to,
                            uint32_t to_index, uint64_t gas) {
    if (!f->stack || !f->memory || !f->jumpdests) return WIT_E_NO_FRAMES;

    const uint8_t *code; uint64_t code_len;
    WitStatus st = wit_find_code(H->w, to_index, &code, &code_len);
    if (st != WIT_OK) return st;
    if (code_len > f->jumpdests_cap) return WIT_E_TOO_BIG;

    EvmState *c = &f->st;
    memset(c, 0, sizeof *c);

    /* block- and tx-level env: one value per transaction, inherited whole */
    c->origin          = parent->origin;
    c->gasprice        = parent->gasprice;
    c->chainid         = parent->chainid;
    c->coinbase        = parent->coinbase;
    c->timestamp       = parent->timestamp;
    c->block_number    = parent->block_number;
    c->gaslimit        = parent->gaslimit;
    c->basefee         = parent->basefee;
    c->prev_randao     = parent->prev_randao;
    c->blob_hashes     = parent->blob_hashes;
    c->blob_hash_count = parent->blob_hash_count;
    c->blob_base_fee   = parent->blob_base_fee;

    switch (kind) {
    case WIT_K_CALL:                        /* callee's address, storage and code */
        c->address = *to;   c->caller = *self;          c->callvalue = p->value; break;
    case WIT_K_CALLCODE:                    /* callee's CODE, parent's address and storage */
        c->address = *self; c->caller = *self;          c->callvalue = p->value; break;
    case WIT_K_DELEGATECALL:                /* …and the parent's caller and callvalue */
        c->address = *self; c->caller = parent->caller; c->callvalue = parent->callvalue; break;
    default:                                /* STATICCALL: a CALL with no value */
        c->address = *to;   c->caller = *self;          u256_zero(&c->callvalue); break;
    }

    /* EIP-214. A static frame's children stay static, whatever opcode entered
     * them: `isStatic := kind = .staticcall || evm.message.isStatic`. The
     * gadget puts only the opcode's own flag in CallParams.staticp, so the
     * inheritance is ours — without it a STATICCALL's sub-CALL could SSTORE. */
    c->staticp = (uint8_t)((kind == WIT_K_STATICCALL || p->staticp || parent->staticp) ? 1 : 0);

    c->code      = code;                    /* already padded 31 bytes: witness.h */
    c->code_size = code_len;
    eita_jumpdest_map(code, code_len, f->jumpdests);
    c->jumpdests = f->jumpdests;

    c->calldata      = p->input;            /* already state->memory + offset */
    c->calldata_size = p->input_len;

    c->stack       = f->stack;
    c->memory      = f->memory;
    c->memory_cap  = f->memory_cap;
    c->gas_left    = gas;
    /* EVM memory reads as zero wherever nothing wrote it, so a reused frame's
     * memory has to be cleared — but only as far as the last tenant got.
     * wit_host_frames zeroed it once; memory_size covers every write, because
     * the expansion gadget raises it before any store. */
    if (f->memory_dirty) {
        uint64_t n = f->memory_dirty > f->memory_cap ? f->memory_cap : f->memory_dirty;
        memset(f->memory, 0, (size_t)n);
        f->memory_dirty = 0;
    }
    /* output stays NULL/0: an exceptional halt writes neither, which is how
     * "ran out of gas" is told apart from "REVERT with no data" — both set
     * halted and reverted. */
    return WIT_OK;
}

static int cb_call(void *ctx, struct CallParams *p, struct CallResult *r) {
    WitHost  *H      = (WitHost *)ctx;
    EvmState *parent = H->state;
    H->n_calls++;
    memset(r, 0, sizeof *r);
    /* EITA_HOST_TRACE is for diagnosis under the rv32 harness, where a
     * simulation that does not come back cannot be asked why. trace_step
     * would be the natural instrument and is not usable: it takes three
     * uint64_t arguments, and that is exactly the marshalling that is known
     * broken on rv32 (docs/trusted-surface.md). This one takes pointers. */
    HOST_TRACE("[host] call %u kind %d depth %u gas %u\n",
               (unsigned)H->n_calls, (int)p->kind, (unsigned)H->depth,
               (unsigned)p->gas);

    /* A refusal latched in an earlier frame must not be papered over by a
     * sub-call that happens to succeed: the latch is the whole transaction's. */
    if (H->refusal != WIT_OK) return call_refuse(H, r, H->refusal);
    if (!parent) return call_refuse(H, r, WIT_E_NO_FRAMES);

    const int kind = p->kind;
    if (kind < WIT_K_CALL || kind > WIT_K_STATICCALL)
        return call_refuse(H, r, WIT_E_UNSUPPORTED);   /* cb_create's kinds, misrouted */

    /* ---- the callee ---------------------------------------------------- */
    u256_t to; addr_norm(&p->addr, &to);
    if (is_precompile_addr(&to)) return call_refuse(H, r, WIT_E_PRECOMPILE);

    uint32_t to_index = 0;
    const WitAccount *to_acct = account_of(H, &to, &to_index);
    if (!to_acct) return call_refuse(H, r, H->refusal);

    const uint8_t *to_code; uint64_t to_code_len;
    WitStatus st = wit_find_code(H->w, to_index, &to_code, &to_code_len);
    if (st != WIT_OK) return call_refuse(H, r, st);

    /* EIP-7702. A delegation designator (`Evm.Prague.State.parseDelegation`:
     * 23 bytes, ef 01 00 ‖ address) makes the child run the DELEGATE's code
     * and adds `delegatedCost` to the charge. Neither is implemented, and
     * eita_spec_call_extra_gas has no delegated term at all — the proved
     * formula takes it as 0 (docs/trusted-surface.md §1). So this refuses
     * rather than executing the designator's own bytes, which is what running
     * it as ordinary code would do. */
    if (to_code_len == 23 && to_code[0] == 0xefu && to_code[1] == 0x01u && to_code[2] == 0x00u)
        return call_refuse(H, r, WIT_E_DELEGATION);

    /* ---- the gas plan: Call.start, from the PROVED formulas ------------ *
     *
     *   cold          eita_ts_access_addr warms `to` and returns 1 if it was
     *                 cold — the journaled EIP-2929 set, so a revert un-warms
     *   value_nonzero CALL or CALLCODE with a non-zero value (Call.valueFee);
     *                 DELEGATECALL inherits its value and STATICCALL has none,
     *                 so neither ever pays the surcharge
     *   new_acct      a CALL moving value to a dead account (Call.newAcct at
     *                 EIP-161, which Berlin is past)
     *   extra         = callGasPlan.charge   (PROVED: Evm.CL.GasEmitCall)
     *   stipend       = callGasPlan.stipend  (PROVED, and free to the callee)
     *   forward       = min(requested, retain_63_64(avail - extra))
     *                 = Berlin.capForward gasArg (avail - charge)
     *
     * `avail` is state->gas_left, which the gadget synced AFTER charging the
     * memory expansion — exactly `Call.start`'s `evm.gasLeft`. */
    uint64_t fork  = H->w->h->fork;
    uint64_t cold  = eita_ts_access_addr(H->ts, &H->ar, &to) == 1 ? 1u : 0u;
    uint64_t value_nonzero =
        ((kind == WIT_K_CALL || kind == WIT_K_CALLCODE) && !u256_is_zero(&p->value)) ? 1u : 0u;
    uint64_t new_acct =
        (kind == WIT_K_CALL && !u256_is_zero(&p->value) &&
         is_dead(H, to_index, to_acct, to_code_len)) ? 1u : 0u;

    uint64_t extra   = eita_spec_call_extra_gas(cold, value_nonzero, new_acct, fork);
    uint64_t stipend = eita_spec_call_stipend_gas(value_nonzero);
    uint64_t avail   = parent->gas_left;

    /* `if evm.gasLeft < p.charge + p.forward then .halt` — and since the cap
     * is taken over `avail - charge`, that is exactly `avail < charge`. An
     * EXCEPTIONAL HALT OF THE CALLER, not a refusal: the EVM really does run
     * out of gas here, so latch nothing and let the gadget's out-of-gas path
     * consume the frame. */
    if (avail < extra) { r->gas_used = unpayable(H); return 0; }

    uint64_t cap     = eita_spec_retain_63_64(avail - extra, fork);
    uint64_t forward = p->gas < cap ? p->gas : cap;

    /* ---- the caller, and the balance fail-fast ------------------------- */
    u256_t self; addr_norm(&parent->address, &self);
    uint32_t self_index = 0;
    const WitAccount *self_acct = account_of(H, &self, &self_index);
    if (!self_acct) return call_refuse(H, r, H->refusal);

    /* `if vf ∧ balance self < value then .done` — the call FAILS (push 0) and
     * the caller gets `forward + stipend` back, so its net charge is
     * `charge - stipend`. Not a refusal: this is an outcome Ethereum has, and
     * it is tested BEFORE the frame budget so that a call the EVM would have
     * failed anyway does not come back as "this device cannot evaluate it". */
    if (value_nonzero && u256_lt(balance_of(H, self_index, self_acct), &p->value)) {
        r->gas_used = sat_sub(extra, stipend);
        return 0;
    }

    /* ---- the frame budget --------------------------------------------- *
     *
     * Our bound, and a REFUSAL rather than a failure (wit_host.h). The EVM's
     * own 1024-deep fail-fast is deliberately NOT encoded: WIT_MAX_DEPTH is
     * far below it so the branch would be dead, and
     * `Evm.Frontier.Vm.Call.maxDepth` is not one of the emitted quantities —
     * writing 1024 here would be a hand-written consensus number with nothing
     * holding it to the spec. Raising the bound that far needs `maxDepth`
     * emitted first. */
    if (!H->frames || H->n_frames == 0 || !H->balances) return call_refuse(H, r, WIT_E_NO_FRAMES);
    if (H->depth >= H->n_frames || H->depth + 1u > WIT_MAX_DEPTH)
        return call_refuse(H, r, WIT_E_DEPTH);
    if (self_index >= H->n_balances || to_index >= H->n_balances)
        return call_refuse(H, r, WIT_E_NO_FRAMES);

    /* ---- the value transfer, journaled -------------------------------- *
     *
     * The mark is taken HERE: after the warm-up (which survives a reverting
     * child, as EELS keeps the accessed set) and before the transfer (which
     * does not — `Call.resume` resumes from `parent`, whose state is the
     * pre-transfer one). */
    WitMark m;
    mark(H, &m);

    if (kind == WIT_K_CALL && !u256_is_zero(&p->value)) {
        u256_t *sb = &H->balances[self_index];
        u256_t *tb = &H->balances[to_index];
        if ((st = journal_balance(H, &self, sb)) != WIT_OK) return call_refuse(H, r, st);
        if ((st = journal_balance(H, &to,   tb)) != WIT_OK) return call_refuse(H, r, st);
        u256_sub_into(sb, &p->value);               /* b <= a, just checked */
        /* A self-call restores the same cell twice, which is right: the two
         * entries hold the same old value and the net move was zero. */
        if (u256_add_into(tb, &p->value)) {
            /* Unreachable for a state that proves against a real chain — the
             * ether supply is under 2^90 wei — so this is a bundle whose
             * balances are not a world. Latch BEFORE the rollback, so the
             * reason reported is this one and not whatever the rollback finds. */
            latch(H, WIT_E_TOO_BIG);
            frame_revert(H, &m);
            return call_refuse(H, r, WIT_E_TOO_BIG);
        }
    }

    /* ---- run the child ------------------------------------------------- */
    WitFrame *f = &H->frames[H->depth];
    st = frame_setup(H, f, parent, p, kind, &self, &to, to_index, forward + stipend);
    if (st != WIT_OK) { latch(H, st); frame_revert(H, &m); return call_refuse(H, r, st); }

    H->depth++;
    if (H->depth > H->max_depth) H->max_depth = H->depth;
    wit_host_bind_frame(H, &f->st);            /* H->state = the child */
    eita_run(&f->st);
    H->state = parent;                         /* the refusal path reads this */
    H->depth--;
    f->memory_dirty = f->st.memory_size;

    /* A refusal inside the child is the transaction's outcome: the latch is
     * shared by every frame, and a child that unwound through the refusal path
     * looks exactly like one that reverted. */
    if (H->refusal != WIT_OK) { frame_revert(H, &m); return call_refuse(H, r, H->refusal); }

    /* ---- Call.resume --------------------------------------------------- */
    int reverted = f->st.reverted != 0;
    if (reverted) {
        frame_revert(H, &m);
        if (H->refusal != WIT_OK) return call_refuse(H, r, H->refusal);
    }

    uint64_t budget = forward + stipend;        /* both are gas-bounded; no wrap */
    uint64_t left   = f->st.gas_left > budget ? budget : f->st.gas_left;

    r->success    = reverted ? 0 : 1;
    r->output     = f->st.output;               /* into the CHILD's memory, which no
                                                 * frame at this depth can touch before
                                                 * the caller has copied it out */
    r->output_len = f->st.output_size;

    /* The total charged to the caller: `charge + forward - sub.gasLeft`, which
     * is Call.resume's `parent.gasLeft - charge - forward + sub.gasLeft` read
     * as a charge. The stipend is in the child's budget but not in `forward`,
     * so it is never charged; an exceptional halt leaves 0 and the whole
     * `forward` is charged; a child that used less than the stipend hands part
     * of it back, which is what EELS does too. */
    r->gas_used = sat_sub(extra + forward, left);
    return 0;
}

/* CREATE / CREATE2 — still refused, and deliberately.
 *
 * What is missing is not plumbing but five separate things that each have to
 * be exactly right, and a CREATE that derives the WRONG address is far worse
 * than one that refuses: the user would be shown an effect on an account that
 * does not exist.
 *
 *   1. the address — DONE, in wit_create.c, tested against EIP-1014's own
 *      examples and five real mainnet deployments. So a refusal here can name
 *      the contract it would have created, which is what lets a deployment be
 *      DESCRIBED even though it cannot be executed (wit_create.h).
 *   2. the sender's nonce bump, journaled (there is no nonce entry type).
 *   3. the initcode frame: gas is eita_spec_create_gas, the EIP-3860 cap is
 *      eita_spec_create_initcode_oversize, both emitted and ready.
 *   4. the code deposit: eita_spec_code_deposit_gas, plus EIP-3541's 0xEF
 *      rejection and EIP-170's size cap — and nowhere to PUT the deposited
 *      code, since EvmState.code points into the read-only bundle.
 *   5. un-creation on revert: journal type 10 (which eita_sh_revert_storage
 *      already stops at) wipes the account's slot table, and the entries below
 *      it must then be replayed in order, by the host.
 *
 * (1) and (3) are done, (2), (4) and (5) are not. */
static int cb_create(void *ctx, struct CallParams *p, struct CallResult *r) {
    WitHost *H = (WitHost *)ctx;
    H->n_creates++;

    /* Still a refusal — nothing below runs the initcode. But derive the
     * address first and record the deployment, so the refusal can say WHICH
     * contract the transaction would have created instead of only that it
     * creates one. Everything needed is to hand: the deployer is the frame's
     * own address, the salt is in CallParams, the initcode is the frame's
     * memory, and for CREATE the nonce is the proved account's.
     *
     * `H->deployment` is valid exactly when `n_creates > 0`, and its
     * `constructor_evaluated` is 0 — a renderer must not present this as an
     * understood transaction. */
    u256_t deployer;
    addr_norm(H->state ? &H->state->address : &p->addr, &deployer);
    uint64_t nonce = 0;
    if (p->kind == WIT_CREATE) {
        uint32_t index = 0;
        const WitAccount *a = account_of(H, &deployer, &index);
        /* An unknown deployer is its own refusal; keep the earlier latch. */
        if (a) nonce = a->nonce + H->nonce_bumps;
    }
    wit_describe_deployment(&H->deployment, p->kind, &deployer, nonce,
                            &p->salt, &p->value, p->input, p->input_len);
    return call_refuse(H, r, WIT_E_NO_CREATE);
}

/* SELFDESTRUCT — still refused.
 *
 * Needs the beneficiary credit against the mutable balances (which now
 * exists), journal type 3 whose replay is the host's, EIP-6780's
 * created-this-tx gate (eita_ts_created_p, which is there), the wipe of the
 * account's slot table, and the refund (eita_spec_selfdestruct_refund and
 * eita_spec_selfdestruct_cold_gas, both emitted). The missing piece is the
 * wipe and its revert: the account's whole storage has to come back, which is
 * the un-create replay (5) above. */
static uint64_t cb_selfdestruct(void *ctx, const u256_t *self, const u256_t *beneficiary) {
    WitHost *H = (WitHost *)ctx;
    (void)self; (void)beneficiary;
    return refuse_gas(H, WIT_E_NO_SELFDESTRUCT);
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
    /* LOG: installed only where the engine can call it correctly.
     *
     * `logEmit` (lean/Evm/CL/AsmCore.lean) stages SIX arguments into x0-x5,
     * the ARM64 argument registers. rv32 consumes the x86-64 selection, whose
     * `argHome` maps four registers and different ones, so on rv32 those
     * arguments land scrambled: qemu/cbprobe.c measures topics and data
     * arriving NULL and len arriving 0 against a host that gets all three
     * right. Worse than wrong values, a LOG inside a sub-call then hangs the
     * interpreter -- an ERC-20 approve never returns from eita_run.
     *
     * The gadget tests the slot and branches past the call when it is null
     * (`cbzLbl x14 "7f"`). So leaving it null is not a workaround bolted on
     * from outside: it is the engine's own documented path for a host that
     * does not take logs, and it charges exactly the same gas.
     *
     * The cost is that this build cannot report events. That is recorded, not
     * hidden: `logs_unrecorded` says so and the screen repeats it. A LOG
     * changes no account and no storage slot, so every figure a confirmation
     * shows is exactly as true without it -- what would not be true is a
     * device implying it had read events when it had not. */
#ifdef EITA_RV32
    H->cb.log_n         = NULL;
    H->logs_unrecorded  = 1;
#else
    H->cb.log_n         = cb_log_n;
#endif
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

WitStatus wit_host_frames(WitHost *H, WitFrame *frames, uint32_t n_frames,
                          u256_t *balances, uint32_t n_balances) {
    if (!frames || n_frames == 0 || !balances) return WIT_E_NO_FRAMES;
    if (n_frames > WIT_MAX_DEPTH) return WIT_E_TOO_BIG;
    if (n_balances < H->w->h->n_accounts) return WIT_E_TOO_BIG;

    for (uint32_t i = 0; i < n_frames; i++) {
        WitFrame *f = &frames[i];
        if (!f->stack || !f->memory || !f->jumpdests) return WIT_E_NO_FRAMES;
        /* zero once here so frame_setup only has to clear what the last
         * tenant actually wrote */
        memset(f->memory, 0, (size_t)f->memory_cap);
        f->memory_dirty = 0;
    }
    H->frames   = frames;
    H->n_frames = n_frames;

    /* Seed the overlay from the proved balances. Every later read goes through
     * `balance_of`, so the bundle's own field is never read again once this is
     * installed — which is what keeps a mutated balance from being shadowed by
     * the value it had at the anchor. */
    for (uint32_t i = 0; i < H->w->h->n_accounts; i++)
        balances[i] = H->w->accounts[i].balance;
    H->balances   = balances;
    H->n_balances = n_balances;
    return WIT_OK;
}

void wit_host_bind_frame(WitHost *H, EvmState *state) {
    H->state = state;
    state->cb     = &H->cb;
    state->cb_ctx = H;                  /* == &H->ar; see wit_host.h */
}

WitStatus wit_host_set_code(WitHost *H, WitFrame *f, const u256_t *addr) {
    uint32_t index = 0;
    const WitAccount *acct = account_of(H, addr, &index);
    if (!acct) return H->refusal;
    const uint8_t *code; uint64_t len;
    WitStatus st = wit_find_code(H->w, index, &code, &len);
    if (st != WIT_OK) { latch(H, st); return st; }
    if (!f->jumpdests || len > f->jumpdests_cap) { latch(H, WIT_E_TOO_BIG); return WIT_E_TOO_BIG; }

    EvmState *state = &f->st;
    addr_norm(addr, &state->address);
    state->code = code;                 /* already padded: witness.h */
    state->code_size = len;
    /* DERIVED, never witnessed: the map is a function of these bytes, and a
     * producer-supplied one could make an invalid jump look valid. */
    eita_jumpdest_map(code, len, f->jumpdests);
    state->jumpdests = f->jumpdests;
    return WIT_OK;
}

WitStatus wit_host_outcome(const WitHost *H) { return H->refusal; }
