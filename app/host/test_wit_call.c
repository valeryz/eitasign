/* test_wit_call.c — the CALL family in wit_host.c, against a scripted engine.
 *
 * ## Why a stub interpreter and not the real one
 *
 * `cb_call` is frame MANAGEMENT: the gas plan, the per-kind context, the value
 * transfer, the journal slice a reverting child gives back. None of that is
 * about what the child's bytecode computes, and all of it is invisible from
 * outside — a test that ran real bytecode would check a success flag and a gas
 * number, which is exactly the shape of test that passed while `wit_mpt.c`
 * accepted forgeries (docs/trusted-surface.md §3).
 *
 * So `eita_run` here is a SCRIPT: a C function that does to the child frame
 * what a contract would (SSTORE through the real callback, emit a log, revert,
 * run out of gas, make a nested call) and nothing else. The host sees a real
 * `EvmState`, the real `storage_host.c` effect path, the real `TxState`
 * journal and the real emitted gas formulas; only the bytecode is replaced.
 * Every assertion below is on state the host owns.
 *
 * The call sequence mirrors `OpInstrs.callFamilyCore` exactly — sync
 * pc/gas_left/sp, fill CallParams, invoke `cb->call`, then read success /
 * output / gas_used back out — so a change to the gadget's contract shows up
 * here.
 *
 * ## The one shortcut
 *
 * The bundles are structurally valid (`wit_open` runs on each) but carry NO
 * Merkle proofs: `verified` is set by hand. wit_verify and wit_mpt are what
 * test_witness.c tests, with mutation coverage; repeating a trie builder here
 * would test them twice and the host not at all.
 *
 * Build: make -C app/host test-call
 */
#include "wit_host.h"
#include "wit_create.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* the low 160 bits, as wit_host.c's addr_norm does */
static void addr_norm_t(const u256_t *in, u256_t *out) {
    out->limb[0] = in->limb[0];
    out->limb[1] = in->limb[1];
    out->limb[2] = in->limb[2] & 0xFFFFFFFFu;
    out->limb[3] = 0;
}


void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);
void eita_set_fork(uint64_t ord);

/* The emitted gas formulas trap here rather than wrapping. A signing device
 * refuses; a test must not pretend it did not happen. */
void eita_spec_overflow(const char *where) {
    fprintf(stderr, "FAIL: emitted gas formula overflowed in %s\n", where);
    abort();
}

/* The five SSTORE gas schedules are EMITTED ASSEMBLY inside c/handlers.S
 * (Evm.CL.ARM64.SstoreGas), and handlers.S also defines `eita_run` — which
 * this test replaces. So they are stubbed here exactly the way
 * c/rv32/unlowered.c stubs them for the target: a LOUD refusal rather than an
 * absent symbol, so the build links and anything that actually reaches an
 * SSTORE stops instead of computing a gas number nothing owns. The scripted
 * writes below go through `eita_sh_set_storage`, the production journaling
 * primitive, which is the part a revert test is about. */
#define SSTORE_GAS_STUB(name)                                                  \
    void name(uint64_t *out, uint64_t refund, const u256_t *orig,              \
              const u256_t *cur, const u256_t *nv, uint64_t cold);             \
    void name(uint64_t *out, uint64_t refund, const u256_t *orig,              \
              const u256_t *cur, const u256_t *nv, uint64_t cold) {            \
        (void)out; (void)refund; (void)orig; (void)cur; (void)nv; (void)cold;  \
        fprintf(stderr, "FAIL: " #name " is emitted assembly, not linked "     \
                        "here — this test must not reach a real SSTORE\n");    \
        abort();                                                               \
    }
SSTORE_GAS_STUB(eita_sstore_gas_legacy)
SSTORE_GAS_STUB(eita_sstore_gas_eip1283)
SSTORE_GAS_STUB(eita_sstore_gas_eip2200)
SSTORE_GAS_STUB(eita_sstore_gas_berlin)
SSTORE_GAS_STUB(eita_sstore_gas_london)

static int g_fail = 0;
static const char *g_group = "";

#define CHECK(cond, fmt, ...)                                                  \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("  FAIL %-22s " fmt "\n", g_group, ##__VA_ARGS__);          \
            g_fail++;                                                          \
        }                                                                      \
    } while (0)

#define EQ64(got, want, what)                                                  \
    CHECK((uint64_t)(got) == (uint64_t)(want), "%s: got %llu, want %llu", what, \
          (unsigned long long)(got), (unsigned long long)(want))

/* ===================================================================== *
 * A witness bundle, built by hand
 *
 * One header, N accounts in ascending address order, their slots, their code.
 * Addresses live in limb[0] so the canonical order is the obvious one.
 * ===================================================================== */

#define BUF_CAP   (256u * 1024u)
#define MAX_ACCTS 8u
#define MAX_SLOTS 16u

typedef struct {
    uint64_t addr;          /* the account's address, low limb */
    uint64_t nonce;
    uint64_t balance;       /* low limb only; enough for a transfer test */
    const uint8_t *code;
    uint32_t code_len;
    int      absent;        /* WIT_ACCT_EMPTY: proved excluded from the trie */
} AcctSpec;

typedef struct {
    uint64_t addr;          /* which account */
    uint64_t key;
    uint64_t value;
} SlotSpec;

typedef struct {
    _Alignas(8) uint8_t buf[BUF_CAP];
    size_t len;
    WitBundle b;
} Bundle;

static uint32_t bump(size_t *cur, uint32_t n) {   /* 8-aligned bump */
    *cur = (*cur + 7u) & ~(size_t)7u;
    uint32_t off = (uint32_t)*cur;
    *cur += n;
    return off;
}

static WitStatus build_bundle(Bundle *B, uint64_t fork,
                              const AcctSpec *accts, uint32_t n_accts,
                              const SlotSpec *slots, uint32_t n_slots) {
    static const u256_t KECCAK_EMPTY = {{
        0x7bfad8045d85a470ULL, 0xe500b653ca82273bULL,
        0x927e7db2dcc703c0ULL, 0xc5d2460186f7233cULL }};
    memset(B, 0, sizeof *B);
    size_t cur = 0;

    uint32_t off_h       = bump(&cur, sizeof(WitHeaderBlock));
    uint32_t off_accts   = bump(&cur, (uint32_t)(sizeof(WitAccount) * (n_accts ? n_accts : 1)));
    uint32_t off_slots   = bump(&cur, (uint32_t)(sizeof(WitSlot) * (n_slots ? n_slots : 1)));
    uint32_t off_codes   = bump(&cur, (uint32_t)(sizeof(WitCode) * (n_accts ? n_accts : 1)));
    uint32_t off_headers = bump(&cur, (uint32_t)sizeof(WitBlockHeader));
    uint32_t off_blob    = bump(&cur, 0);

    WitHeaderBlock *h   = (WitHeaderBlock *)(B->buf + off_h);
    WitAccount     *a   = (WitAccount *)    (B->buf + off_accts);
    WitSlot        *s   = (WitSlot *)       (B->buf + off_slots);
    WitCode        *c   = (WitCode *)       (B->buf + off_codes);
    WitBlockHeader *hdr = (WitBlockHeader *)(B->buf + off_headers);

    /* the blob: one byte of header RLP (never parsed — `verified` is set by
     * hand), then each account's code with its 31 bytes of padding */
    uint32_t blob = 0;
    hdr->rlp_off = blob; hdr->rlp_len = 1; blob += 8;
    hdr->number = 100; hdr->timestamp = 1700000000;
    hdr->block_hash.limb[0] = 0xb10cu;

    uint32_t n_codes = 0;
    for (uint32_t i = 0; i < n_accts; i++) {
        memset(&a[i], 0, sizeof a[i]);
        a[i].address.limb[0] = accts[i].addr;
        a[i].balance.limb[0] = accts[i].balance;
        a[i].nonce           = accts[i].nonce;
        a[i].flags           = accts[i].absent ? WIT_ACCT_EMPTY : WIT_ACCT_EXISTS;
        a[i].code_index      = WIT_NONE;
        a[i].code_hash       = KECCAK_EMPTY;
        if (accts[i].code_len) {
            uint8_t digest[32];
            eita_keccak256(accts[i].code, accts[i].code_len, digest);
            for (int k = 0; k < 4; k++) {
                uint64_t w = 0;
                const uint8_t *p = digest + (3 - k) * 8;
                for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
                a[i].code_hash.limb[k] = w;
            }
            c[n_codes].blob_off = blob;
            c[n_codes].len      = accts[i].code_len;
            c[n_codes].pad_len  = WIT_CODE_PAD + 1u;
            memcpy(B->buf + off_blob + blob, accts[i].code, accts[i].code_len);
            memset(B->buf + off_blob + blob + accts[i].code_len, 0, WIT_CODE_PAD + 1u);
            blob += accts[i].code_len + WIT_CODE_PAD + 1u;
            blob = (blob + 7u) & ~7u;
            a[i].code_index = n_codes++;
        }
        /* this account's run in the slots section (slots must already be
         * grouped by account, ascending by key) */
        a[i].slot_first = n_slots;      /* empty by default */
        a[i].slot_count = 0;
        for (uint32_t j = 0; j < n_slots; j++) {
            if (slots[j].addr != accts[i].addr) continue;
            if (a[i].slot_count == 0) a[i].slot_first = j;
            a[i].slot_count++;
        }
    }
    for (uint32_t j = 0; j < n_slots; j++) {
        memset(&s[j], 0, sizeof s[j]);
        s[j].key.limb[0]   = slots[j].key;
        s[j].value.limb[0] = slots[j].value;
        s[j].account = 0;
        for (uint32_t i = 0; i < n_accts; i++)
            if (accts[i].addr == slots[j].addr) s[j].account = i;
    }

    memset(h, 0, sizeof *h);
    h->magic = WIT_MAGIC;
    h->version = WIT_VERSION;
    h->chain_id = 1;
    h->fork = fork;
    h->n_accounts = n_accts;
    h->n_slots = n_slots;
    h->n_codes = n_codes;
    h->n_headers = 1;
    h->n_proof_nodes = 0;
    h->off_accounts = off_accts;
    h->off_slots = off_slots;
    h->off_codes = off_codes;
    h->off_headers = off_headers;
    h->off_proof_nodes = off_blob;      /* zero entries; must still be aligned */
    h->off_blob = off_blob;
    h->blob_len = blob;
    h->off_tx = 0;
    h->tx_len = 0;
    B->len = (size_t)off_blob + blob;
    h->total_len = (uint32_t)B->len;

    WitStatus st = wit_open(&B->b, B->buf, B->len);
    if (st != WIT_OK) return st;
    B->b.verified = 1;                  /* see the header comment */
    return WIT_OK;
}

/* ===================================================================== *
 * The host, its frames and its tables
 * ===================================================================== */

#define N_FRAMES 3u
#define FRAME_MEM  4096u
#define FRAME_CODE 1024u
#define TAB 1024u

typedef struct {
    WitHost      H;
    TxState      ts;
    ws_world    *ws;
    JournalEntry journal[512];
    LogEntry     logs[32];
    uint8_t      log_blob[4096];
    TsAddrEntry  aaddrs[TAB];
    TsSlotEntry  aslots[TAB];
    TsKvEntry    tstore[TAB];
    TsAddrEntry  created[TAB];
    TsKvEntry    origs[TAB];
    WitFrame     frames[N_FRAMES];
    u256_t       fstack[N_FRAMES][1024];
    uint8_t      fmem[N_FRAMES][FRAME_MEM];
    uint8_t      fjd[N_FRAMES][FRAME_CODE];
    u256_t       balances[MAX_ACCTS];
    WitFrame     top;
    u256_t       tstack[1024];
    uint8_t      tmem[FRAME_MEM];
    uint8_t      tjd[FRAME_CODE];
} Rig;

static Rig *g_rig;

static void rig_init(Rig *R, Bundle *B) {
    memset(R, 0, sizeof *R);
    R->ws = eita_ws_new();

    R->ts.epoch = 1;
    R->ts.addr_mask = R->ts.slot_mask = R->ts.tstore_mask = TAB - 1u;
    R->ts.created_mask = R->ts.orig_mask = TAB - 1u;
    R->ts.accessed_addrs = R->aaddrs;
    R->ts.accessed_slots = R->aslots;
    R->ts.tstorage = R->tstore;
    R->ts.created = R->created;
    R->ts.originals = R->origs;

    WitStatus st = wit_host_init(&R->H, &B->b, &R->ts, R->ws,
                                 R->journal, 512, R->logs, 32,
                                 R->log_blob, sizeof R->log_blob);
    if (st != WIT_OK) { printf("FAIL wit_host_init: %s\n", wit_status_str(st)); exit(1); }

    for (uint32_t i = 0; i < N_FRAMES; i++) {
        R->frames[i].stack = R->fstack[i];
        R->frames[i].memory = R->fmem[i];
        R->frames[i].memory_cap = FRAME_MEM;
        R->frames[i].jumpdests = R->fjd[i];
        R->frames[i].jumpdests_cap = FRAME_CODE;
    }
    st = wit_host_frames(&R->H, R->frames, N_FRAMES, R->balances, MAX_ACCTS);
    if (st != WIT_OK) { printf("FAIL wit_host_frames: %s\n", wit_status_str(st)); exit(1); }

    R->top.stack = R->tstack;
    R->top.memory = R->tmem;
    R->top.memory_cap = FRAME_MEM;
    R->top.jumpdests = R->tjd;
    R->top.jumpdests_cap = FRAME_CODE;
    g_rig = R;
}

static void rig_free(Rig *R) { eita_ws_free(R->ws); R->ws = NULL; }

/* The top-level frame, as a tx runner would set it up. */
static void top_frame(Rig *R, uint64_t self_addr, uint64_t gas) {
    EvmState *st = &R->top.st;
    memset(st, 0, sizeof *st);
    st->stack = R->tstack;
    st->memory = R->tmem;
    st->memory_cap = FRAME_MEM;
    st->gas_left = gas;
    st->address.limb[0] = self_addr;
    st->caller.limb[0] = 0xca11e4;
    st->origin.limb[0] = 0xca11e4;
    st->chainid.limb[0] = 1;
    st->code = NULL; st->code_size = 0;
    st->jumpdests = R->tjd;
    wit_host_bind_frame(&R->H, st);
}

/* ===================================================================== *
 * The scripted engine
 * ===================================================================== */

typedef struct {
    /* what the script saw */
    u256_t   address, caller, callvalue;
    uint8_t  staticp;
    uint64_t code_size;
    const uint8_t *code;
    const uint8_t *jumpdests;
    uint64_t calldata_size;
    uint64_t gas_in;
    uint64_t depth_seen;
} Observed;

static Observed g_obs[8];
static int      g_runs;

/* What the script should do to the frame. */
typedef enum {
    SCRIPT_STOP,        /* consume `burn` gas and halt cleanly */
    SCRIPT_RETURN,      /* …leaving `ret_len` bytes of output at memory[0] */
    SCRIPT_REVERT,      /* SSTORE + LOG, then REVERT with output */
    SCRIPT_OOG,         /* exceptional halt: all gas gone, no output */
    SCRIPT_NEST,        /* issue a sub-call of its own, then halt */
    SCRIPT_SSTORE_OK,   /* SSTORE then halt cleanly (the committing case) */
    SCRIPT_UNCREATE,    /* SSTORE, plant an un-create entry, then REVERT */
} ScriptKind;

static ScriptKind g_script[8];
static uint64_t   g_burn[8];
static uint64_t   g_sstore_key, g_sstore_val;
static uint64_t   g_nest_addr, g_nest_gas;
static int        g_nest_kind;
static struct CallResult g_nest_result[8];

/* The journal type the Lisp host writes for an un-created account; see
 * WIT_J_UNCREATE in wit_host.c. A script plants one to stand in for a reverted
 * CREATE, which is the one case where the native revert pass stops EARLY by
 * design and the host owes a second, ordered replay it does not have. */
#define SCRIPT_J_UNCREATE 10u

static void script_plant_uncreate(TxArena *ar) {
    if (ar->journal_count >= ar->journal_cap) return;
    JournalEntry *j = &ar->journal_data[ar->journal_count++];
    memset(j, 0, sizeof *j);
    j->entry_type = SCRIPT_J_UNCREATE;
}

/* A journaled storage write, with the production primitives: the real SLOAD
 * callback binds `eita_sh_g` to (address, key), faults the proved value in and
 * warms the slot, and `eita_sh_set_storage` then appends the real type-0
 * journal entry and updates the real slot table. Only the gas SCHEDULE (the
 * emitted assembly) is skipped; the script charges a fixed 5000 instead, which
 * is a number the script owns, not a consensus one — the frame it is standing
 * in for is a fiction either way. */
#define SCRIPT_SSTORE_GAS 5000u

static uint64_t g_script_sload_gas;    /* what the script's SLOAD actually cost */

static void script_sstore(EvmState *st, uint64_t key, uint64_t val) {
    u256_t k = {{key, 0, 0, 0}}, v = {{val, 0, 0, 0}}, cur;
    uint64_t g = st->cb->sload(st->cb_ctx, &st->address, &k, &cur);
    g_script_sload_gas = g;
    if (g > st->gas_left) { st->gas_left = 0; return; }     /* refused: drained */
    st->gas_left -= g;
    if (g_rig->H.refusal != WIT_OK) return;
    eita_sh_set_storage(&eita_sh_g, v.limb);
    st->gas_left = st->gas_left > SCRIPT_SSTORE_GAS ? st->gas_left - SCRIPT_SSTORE_GAS : 0;
}

static void script_log(EvmState *st) {
    u256_t topic = {{0xdeadbeefu, 0, 0, 0}};
    st->memory[0] = 0x42;
    st->cb->log_n(st->cb_ctx, &st->address, 1, &topic, st->memory, 1);
}

void eita_run(EvmState *st) {
    int n = g_runs < 8 ? g_runs : 7;
    Observed *o = &g_obs[n];
    o->address = st->address;
    o->caller = st->caller;
    o->callvalue = st->callvalue;
    o->staticp = st->staticp;
    o->code = st->code;
    o->code_size = st->code_size;
    o->jumpdests = st->jumpdests;
    o->calldata_size = st->calldata_size;
    o->gas_in = st->gas_left;
    o->depth_seen = g_rig->H.depth;
    ScriptKind k = g_script[n];
    uint64_t burn = g_burn[n];
    g_runs++;

    st->halted = 1;
    switch (k) {
    case SCRIPT_STOP:
        st->gas_left = st->gas_left > burn ? st->gas_left - burn : 0;
        break;
    case SCRIPT_RETURN:
        st->gas_left = st->gas_left > burn ? st->gas_left - burn : 0;
        st->memory_size = 32;
        memset(st->memory, 0xa5, 32);
        st->output = st->memory;
        st->output_size = 32;
        break;
    case SCRIPT_SSTORE_OK:
        script_sstore(st, g_sstore_key, g_sstore_val);
        break;
    case SCRIPT_REVERT:
        script_sstore(st, g_sstore_key, g_sstore_val);
        st->memory_size = 64;
        script_log(st);
        st->gas_left = st->gas_left > burn ? st->gas_left - burn : 0;
        st->output = st->memory;
        st->output_size = 4;
        st->reverted = 1;
        break;
    case SCRIPT_UNCREATE:
        /* As SCRIPT_REVERT, plus an un-create entry ABOVE the SSTORE — which
         * is where a reverted CREATE would put it. The native revert pass
         * stops at it, so the SSTORE below is left for a replay the host does
         * not have, and frame_revert must refuse rather than under-restore. */
        script_sstore(st, g_sstore_key, g_sstore_val);
        script_plant_uncreate((TxArena *)st->cb_ctx);
        st->gas_left = st->gas_left > burn ? st->gas_left - burn : 0;
        st->reverted = 1;
        break;
    case SCRIPT_OOG:
        /* what _eita_oog does: gas to zero, halted and reverted, no output */
        st->gas_left = 0;
        st->reverted = 1;
        break;
    case SCRIPT_NEST: {
        struct CallParams p;
        memset(&p, 0, sizeof p);
        p.kind = g_nest_kind;
        p.addr.limb[0] = g_nest_addr;
        p.gas = g_nest_gas;
        p.input = st->memory;
        p.input_len = 0;
        memset(&g_nest_result[n], 0, sizeof g_nest_result[n]);
        st->cb->call(st->cb_ctx, &p, &g_nest_result[n]);
        uint64_t used = g_nest_result[n].gas_used;
        st->gas_left = st->gas_left > used ? st->gas_left - used : 0;
        break;
    }
    }
}

/* The gadget's own sequence, so the test exercises the same contract. */
static void do_call(Rig *R, int kind, uint64_t to, uint64_t value, uint64_t gas_req,
                    struct CallResult *r) {
    EvmState *st = R->H.state;
    struct CallParams p;
    memset(&p, 0, sizeof p);
    p.kind = kind;
    p.staticp = (kind == 3) ? 1 : 0;        /* callFamilyCore's constant flag */
    p.addr.limb[0] = to;
    p.value.limb[0] = value;
    p.input = st->memory;
    p.input_len = 0;
    p.gas = gas_req;
    memset(r, 0, sizeof *r);
    st->cb->call(st->cb_ctx, &p, r);
    /* the gadget: returndata, then `subs x22, x22, gas_used ; b.lo _eita_oog` */
    st->returndata = r->output;
    st->returndata_size = r->output_len;
}

static uint64_t sload_now(Rig *R, uint64_t addr, uint64_t key) {
    u256_t a = {{addr, 0, 0, 0}}, k = {{key, 0, 0, 0}}, out;
    memset(&out, 0, sizeof out);
    R->H.cb.sload(&R->H, &a, &k, &out);
    return out.limb[0];
}

/* ===================================================================== *
 * The accounts every group shares
 * ===================================================================== */

/* PUSH1 0x04, JUMP, STOP, JUMPDEST, STOP — and a PUSH1 whose immediate is
 * 0x5b, which a naive byte scan would call a valid JUMPDEST. */
static const uint8_t CODE_B[] = { 0x60, 0x05, 0x56, 0x00, 0x60, 0x5b, 0x5b, 0x00 };
static const uint8_t CODE_C[] = { 0x00 };
/* an EIP-7702 delegation designator: ef 01 00 ‖ 20 address bytes */
static const uint8_t CODE_DELEG[23] = { 0xef, 0x01, 0x00, 0x11, 0x22 };

enum { A_SELF = 0xaa, A_B = 0xbb, A_C = 0xcc, A_DEAD = 0xdd, A_DELEG = 0xde, A_EOA = 0xef };

static const AcctSpec ACCTS[] = {
    { A_SELF,  1, 1000,     NULL,       0,                 0 },
    { A_B,     1, 500,      CODE_B,     sizeof CODE_B,     0 },
    { A_C,     1, 0,        CODE_C,     sizeof CODE_C,     0 },
    { A_DEAD,  0, 0,        NULL,       0,                 1 },  /* proved absent */
    { A_DELEG, 1, 7,        CODE_DELEG, sizeof CODE_DELEG, 0 },
    { A_EOA,   3, 42,       NULL,       0,                 0 },  /* exists, no code */
};
static const SlotSpec SLOTS[] = {
    { A_B, 0x11, 0x1111 },
    { A_B, 0x22, 0x2222 },
};

static void fresh(Rig *R, Bundle *B, uint64_t gas) {
    WitStatus st = build_bundle(B, 10 /* Berlin */, ACCTS,
                                (uint32_t)(sizeof ACCTS / sizeof ACCTS[0]),
                                SLOTS, (uint32_t)(sizeof SLOTS / sizeof SLOTS[0]));
    if (st != WIT_OK) { printf("FAIL build_bundle: %s\n", wit_status_str(st)); exit(1); }
    rig_init(R, B);
    g_runs = 0;
    memset(g_obs, 0, sizeof g_obs);
    for (int i = 0; i < 8; i++) { g_script[i] = SCRIPT_STOP; g_burn[i] = 0; }
    top_frame(R, A_SELF, gas);
}

/* ===================================================================== *
 * Groups
 * ===================================================================== */

/* 1. The gas plan, term by term, for a plain value-free CALL. */
static void t_gas_plain(void) {
    g_group = "gas/plain";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    g_script[0] = SCRIPT_STOP; g_burn[0] = 7;

    struct CallResult r;
    uint64_t avail = R.H.state->gas_left;
    do_call(&R, 0, A_B, 0, 1000000, &r);

    uint64_t extra = eita_spec_call_extra_gas(1, 0, 0, 10);        /* cold, no value */
    uint64_t fwd = eita_spec_retain_63_64(avail - extra, 10);
    EQ64(extra, 2600u, "extra (cold access)");
    EQ64(g_obs[0].gas_in, fwd, "forwarded gas");
    EQ64(r.gas_used, extra + 7u, "gas_used = extra + consumed");
    EQ64(r.success, 1u, "success");
    EQ64(R.H.refusal, WIT_OK, "no refusal");
    EQ64(R.H.max_depth, 1u, "depth reached");

    /* the second call to the same address is warm */
    g_script[1] = SCRIPT_STOP; g_burn[1] = 3;
    avail = R.H.state->gas_left;
    do_call(&R, 0, A_B, 0, 1000000, &r);
    uint64_t warm = eita_spec_call_extra_gas(0, 0, 0, 10);
    EQ64(warm, 100u, "extra (warm access)");
    EQ64(r.gas_used, warm + 3u, "gas_used warm");
    rig_free(&R);
}

/* 2. The 63/64 cap, and the requested amount winning when it is smaller. */
static void t_gas_cap(void) {
    g_group = "gas/63-64";
    static Rig R; static Bundle B;
    fresh(&R, &B, 100000);
    uint64_t avail = R.H.state->gas_left;
    struct CallResult r;
    do_call(&R, 0, A_B, 0, UINT64_MAX, &r);          /* "all of it", saturated */
    uint64_t extra = eita_spec_call_extra_gas(1, 0, 0, 10);
    uint64_t cap = eita_spec_retain_63_64(avail - extra, 10);
    EQ64(g_obs[0].gas_in, cap, "cap applies when the request is larger");
    CHECK(cap < avail - extra, "the cap really retains 1/64");

    g_script[1] = SCRIPT_STOP;
    do_call(&R, 0, A_B, 0, 500, &r);
    EQ64(g_obs[1].gas_in, 500u, "the request wins when it is smaller");
    rig_free(&R);
}

/* 3. Value: the surcharge, the stipend's freeness, the transfer, the
 *    new-account fee. */
static void t_value(void) {
    g_group = "gas/value";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    g_script[0] = SCRIPT_STOP; g_burn[0] = 50;

    struct CallResult r;
    uint64_t avail = R.H.state->gas_left;
    do_call(&R, 0, A_B, 10, 1000000, &r);

    uint64_t extra = eita_spec_call_extra_gas(1, 1, 0, 10);
    uint64_t stip = eita_spec_call_stipend_gas(1);
    uint64_t fwd = eita_spec_retain_63_64(avail - extra, 10);
    EQ64(extra, 2600u + 9000u, "extra (cold + value)");
    EQ64(stip, 2300u, "stipend");
    EQ64(g_obs[0].gas_in, fwd + stip, "the child gets forward + stipend");
    /* the child used 50 of the stipend, so the caller is charged
     * extra + forward - (forward + stipend - 50) = extra - stipend + 50 */
    EQ64(r.gas_used, extra - stip + 50u, "the stipend is free to the callee");

    /* the ether moved, and BALANCE sees it */
    u256_t self = {{A_SELF, 0, 0, 0}}, to = {{A_B, 0, 0, 0}}, out;
    R.H.cb.balance(&R.H, &self, &out);
    EQ64(out.limb[0], 1000u - 10u, "sender balance after transfer");
    R.H.cb.balance(&R.H, &to, &out);
    EQ64(out.limb[0], 500u + 10u, "recipient balance after transfer");
    EQ64(g_obs[0].callvalue.limb[0], 10u, "the child sees the callvalue");

    /* a value CALL to a dead account pays the new-account fee */
    g_script[1] = SCRIPT_STOP;
    do_call(&R, 0, A_DEAD, 1, 1000000, &r);
    uint64_t extra2 = eita_spec_call_extra_gas(1, 1, 1, 10);
    EQ64(extra2, 2600u + 9000u + 25000u, "extra (cold + value + new account)");
    EQ64(r.gas_used, extra2 - stip, "a child that uses nothing hands the stipend back");

    /* …and an EXISTING but empty account is dead too: A_EOA has a nonce, so
     * it is not, and no new-account fee is due */
    g_script[2] = SCRIPT_STOP;
    do_call(&R, 0, A_EOA, 1, 1000000, &r);
    EQ64(r.gas_used, eita_spec_call_extra_gas(1, 1, 0, 10) - stip,
         "no new-account fee for an account with a nonce");
    EQ64(R.H.refusal, WIT_OK, "no refusal");
    rig_free(&R);
}

/* 4. CALLCODE, DELEGATECALL and STATICCALL never pay the value surcharge the
 *    way CALL does, and only CALL moves ether. */
static void t_value_by_kind(void) {
    g_group = "gas/value-by-kind";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    struct CallResult r;

    /* CALLCODE with value: pays the 9000 and gets the stipend, but moves
     * nothing (Call.start's transfer is `kind = .call` only) */
    do_call(&R, 1, A_B, 10, 1000000, &r);
    EQ64(r.gas_used, eita_spec_call_extra_gas(1, 1, 0, 10) - 2300u, "CALLCODE pays the surcharge");
    u256_t self = {{A_SELF, 0, 0, 0}}, out;
    R.H.cb.balance(&R.H, &self, &out);
    EQ64(out.limb[0], 1000u, "CALLCODE moves no ether");
    EQ64(g_obs[0].callvalue.limb[0], 10u, "CALLCODE sets the callvalue");

    /* DELEGATECALL: no value word at all, so no surcharge and no stipend */
    do_call(&R, 2, A_B, 0, 1000000, &r);
    EQ64(r.gas_used, eita_spec_call_extra_gas(0, 0, 0, 10), "DELEGATECALL: access only");

    /* STATICCALL likewise */
    do_call(&R, 3, A_B, 0, 1000000, &r);
    EQ64(r.gas_used, eita_spec_call_extra_gas(0, 0, 0, 10), "STATICCALL: access only");
    EQ64(R.H.refusal, WIT_OK, "no refusal");
    rig_free(&R);
}

/* 5. The per-kind frame context. */
static void t_kind_context(void) {
    g_group = "kind/context";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    /* give the top frame a caller and callvalue DELEGATECALL can inherit */
    R.H.state->caller.limb[0] = 0x9999;
    R.H.state->callvalue.limb[0] = 77;
    struct CallResult r;

    do_call(&R, 0, A_B, 5, 1000000, &r);
    EQ64(g_obs[0].address.limb[0], A_B,    "CALL: address is the callee");
    EQ64(g_obs[0].caller.limb[0],  A_SELF, "CALL: caller is the parent");
    EQ64(g_obs[0].callvalue.limb[0], 5u,   "CALL: callvalue is the value");
    EQ64(g_obs[0].staticp, 0u,             "CALL: not static");
    CHECK(g_obs[0].code == B.b.blob + B.b.codes[B.b.accounts[1].code_index].blob_off,
          "CALL: code is the callee's, in place in the bundle");

    do_call(&R, 1, A_B, 5, 1000000, &r);
    EQ64(g_obs[1].address.limb[0], A_SELF, "CALLCODE: address stays the parent's");
    EQ64(g_obs[1].caller.limb[0],  A_SELF, "CALLCODE: caller is the parent");
    EQ64(g_obs[1].callvalue.limb[0], 5u,   "CALLCODE: callvalue is the value");
    EQ64(g_obs[1].code_size, sizeof CODE_B, "CALLCODE: runs the callee's code");

    do_call(&R, 2, A_B, 0, 1000000, &r);
    EQ64(g_obs[2].address.limb[0], A_SELF, "DELEGATECALL: address stays the parent's");
    EQ64(g_obs[2].caller.limb[0],  0x9999, "DELEGATECALL: caller is inherited");
    EQ64(g_obs[2].callvalue.limb[0], 77u,  "DELEGATECALL: callvalue is inherited");
    EQ64(g_obs[2].code_size, sizeof CODE_B, "DELEGATECALL: runs the callee's code");

    do_call(&R, 3, A_B, 0, 1000000, &r);
    EQ64(g_obs[3].address.limb[0], A_B,    "STATICCALL: address is the callee");
    EQ64(g_obs[3].callvalue.limb[0], 0u,   "STATICCALL: no callvalue");
    EQ64(g_obs[3].staticp, 1u,             "STATICCALL: static");
    EQ64(R.H.refusal, WIT_OK, "no refusal");
    rig_free(&R);
}

/* 6. The static flag is INHERITED, not just set by STATICCALL. */
static void t_static_inherit(void) {
    g_group = "kind/static-inherit";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    R.H.state->staticp = 1;
    struct CallResult r;
    do_call(&R, 0, A_B, 0, 1000000, &r);
    EQ64(g_obs[0].staticp, 1u, "a CALL from a static frame stays static");

    /* …and through a nesting level. The first call consumed script slot 0, so
     * the next frame to run is slot 1 and its child is slot 2. */
    g_script[1] = SCRIPT_NEST; g_nest_kind = 0; g_nest_addr = A_C; g_nest_gas = 100000;
    g_script[2] = SCRIPT_STOP;
    do_call(&R, 0, A_B, 0, 1000000, &r);
    EQ64(g_runs, 3, "three frames ran in all");
    EQ64(g_obs[2].staticp, 1u, "static survives two frames");
    rig_free(&R);
}

/* 7. The valid-JUMPDEST map: derived here, never witnessed, and the PUSH
 *    immediate is not a destination. */
static void t_jumpdests(void) {
    g_group = "frame/jumpdests";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    struct CallResult r;
    do_call(&R, 0, A_B, 0, 1000000, &r);
    const uint8_t *jd = g_obs[0].jumpdests;
    CHECK(jd != NULL, "the frame has a jumpdest map");
    if (jd) {
        /* CODE_B = 60 05 56 00 60 5b 5b 00 */
        EQ64(jd[5], 0u, "a 0x5b inside a PUSH1 immediate is NOT a destination");
        EQ64(jd[6], 1u, "the real JUMPDEST is one");
        EQ64(jd[0], 0u, "a PUSH is not a destination");
    }
    /* and wit_host_set_code builds one too */
    u256_t b = {{A_B, 0, 0, 0}};
    WitStatus st = wit_host_set_code(&R.H, &R.top, &b);
    EQ64(st, WIT_OK, "wit_host_set_code");
    CHECK(R.top.st.jumpdests == R.top.jumpdests, "set_code installs the map");
    EQ64(R.top.jumpdests[6], 1u, "set_code's map is right");
    /* code too big for the buffer is a refusal, not an overrun */
    R.top.jumpdests_cap = 2;
    st = wit_host_set_code(&R.H, &R.top, &b);
    EQ64(st, WIT_E_TOO_BIG, "code past the map buffer refuses");
    rig_free(&R);
}

/* 8. A reverting sub-frame gives back storage, logs, balances and gas. */
static void t_revert(void) {
    g_group = "revert";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);

    /* warm the slot and read its witnessed value first */
    EQ64(sload_now(&R, A_B, 0x11), 0x1111u, "witnessed slot value");

    g_script[0] = SCRIPT_REVERT; g_burn[0] = 11;
    g_sstore_key = 0x11; g_sstore_val = 0x9999;

    uint64_t j0 = R.H.ar.journal_count;
    uint64_t l0 = R.H.ar.log_count;
    uint64_t avail = R.H.state->gas_left;

    struct CallResult r;
    do_call(&R, 0, A_B, 10, 1000000, &r);

    EQ64(r.success, 0u, "a reverting child reports failure");
    EQ64(r.output_len, 4u, "a REVERT returns its output");
    CHECK(r.output != NULL, "…and a pointer to it");
    EQ64(R.H.state->returndata_size, 4u, "the caller's returndata is set");

    EQ64(sload_now(&R, A_B, 0x11), 0x1111u, "the SSTORE was rolled back");
    EQ64(R.H.ar.log_count, l0, "the log was discarded");
    EQ64(R.H.ar.journal_count, j0 + 1u,
         "the journal is back to the mark (+1 for the caller's own warm-up)");

    u256_t self = {{A_SELF, 0, 0, 0}}, to = {{A_B, 0, 0, 0}}, out;
    R.H.cb.balance(&R.H, &self, &out);
    EQ64(out.limb[0], 1000u, "the value transfer was rolled back");
    R.H.cb.balance(&R.H, &to, &out);
    EQ64(out.limb[0], 500u, "…on both sides");

    /* Gas: a REVERT keeps its unspent gas, and the caller gets it back. The
     * child started with forward + stipend and spent sload + the script's
     * SSTORE + 11, so
     *   gas_used = extra + forward - (forward + stipend - spent)
     *            = extra - stipend + spent
     * which is `charge + forward - sub.gasLeft` of Call.resume. */
    uint64_t extra = eita_spec_call_extra_gas(1, 1, 0, 10);
    uint64_t stip = eita_spec_call_stipend_gas(1);
    uint64_t fwd = eita_spec_retain_63_64(avail - extra, 10);
    uint64_t spent = g_script_sload_gas + SCRIPT_SSTORE_GAS + 11u;
    EQ64(g_obs[0].gas_in, fwd + stip, "the child's budget");
    EQ64(r.gas_used, extra - stip + spent, "gas_used = extra - stipend + what the child spent");
    EQ64(R.H.refusal, WIT_OK, "a revert is not a refusal");
    EQ64(wit_host_outcome(&R.H), WIT_OK, "…and the outcome says so");
    rig_free(&R);
}

/* 8b. A reverting frame whose slice contains an UN-CREATE entry must REFUSE.
 *
 * The native revert pass stops at a type-10 entry by design: dropping an
 * account's whole storage table means the entries below it have to be replayed
 * afterwards, in order, by the host — and that two-phase replay does not
 * exist, because CREATE refuses. So the SSTORE below the entry is NOT rolled
 * back, and a host that shrugged would display state it failed to restore.
 *
 * This is the one of frame_revert's three guards that can be triggered today;
 * the other two are post-conditions on a revert pass that (since upstream
 * eita-evm#32) always succeeds, and are documented at their site as
 * untriggerable rather than claimed as tested. */
static void t_revert_uncreate_refuses(void) {
    g_group = "revert/uncreate";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    g_script[0] = SCRIPT_UNCREATE;
    g_burn[0] = 20000;
    g_sstore_key = 0x11; g_sstore_val = 0x5a;   /* a slot the bundle carries */

    struct CallResult r;
    do_call(&R, 0 /* CALL */, A_B, 0, 50000, &r);

    EQ64(R.H.refusal, WIT_E_REVERT,
         "an un-create entry in the reverted slice must refuse");
    EQ64(wit_host_outcome(&R.H), WIT_E_REVERT, "…and the outcome says so");
    rig_free(&R);
}

/* 9. A committing sub-frame KEEPS its storage write. */
static void t_commit(void) {
    g_group = "revert/commit";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    g_script[0] = SCRIPT_SSTORE_OK;
    g_sstore_key = 0x22; g_sstore_val = 0x7777;
    struct CallResult r;
    do_call(&R, 0, A_B, 0, 1000000, &r);
    EQ64(r.success, 1u, "success");
    EQ64(sload_now(&R, A_B, 0x22), 0x7777u, "a successful child's SSTORE stands");
    rig_free(&R);
}

/* 10. An exceptional halt in the child: all its gas is gone, no output,
 *     and the state is rolled back just the same. */
static void t_child_oog(void) {
    g_group = "revert/child-oog";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    g_script[0] = SCRIPT_OOG;
    uint64_t avail = R.H.state->gas_left;
    struct CallResult r;
    do_call(&R, 0, A_B, 0, 1000000, &r);
    uint64_t extra = eita_spec_call_extra_gas(1, 0, 0, 10);
    uint64_t fwd = eita_spec_retain_63_64(avail - extra, 10);
    EQ64(r.success, 0u, "failure");
    EQ64(r.output_len, 0u, "an exceptional halt returns nothing");
    EQ64(r.gas_used, extra + fwd, "…and keeps all the forwarded gas");
    EQ64(R.H.refusal, WIT_OK, "a child out of gas is not a refusal");
    rig_free(&R);
}

/* 11. The caller's own out-of-gas: `avail < charge` is Call.start's .halt, an
 *     exceptional halt of the CALLER, so the charge must be unpayable and
 *     nothing may be latched. */
static void t_caller_oog(void) {
    g_group = "gas/caller-oog";
    static Rig R; static Bundle B;
    fresh(&R, &B, 2000);                   /* below the 2600 cold access */
    struct CallResult r;
    uint64_t avail = R.H.state->gas_left;
    do_call(&R, 0, A_B, 1000, 1000000, &r);
    EQ64(r.gas_used, avail + 1u, "the charge cannot be paid");
    EQ64(r.success, 0u, "failure");
    EQ64(g_runs, 0, "no child ran");
    EQ64(R.H.refusal, WIT_OK, "the caller running out of gas is not a refusal");
    rig_free(&R);
}

/* 12. The balance fail-fast: EELS pushes 0, charges only the access + value
 *     fee and hands the stipend back. Not a refusal. */
static void t_insufficient(void) {
    g_group = "gas/insufficient";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    struct CallResult r;
    do_call(&R, 0, A_B, 100000, 1000000, &r);   /* A_SELF has 1000 wei */
    uint64_t extra = eita_spec_call_extra_gas(1, 1, 0, 10);
    EQ64(r.success, 0u, "failure");
    EQ64(r.gas_used, extra - 2300u, "charged the fee, stipend returned");
    EQ64(g_runs, 0, "no child ran");
    u256_t self = {{A_SELF, 0, 0, 0}}, out;
    R.H.cb.balance(&R.H, &self, &out);
    EQ64(out.limb[0], 1000u, "nothing moved");
    EQ64(R.H.refusal, WIT_OK, "a failed call is not a refusal");
    rig_free(&R);
}

/* 13. The depth bound REFUSES, and the refusal propagates out of every frame. */
static void t_depth(void) {
    g_group = "depth";
    static Rig R; static Bundle B;
    fresh(&R, &B, 10000000);
    /* each frame calls the next; N_FRAMES = 3, so the 4th is the one too far */
    g_script[0] = SCRIPT_NEST;
    g_script[1] = SCRIPT_NEST;
    g_script[2] = SCRIPT_NEST;
    g_script[3] = SCRIPT_STOP;
    g_nest_kind = 0; g_nest_addr = A_B; g_nest_gas = 10000000;

    struct CallResult r;
    uint64_t avail = R.H.state->gas_left;
    do_call(&R, 0, A_B, 0, 10000000, &r);

    EQ64(g_runs, 3, "exactly N_FRAMES frames ran");
    EQ64(R.H.max_depth, N_FRAMES, "the pool was filled and no further");
    EQ64(R.H.refusal, WIT_E_DEPTH, "the depth bound REFUSES");
    EQ64(wit_host_outcome(&R.H), WIT_E_DEPTH, "…and the outcome says why");
    /* the refusal must not read as a failed call: the outermost result charges
     * more gas than the caller has, which is the gadget's out-of-gas path */
    EQ64(r.gas_used, avail + 1u, "the refusal is unpayable at the top");
    EQ64(r.success, 0u, "and reports no success");
    EQ64(R.H.depth, 0u, "the depth counter unwound");
    rig_free(&R);
}

/* 14. A nested call that stays inside the bound works, and the gas composes. */
static void t_nested_ok(void) {
    g_group = "depth/nested";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    g_script[0] = SCRIPT_NEST;
    g_script[1] = SCRIPT_STOP; g_burn[1] = 13;
    g_nest_kind = 0; g_nest_addr = A_C; g_nest_gas = 100000;

    struct CallResult r;
    do_call(&R, 0, A_B, 0, 1000000, &r);
    EQ64(g_runs, 2, "two frames ran");
    EQ64(g_obs[1].address.limb[0], A_C, "the inner frame is the inner callee");
    EQ64(g_obs[1].depth_seen, 2u, "at depth 2");
    EQ64(r.success, 1u, "success");
    /* the inner call cost extra_cold + 13, charged to the middle frame, and
     * the outer charge is the outer extra plus whatever the middle spent */
    uint64_t inner = eita_spec_call_extra_gas(1, 0, 0, 10) + 13u;
    EQ64(g_nest_result[0].gas_used, inner, "the inner charge");
    EQ64(r.gas_used, eita_spec_call_extra_gas(1, 0, 0, 10) + inner, "the outer charge");
    EQ64(R.H.refusal, WIT_OK, "no refusal");
    rig_free(&R);
}

/* 15. The refusals: a precompile, a delegation designator, an account the
 *     bundle does not carry, and a CallResult that is CLEAN on each. */
static void t_refusals(void) {
    g_group = "refuse/precompile";
    static Rig R; static Bundle B;
    struct CallResult r;

    fresh(&R, &B, 1000000);
    uint64_t avail = R.H.state->gas_left;
    do_call(&R, 0, 0x01, 0, 100000, &r);
    EQ64(R.H.refusal, WIT_E_PRECOMPILE, "a call to 0x01 refuses");
    EQ64(r.gas_used, avail + 1u, "unpayable");
    EQ64(r.output_len, 0u, "clean result");
    CHECK(r.output == NULL, "no output pointer");
    rig_free(&R);

    g_group = "refuse/precompile-0x100";
    fresh(&R, &B, 1000000);
    do_call(&R, 0, 0x100, 0, 100000, &r);
    EQ64(R.H.refusal, WIT_E_PRECOMPILE, "a call to 0x100 refuses");
    rig_free(&R);

    g_group = "refuse/delegation";
    fresh(&R, &B, 1000000);
    do_call(&R, 0, A_DELEG, 0, 100000, &r);
    EQ64(R.H.refusal, WIT_E_DELEGATION, "an EIP-7702 designator refuses");
    EQ64(g_runs, 0, "the designator bytes were NOT executed");
    rig_free(&R);

    g_group = "refuse/no-account";
    fresh(&R, &B, 1000000);
    do_call(&R, 0, 0x7777, 0, 100000, &r);
    EQ64(R.H.refusal, WIT_E_NO_ACCOUNT, "an uncarried callee refuses");
    rig_free(&R);

    g_group = "refuse/no-frames";
    fresh(&R, &B, 1000000);
    R.H.frames = NULL; R.H.n_frames = 0;
    do_call(&R, 0, A_B, 0, 100000, &r);
    EQ64(R.H.refusal, WIT_E_NO_FRAMES, "no pool, no sub-call");
    rig_free(&R);

    g_group = "refuse/create";
    fresh(&R, &B, 1000000);
    avail = R.H.state->gas_left;
    struct CallParams p;
    memset(&p, 0, sizeof p);
    p.kind = 4;                              /* CREATE */
    memset(&r, 0, sizeof r);
    R.H.cb.create(&R.H, &p, &r);
    EQ64(R.H.refusal, WIT_E_NO_CREATE, "CREATE still refuses");
    EQ64(r.gas_used, avail + 1u, "…unpayably");
    CHECK(r.output == NULL, "…with a clean result");

    /* …but it now RECORDS what it would have created, which is what lets a
     * deployment be described rather than only declined. The address must be
     * the derivation's, computed from the frame's own address and the proved
     * nonce — not anything the caller supplied. */
    EQ64(R.H.n_creates, 1u, "the creation is counted");
    EQ64((uint64_t)R.H.deployment.kind, 4u, "…as a CREATE");
    CHECK(R.H.deployment.constructor_evaluated == 0,
          "constructor_evaluated must stay 0: nothing ran the initcode");
    {
        u256_t self, want;
        addr_norm_t(&R.H.state->address, &self);
        wit_create_address(&self, R.H.deployment.nonce, &want);
        CHECK(R.H.deployment.address.limb[0] == want.limb[0] &&
              R.H.deployment.address.limb[1] == want.limb[1] &&
              R.H.deployment.address.limb[2] == want.limb[2] &&
              R.H.deployment.address.limb[3] == 0,
              "the recorded address is keccak(rlp([frame address, nonce]))");
        CHECK(R.H.deployment.address.limb[0] | R.H.deployment.address.limb[1] |
              R.H.deployment.address.limb[2],
              "…and is not zero, which a silently-skipped derivation would give");
    }

    /* CREATE2 records the salt-derived address instead, from the same frame */
    memset(&p, 0, sizeof p);
    p.kind = 5;
    p.salt.limb[0] = 0xcafebabeULL;
    memset(&r, 0, sizeof r);
    R.H.refusal = WIT_OK;                    /* test-only: re-arm the latch */
    R.H.cb.create(&R.H, &p, &r);
    EQ64((uint64_t)R.H.deployment.kind, 5u, "CREATE2 recorded as CREATE2");
    {
        u256_t self, want;
        addr_norm_t(&R.H.state->address, &self);
        wit_create2_address(&self, &p.salt, NULL, 0, &want);
        CHECK(R.H.deployment.address.limb[0] == want.limb[0] &&
              R.H.deployment.address.limb[1] == want.limb[1],
              "the recorded CREATE2 address is salt-derived");
    }
    rig_free(&R);

    g_group = "refuse/selfdestruct";
    fresh(&R, &B, 1000000);
    u256_t a = {{A_SELF, 0, 0, 0}}, ben = {{A_B, 0, 0, 0}};
    uint64_t g = R.H.cb.selfdestruct(&R.H, &a, &ben);
    EQ64(R.H.refusal, WIT_E_NO_SELFDESTRUCT, "SELFDESTRUCT still refuses");
    EQ64(g, R.H.state->gas_left, "…draining the frame");
    rig_free(&R);
}

/* 16. A witness miss INSIDE a sub-frame must come out of it. */
static void t_miss_in_child(void) {
    g_group = "refuse/miss-in-child";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    /* the child SSTOREs a slot the bundle does not carry */
    g_script[0] = SCRIPT_SSTORE_OK;
    g_sstore_key = 0xdeadu; g_sstore_val = 1;
    struct CallResult r;
    uint64_t avail = R.H.state->gas_left;
    do_call(&R, 0, A_B, 0, 1000000, &r);
    EQ64(R.H.refusal, WIT_E_NO_SLOT, "the miss propagates out of the sub-frame");
    EQ64(wit_host_outcome(&R.H), WIT_E_NO_SLOT, "and out of the outcome");
    EQ64(r.success, 0u, "no success claimed");
    EQ64(r.gas_used, avail + 1u, "unpayable, so the caller unwinds too");
    rig_free(&R);
}

/* 17. A latch set before a call is not cleared by a call that succeeds. */
static void t_latch_sticky(void) {
    g_group = "refuse/sticky";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    u256_t missing = {{0x4242, 0, 0, 0}}, out;
    R.H.cb.balance(&R.H, &missing, &out);          /* latches WIT_E_NO_ACCOUNT */
    EQ64(R.H.refusal, WIT_E_NO_ACCOUNT, "latched");
    struct CallResult r;
    do_call(&R, 0, A_B, 0, 1000000, &r);
    EQ64(R.H.refusal, WIT_E_NO_ACCOUNT, "still the FIRST reason");
    EQ64(g_runs, 0, "and no child ran");
    rig_free(&R);
}

/* 18. The frame pool is reused, and a second tenant does not see the first
 *     one's memory. */
static void t_memory_clean(void) {
    g_group = "frame/memory";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    struct CallResult r;
    g_script[0] = SCRIPT_RETURN; g_burn[0] = 5;      /* writes 32 bytes of 0xa5 */
    do_call(&R, 0, A_B, 0, 1000000, &r);
    EQ64(r.output_len, 32u, "the child returned 32 bytes");
    CHECK(r.output && r.output[0] == 0xa5, "…which the caller can read");

    g_script[1] = SCRIPT_STOP;
    do_call(&R, 0, A_B, 0, 1000000, &r);
    EQ64(R.frames[0].memory[0], 0u, "the next tenant's memory reads as zero");
    EQ64(R.frames[0].memory[31], 0u, "…all of it");
    rig_free(&R);
}

/* 19. A CALL to SELF with value: both journal entries name the same cell, so
 *     the move must net to zero and the rollback must not double-apply. */
static void t_self_call_value(void) {
    g_group = "value/self-call";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000000);
    struct CallResult r;
    do_call(&R, 0, A_SELF, 10, 1000000, &r);
    u256_t self = {{A_SELF, 0, 0, 0}}, out;
    R.H.cb.balance(&R.H, &self, &out);
    EQ64(out.limb[0], 1000u, "a self-transfer nets to zero");
    EQ64(r.success, 1u, "success");
    EQ64(g_obs[0].address.limb[0], A_SELF, "the child is the same account");

    /* and again, reverting */
    g_script[1] = SCRIPT_REVERT; g_burn[1] = 1;
    g_sstore_key = 0x11; g_sstore_val = 0x5;
    do_call(&R, 0, A_SELF, 10, 1000000, &r);
    R.H.cb.balance(&R.H, &self, &out);
    EQ64(out.limb[0], 1000u, "…and still does after a rollback");
    rig_free(&R);
}

/* 20. The pool itself is bounded: WIT_MAX_DEPTH is a ceiling the caller cannot
 *     talk the host past. */
static void t_pool_cap(void) {
    g_group = "depth/pool-cap";
    static Rig R; static Bundle B;
    fresh(&R, &B, 1000);
    WitStatus st = wit_host_frames(&R.H, R.frames, WIT_MAX_DEPTH + 1u,
                                   R.balances, MAX_ACCTS);
    EQ64(st, WIT_E_TOO_BIG, "a pool past WIT_MAX_DEPTH is refused");
    st = wit_host_frames(&R.H, R.frames, 1, R.balances, 0);
    EQ64(st, WIT_E_TOO_BIG, "a balance overlay short of the accounts is refused");
    st = wit_host_frames(&R.H, R.frames, 1, NULL, MAX_ACCTS);
    EQ64(st, WIT_E_NO_FRAMES, "no overlay, no frames");
    rig_free(&R);
}

int main(void) {
    printf("wit_host CALL family\n");
    t_gas_plain();
    t_gas_cap();
    t_value();
    t_value_by_kind();
    t_kind_context();
    t_static_inherit();
    t_jumpdests();
    t_revert();
    t_revert_uncreate_refuses();
    t_commit();
    t_child_oog();
    t_caller_oog();
    t_insufficient();
    t_depth();
    t_nested_ok();
    t_refusals();
    t_miss_in_child();
    t_latch_sticky();
    t_memory_clean();
    t_self_call_value();
    t_pool_cap();
    if (g_fail) { printf("%d FAILURES\n", g_fail); return 1; }
    printf("wit_host: all checks pass\n");
    return 0;
}
