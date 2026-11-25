/* test_witness.c — the structural and refusal semantics, on the host.
 *
 * The security-critical claims in witness.h are mostly NEGATIVE: a malformed
 * bundle is rejected, an unverified bundle cannot be read, a missing slot
 * refuses instead of reading zero. Negative claims need tests more than
 * positive ones do, because nothing else exercises them.
 *
 * Built and run by `make -C app/host test`. Host-only: it needs no engine and
 * no board, and it runs under ASan/UBSan where the bounds arithmetic lives.
 */
#include "witness.h"
#include "test_mpt_support.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

static int failures;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); \
                   printf("\n"); failures++; } } while (0)
#define CHECK_EQ(got, want) do { \
    WitStatus g_ = (got), w_ = (want); \
    if (g_ != w_) { printf("FAIL %s:%d: got %d (%s), want %d (%s)\n", __FILE__, __LINE__, \
                           (int)g_, wit_status_str(g_), (int)w_, wit_status_str(w_)); \
                    failures++; } } while (0)

/* ---- a bundle builder, so the tests can state what they are testing ---- */

#define BUF_CAP 8192
typedef struct {
    _Alignas(8) uint8_t buf[BUF_CAP];
    uint32_t n_acct, n_slot, n_code, n_hdr, n_proof, blob_used;
} Builder;

static WitHeaderBlock *bh(Builder *B)        { return (WitHeaderBlock *)B->buf; }
static WitAccount     *accts(Builder *B)     { return (WitAccount *)(B->buf + bh(B)->off_accounts); }
static WitSlot        *slots(Builder *B)     { return (WitSlot *)(B->buf + bh(B)->off_slots); }
static WitCode        *codes(Builder *B)     { return (WitCode *)(B->buf + bh(B)->off_codes); }
static WitBlockHeader *hdrs(Builder *B)      { return (WitBlockHeader *)(B->buf + bh(B)->off_headers); }
static uint8_t        *blob(Builder *B)      { return B->buf + bh(B)->off_blob; }

/* A fixed layout with room for a handful of each. Keeps the tests about the
 * checks rather than about offset arithmetic. */
static void build_init(Builder *B) {
    memset(B, 0, sizeof *B);
    WitHeaderBlock *h = bh(B);
    h->magic = WIT_MAGIC;
    h->version = WIT_VERSION;
    h->chain_id = 1;
    h->fork = 16;                        /* Cancun */
    uint32_t off = (uint32_t)sizeof(WitHeaderBlock);
    off = (off + 7u) & ~7u;
    h->off_accounts = off; off += 4 * (uint32_t)sizeof(WitAccount);
    h->off_slots = off;    off += 8 * (uint32_t)sizeof(WitSlot);
    h->off_codes = off;    off += 4 * (uint32_t)sizeof(WitCode);
    h->off_headers = off;  off += 4 * (uint32_t)sizeof(WitBlockHeader);
    h->off_proof_nodes = off; off += 8 * (uint32_t)sizeof(WitBlobRef);
    h->off_blob = off;
    h->blob_len = 0;
    h->total_len = off;
}

static uint32_t blob_put(Builder *B, const uint8_t *p, uint32_t n) {
    WitHeaderBlock *h = bh(B);
    uint32_t at = h->blob_len;
    memcpy(blob(B) + at, p, n);
    h->blob_len += n;
    h->total_len = h->off_blob + h->blob_len;
    return at;
}

static void u256_be_set(u256_t *v, const uint8_t be[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *p = be + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        v->limb[i] = w;
    }
}

/* ---- a real block header, so the hash check is a real check ------------ */

static uint32_t rlp_str(uint8_t *out, const uint8_t *p, uint32_t n) {
    if (n == 1 && p[0] <= 0x7f) { out[0] = p[0]; return 1; }
    if (n <= 55) { out[0] = (uint8_t)(0x80 + n); memcpy(out + 1, p, n); return 1 + n; }
    out[0] = 0xb9; out[1] = (uint8_t)(n >> 8); out[2] = (uint8_t)n;
    memcpy(out + 3, p, n);
    return 3 + n;
}

/* 15 fields: parentHash, ommers, beneficiary, stateRoot, txRoot, receiptRoot,
 * bloom(256), difficulty, number, gasLimit, gasUsed, timestamp, extraData,
 * mixHash, nonce(8). */
static uint32_t make_header(uint8_t *out, const uint8_t parent[32], const uint8_t state[32],
                            uint64_t number, uint64_t timestamp) {
    uint8_t body[1024];
    uint32_t n = 0;
    uint8_t z32[32] = {0}, z20[20] = {0}, bloom[256] = {0}, z8[8] = {0};
    n += rlp_str(body + n, parent, 32);
    n += rlp_str(body + n, z32, 32);
    n += rlp_str(body + n, z20, 20);
    n += rlp_str(body + n, state, 32);
    n += rlp_str(body + n, z32, 32);
    n += rlp_str(body + n, z32, 32);
    n += rlp_str(body + n, bloom, 256);
    uint8_t one[1] = {0}; n += rlp_str(body + n, one, 1);          /* difficulty 0 */
    uint8_t nb[8]; uint32_t nl = 0;
    for (int i = 7; i >= 0; i--) { uint8_t c = (uint8_t)(number >> (8 * i)); if (nl || c) nb[nl++] = c; }
    n += rlp_str(body + n, nb, nl ? nl : 0);
    n += rlp_str(body + n, one, 1);                                 /* gasLimit 0 */
    n += rlp_str(body + n, one, 1);                                 /* gasUsed 0 */
    uint8_t tb[8]; uint32_t tl = 0;
    for (int i = 7; i >= 0; i--) { uint8_t c = (uint8_t)(timestamp >> (8 * i)); if (tl || c) tb[tl++] = c; }
    n += rlp_str(body + n, tb, tl ? tl : 0);
    n += rlp_str(body + n, z32, 0);                                 /* extraData empty */
    n += rlp_str(body + n, z32, 32);                                /* mixHash */
    n += rlp_str(body + n, z8, 8);                                  /* nonce */
    /* wrap as a list */
    out[0] = 0xf9; out[1] = (uint8_t)(n >> 8); out[2] = (uint8_t)n;
    memcpy(out + 3, body, n);
    return 3 + n;
}

/* A bundle with one account that has one slot and no code, and one header. */
static void build_minimal(Builder *B, uint8_t state_root_out[32]) {
    build_init(B);
    WitHeaderBlock *h = bh(B);

    uint8_t parent[32], state[32];
    for (int i = 0; i < 32; i++) { parent[i] = (uint8_t)(0x11 * (i + 1)); state[i] = (uint8_t)(i + 1); }
    memcpy(state_root_out, state, 32);

    uint8_t rlp[2048];
    uint32_t rlp_len = make_header(rlp, parent, state, 1000, 1700000000u);
    uint32_t rlp_off = blob_put(B, rlp, rlp_len);

    uint8_t digest[32];
    eita_keccak256(rlp, rlp_len, digest);

    WitBlockHeader *hd = &hdrs(B)[0];
    memset(hd, 0, sizeof *hd);
    u256_be_set(&hd->block_hash, digest);
    u256_be_set(&hd->state_root, state);
    u256_be_set(&hd->parent_hash, parent);
    hd->number = 1000;
    hd->timestamp = 1700000000u;
    hd->rlp_off = rlp_off;
    hd->rlp_len = rlp_len;
    h->n_headers = 1;

    WitAccount *a = &accts(B)[0];
    memset(a, 0, sizeof *a);
    a->address.limb[0] = 0xdeadbeefcafe0001ULL;
    a->balance.limb[0] = 1000000;
    /* keccak256("") — no code */
    a->code_hash.limb[0] = 0x7bfad8045d85a470ULL;
    a->code_hash.limb[1] = 0xe500b653ca82273bULL;
    a->code_hash.limb[2] = 0x927e7db2dcc703c0ULL;
    a->code_hash.limb[3] = 0xc5d2460186f7233cULL;
    a->nonce = 3;
    a->code_index = WIT_NONE;
    a->slot_first = 0;
    a->slot_count = 1;
    a->flags = WIT_ACCT_EXISTS;
    h->n_accounts = 1;

    WitSlot *s = &slots(B)[0];
    memset(s, 0, sizeof *s);
    s->key.limb[0] = 7;
    s->value.limb[0] = 42;
    s->account = 0;
    h->n_slots = 1;
}

/* ---- the tests --------------------------------------------------------- */

static void t_open_accepts_minimal(void) {
    Builder B; uint8_t root[32];
    build_minimal(&B, root);
    WitBundle w;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK(w.verified == 0, "a freshly opened bundle must not be verified");
    uint64_t number = 0; u256_t bhash;
    CHECK_EQ(wit_anchor(&w, &number, &bhash), WIT_OK);
    CHECK(number == 1000, "anchor number %llu", (unsigned long long)number);
}

/* THE rule: nothing can be read out of a bundle whose proofs have not been
 * checked. If this regresses, every other guarantee here is decoration. */
static void t_lookups_refuse_until_verified(void) {
    Builder B; uint8_t root[32];
    build_minimal(&B, root);
    WitBundle w;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);

    u256_t addr = {{0xdeadbeefcafe0001ULL, 0, 0, 0}};
    u256_t key  = {{7, 0, 0, 0}};
    const WitAccount *a; const u256_t *v; const uint8_t *code; uint64_t len; u256_t bhash;
    CHECK_EQ(wit_find_account(&w, &addr, NULL, &a), WIT_E_UNVERIFIED);
    CHECK_EQ(wit_find_slot(&w, 0, &key, &v), WIT_E_UNVERIFIED);
    CHECK_EQ(wit_find_code(&w, 0, &code, &len), WIT_E_UNVERIFIED);
    CHECK_EQ(wit_find_block_hash(&w, 1000, &bhash), WIT_E_UNVERIFIED);

    /* build_minimal carries no proofs, so verification fails — and a failed
     * verification must leave the bundle unreadable, not partly readable */
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
    CHECK(w.verified == 0, "a failed wit_verify must leave the bundle unusable");
    CHECK_EQ(wit_find_account(&w, &addr, NULL, &a), WIT_E_UNVERIFIED);
}

/* Reaching the proof walk means checks 1-3 and 6 all PASSED: the header
 * hashed to its claimed block hash, its RLP fields matched the cache, and the
 * code hashes matched. The checks run in that order, so the status says how
 * far it got. */
static void t_verify_order(void) {
    Builder B; uint8_t root[32];
    build_minimal(&B, root);
    WitBundle w;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
}

static void t_header_hash_is_checked(void) {
    Builder B; uint8_t root[32];
    build_minimal(&B, root);
    hdrs(&B)[0].block_hash.limb[0] ^= 1;          /* one bit */
    WitBundle w;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_HEADER_HASH);
}

static void t_header_fields_must_match_the_rlp(void) {
    Builder B; uint8_t root[32];
    build_minimal(&B, root);
    hdrs(&B)[0].state_root.limb[2] ^= 0x100;      /* lie about the state root */
    WitBundle w;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    /* the hash still matches (we did not touch the RLP), so this can only be
     * caught by parsing the root OUT of the header — which is the point */
    CHECK_EQ(wit_verify(&w), WIT_E_HEADER_RLP);
}

static void t_structural_rejections(void) {
    Builder B; uint8_t root[32];
    WitBundle w;

    build_minimal(&B, root);
    bh(&B)->magic ^= 1;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_E_MAGIC);

    build_minimal(&B, root);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len - 1), WIT_E_TRUNCATED);

    build_minimal(&B, root);
    CHECK_EQ(wit_open(&w, B.buf + 1, bh(&B)->total_len), WIT_E_ALIGN);

    build_minimal(&B, root);
    bh(&B)->off_accounts += 4;                    /* no longer 8-aligned */
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_E_ALIGN);

    build_minimal(&B, root);
    bh(&B)->n_accounts = 2;
    accts(&B)[1] = accts(&B)[0];
    accts(&B)[1].slot_first = 0; accts(&B)[1].slot_count = 0;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_E_DUPLICATE);

    build_minimal(&B, root);
    bh(&B)->n_accounts = 2;
    accts(&B)[1] = accts(&B)[0];
    accts(&B)[0].address.limb[3] = 9;             /* now descending */
    accts(&B)[1].slot_first = 0; accts(&B)[1].slot_count = 0;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_E_ORDER);

    build_minimal(&B, root);
    bh(&B)->n_slots = 2;
    slots(&B)[1] = slots(&B)[0];                  /* same account, same key */
    accts(&B)[0].slot_count = 2;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_E_DUPLICATE);

    build_minimal(&B, root);
    accts(&B)[0].code_index = 3;                  /* no such code */
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_E_RANGE);

    build_minimal(&B, root);
    accts(&B)[0].slot_count = 99;                 /* past the slots section */
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_E_RANGE);

    build_minimal(&B, root);
    bh(&B)->n_headers = 0;                        /* no anchor, no trust */
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_E_TRUNCATED);
}

/* The padding evm_state.h requires, because a PUSH at the end of the code
 * reads past code_size and must read zeros. */
static void t_code_padding_is_required(void) {
    Builder B; uint8_t root[32];
    WitBundle w;

    build_minimal(&B, root);
    uint8_t prog[4] = { 0x60, 0x01, 0x60, 0x02 };
    uint8_t pad[WIT_CODE_PAD];
    memset(pad, 0, sizeof pad);
    uint32_t off = blob_put(&B, prog, sizeof prog);
    blob_put(&B, pad, sizeof pad);
    WitCode *c = &codes(&B)[0];
    c->blob_off = off; c->len = sizeof prog; c->pad_len = WIT_CODE_PAD;
    bh(&B)->n_codes = 1;
    accts(&B)[0].code_index = 0;
    uint8_t d[32];
    eita_keccak256(prog, sizeof prog, d);
    u256_be_set(&accts(&B)[0].code_hash, d);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);       /* got past the code hash */

    /* too little padding */
    codes(&B)[0].pad_len = WIT_CODE_PAD - 1;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_E_CODE_PAD);

    /* padding present but not zero */
    codes(&B)[0].pad_len = WIT_CODE_PAD;
    blob(&B)[off + sizeof prog + 3] = 0x5b;              /* a JUMPDEST in the tail */
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_CODE_PAD);

    /* code claimed but not carried: a refusal, never an empty program */
    build_minimal(&B, root);
    accts(&B)[0].code_hash.limb[0] = 1;                  /* nonzero, != keccak("") */
    accts(&B)[0].code_index = WIT_NONE;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_NO_CODE);
}

/* Once a bundle is usable, a lookup must still refuse for anything it does not
 * carry. Forced here by setting `verified` directly — the only place in the
 * tree that does, and only to reach the lookups. */
static void t_misses_refuse_when_verified(void) {
    Builder B; uint8_t root[32];
    build_minimal(&B, root);
    WitBundle w;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    w.verified = 1;

    u256_t addr = {{0xdeadbeefcafe0001ULL, 0, 0, 0}};
    u256_t other = {{0xdeadbeefcafe0002ULL, 0, 0, 0}};
    u256_t key = {{7, 0, 0, 0}}, nokey = {{8, 0, 0, 0}};
    const WitAccount *a = NULL; const u256_t *v = NULL;
    uint32_t idx = 0xffff;

    CHECK_EQ(wit_find_account(&w, &addr, &idx, &a), WIT_OK);
    CHECK(idx == 0 && a && a->nonce == 3, "the carried account is found");
    CHECK_EQ(wit_find_account(&w, &other, NULL, NULL), WIT_E_NO_ACCOUNT);

    CHECK_EQ(wit_find_slot(&w, 0, &key, &v), WIT_OK);
    CHECK(v && v->limb[0] == 42, "the carried slot's value");
    CHECK_EQ(wit_find_slot(&w, 0, &nokey, &v), WIT_E_NO_SLOT);

    u256_t bhash;
    CHECK_EQ(wit_find_block_hash(&w, 1000, &bhash), WIT_OK);
    CHECK_EQ(wit_find_block_hash(&w, 999, &bhash), WIT_E_NO_BLOCKHASH);
}

/* A larger bundle, so the binary searches are exercised beyond n = 1. */
static void t_binary_search(void) {
    Builder B; uint8_t root[32];
    build_minimal(&B, root);
    WitHeaderBlock *h = bh(&B);
    h->n_accounts = 4;
    h->n_slots = 8;
    for (uint32_t i = 0; i < 4; i++) {
        WitAccount *a = &accts(&B)[i];
        memset(a, 0, sizeof *a);
        a->address.limb[0] = 0x100 + i * 0x10;
        a->code_hash = accts(&B)[0].code_hash;
        a->code_index = WIT_NONE;
        a->slot_first = i * 2;
        a->slot_count = 2;
        a->nonce = i;
        a->flags = WIT_ACCT_EXISTS;
    }
    /* rebuild the empty-code hash on each (overwritten above) */
    for (uint32_t i = 0; i < 4; i++) {
        accts(&B)[i].code_hash.limb[0] = 0x7bfad8045d85a470ULL;
        accts(&B)[i].code_hash.limb[1] = 0xe500b653ca82273bULL;
        accts(&B)[i].code_hash.limb[2] = 0x927e7db2dcc703c0ULL;
        accts(&B)[i].code_hash.limb[3] = 0xc5d2460186f7233cULL;
    }
    for (uint32_t i = 0; i < 8; i++) {
        WitSlot *s = &slots(&B)[i];
        memset(s, 0, sizeof *s);
        s->account = i / 2;
        s->key.limb[0] = (i % 2) ? 0x20 : 0x10;
        s->value.limb[0] = 0x1000 + i;
    }
    WitBundle w;
    CHECK_EQ(wit_open(&w, B.buf, h->total_len), WIT_OK);
    w.verified = 1;
    for (uint32_t i = 0; i < 4; i++) {
        u256_t addr = {{0x100 + i * 0x10, 0, 0, 0}};
        uint32_t idx = 0xffff;
        const WitAccount *a = NULL;
        CHECK_EQ(wit_find_account(&w, &addr, &idx, &a), WIT_OK);
        CHECK(idx == i && a->nonce == i, "account %u found at %u", i, idx);
        u256_t k = {{0x20, 0, 0, 0}};
        const u256_t *v = NULL;
        CHECK_EQ(wit_find_slot(&w, i, &k, &v), WIT_OK);
        CHECK(v->limb[0] == 0x1000 + i * 2 + 1, "slot value for account %u", i);
    }
    u256_t gap = {{0x108, 0, 0, 0}};
    CHECK_EQ(wit_find_account(&w, &gap, NULL, NULL), WIT_E_NO_ACCOUNT);
}


/* ===================================================================== *
 * A bundle that actually verifies
 *
 * Built in dependency order, because each hash is an input to the next: the
 * slot leaf fixes the storage root, which goes into the account's RLP, which
 * fixes the state root, which goes into the header RLP, which fixes the block
 * hash the user is shown. Getting that order wrong is how a producer ends up
 * shipping a bundle that cannot verify, so the test does it the only way that
 * works.
 * ===================================================================== */

static const u256_t KECCAK_EMPTY = {{
    0x7bfad8045d85a470ULL, 0xe500b653ca82273bULL,
    0x927e7db2dcc703c0ULL, 0xc5d2460186f7233cULL }};

static const uint8_t EMPTY_ROOT_BE[32] = {
    0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e,
    0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21 };

static void u256_to_be_t(const u256_t *v, uint8_t out[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t w = v->limb[3 - i];
        for (int j = 0; j < 8; j++) out[i * 8 + j] = (uint8_t)(w >> (56 - 8 * j));
    }
}

/* RLP of a minimal big-endian integer — built here independently of the
 * verifier's copy. */
static uint32_t t_uint(uint8_t *out, const u256_t *v) {
    uint8_t be[32];
    u256_to_be_t(v, be);
    uint32_t i = 0;
    while (i < 32 && be[i] == 0) i++;
    return t_rlp_bytes(out, be + i, 32 - i);
}

static uint32_t t_account_rlp(uint8_t *out, const WitAccount *a) {
    uint8_t body[128], be[32];
    uint32_t n = 0;
    u256_t nonce = {{ a->nonce, 0, 0, 0 }};
    n += t_uint(body + n, &nonce);
    n += t_uint(body + n, &a->balance);
    u256_to_be_t(&a->storage_root, be); n += t_rlp_bytes(body + n, be, 32);
    u256_to_be_t(&a->code_hash, be);    n += t_rlp_bytes(body + n, be, 32);
    return t_rlp_wrap_list(out, body, n);
}

/* One account with one non-zero slot, every proof real. */
static void build_verifiable(Builder *B) {
    build_init(B);
    WitHeaderBlock *h = bh(B);

    /* --- the account and its slot, as values ------------------------------ */
    WitAccount *a = &accts(B)[0];
    memset(a, 0, sizeof *a);
    a->address.limb[0] = 0x00000000cafe0001ULL;     /* a 20-byte address */
    a->address.limb[1] = 0x1122334455667788ULL;
    a->address.limb[2] = 0x99aabbccULL;
    a->balance.limb[0] = 0x1bc16d674ec80000ULL;     /* 2 ether */
    a->code_hash = KECCAK_EMPTY;
    a->nonce = 7;
    a->code_index = WIT_NONE;
    a->slot_first = 0;
    a->slot_count = 1;
    a->flags = WIT_ACCT_EXISTS;
    h->n_accounts = 1;

    WitSlot *s = &slots(B)[0];
    memset(s, 0, sizeof *s);
    s->key.limb[0] = 0x0de0b6b3a7640000ULL;
    s->value.limb[0] = 0x2a;
    s->account = 0;
    h->n_slots = 1;

    /* --- 1. the storage trie: one leaf -> the storage root ---------------- */
    uint8_t skey_be[32], skey[32], sval[40], sleaf[128];
    u256_to_be_t(&s->key, skey_be);
    t_keccak(skey_be, 32, skey);
    uint32_t svn = t_uint(sval, &s->value);
    uint32_t sln = t_leaf(sleaf, skey, 0, sval, svn);
    uint8_t sroot[32];
    t_keccak(sleaf, sln, sroot);
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *p = sroot + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        a->storage_root.limb[i] = w;
    }

    /* --- 2. the state trie: one leaf -> the state root -------------------- */
    uint8_t addr_be[32], akey[32], arlp[160], aleaf[256];
    u256_to_be_t(&a->address, addr_be);
    t_keccak(addr_be + 12, 20, akey);
    uint32_t arn = t_account_rlp(arlp, a);
    uint32_t aln = t_leaf(aleaf, akey, 0, arlp, arn);
    uint8_t state[32];
    t_keccak(aleaf, aln, state);

    /* --- 3. the header, carrying that state root ------------------------- */
    uint8_t parent[32];
    for (int i = 0; i < 32; i++) parent[i] = (uint8_t)(0x11 * (i + 1));
    uint8_t rlp[2048];
    uint32_t rlp_len = make_header(rlp, parent, state, 1000, 1700000000u);
    uint32_t rlp_off = blob_put(B, rlp, rlp_len);
    uint8_t digest[32];
    t_keccak(rlp, rlp_len, digest);

    WitBlockHeader *hd = &hdrs(B)[0];
    memset(hd, 0, sizeof *hd);
    u256_be_set(&hd->block_hash, digest);
    u256_be_set(&hd->state_root, state);
    u256_be_set(&hd->parent_hash, parent);
    hd->number = 1000;
    hd->timestamp = 1700000000u;
    hd->rlp_off = rlp_off;
    hd->rlp_len = rlp_len;
    h->n_headers = 1;

    /* --- 4. the proof nodes, root-to-leaf -------------------------------- */
    WitBlobRef *pn = (WitBlobRef *)(B->buf + h->off_proof_nodes);
    pn[0].off = blob_put(B, aleaf, aln); pn[0].len = aln;
    pn[1].off = blob_put(B, sleaf, sln); pn[1].len = sln;
    h->n_proof_nodes = 2;
    a->proof_first = 0; a->proof_count = 1;
    s->proof_first = 1; s->proof_count = 1;
}

static void t_verify_accepts_a_real_bundle(void) {
    Builder B;
    build_verifiable(&B);
    WitBundle w;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_OK);
    CHECK(w.verified == 1, "a verified bundle is usable");

    /* and now the values are readable, and only the carried ones */
    u256_t addr = accts(&B)[0].address;
    const WitAccount *a = NULL;
    uint32_t idx = 0;
    CHECK_EQ(wit_find_account(&w, &addr, &idx, &a), WIT_OK);
    CHECK(a->nonce == 7, "nonce %llu", (unsigned long long)a->nonce);
    u256_t key = slots(&B)[0].key;
    const u256_t *v = NULL;
    CHECK_EQ(wit_find_slot(&w, idx, &key, &v), WIT_OK);
    CHECK(v->limb[0] == 0x2a, "slot value");
    u256_t nokey = {{ 0xbad, 0, 0, 0 }};
    CHECK_EQ(wit_find_slot(&w, idx, &nokey, &v), WIT_E_NO_SLOT);
}

/* Each of these changes ONE thing in an otherwise valid bundle. A verifier
 * that accepts any of them accepts a forged state. */
static void t_proofs_catch_tampering(void) {
    Builder B; WitBundle w;

    /* the account's balance, without touching the proof */
    build_verifiable(&B);
    accts(&B)[0].balance.limb[0] += 1;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);

    /* the account's nonce */
    build_verifiable(&B);
    accts(&B)[0].nonce ^= 1;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);

    /* the slot's value */
    build_verifiable(&B);
    slots(&B)[0].value.limb[0] = 0x2b;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_SLOT_PROOF);

    /* the storage root the slot is checked against */
    build_verifiable(&B);
    accts(&B)[0].storage_root.limb[0] ^= 1;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    /* the account RLP contains the storage root, so this is caught one level
     * up — which is itself the property that makes the chain a chain */
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);

    /* a byte inside a proof node */
    build_verifiable(&B);
    {
        WitBlobRef *pn = (WitBlobRef *)(B.buf + bh(&B)->off_proof_nodes);
        blob(&B)[pn[0].off + 5] ^= 0x40;
        CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
        CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
    }

    /* an extra, unused proof node: strictness, so a proof cannot carry
     * anything the walk did not need */
    build_verifiable(&B);
    {
        WitBlobRef *pn = (WitBlobRef *)(B.buf + bh(&B)->off_proof_nodes);
        pn[2] = pn[0];
        bh(&B)->n_proof_nodes = 3;
        accts(&B)[0].proof_count = 2;
        accts(&B)[0].proof_first = 0;
        pn[1] = pn[0];                  /* two copies of the leaf */
        slots(&B)[0].proof_first = 2;
        CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
        CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
    }

    /* no proof at all */
    build_verifiable(&B);
    accts(&B)[0].proof_count = 0;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
}

/* A zero slot is ABSENT from the trie, so "this slot is zero" is an exclusion
 * proof — and against the empty storage root it needs no nodes at all. That
 * is what makes "proved zero" a statement rather than an assumption. */
static void t_zero_slot_is_proved_absent(void) {
    Builder B; WitBundle w;
    build_verifiable(&B);
    WitAccount *a = &accts(&B)[0];
    WitSlot *s = &slots(&B)[0];

    /* an account with an empty storage trie, and a slot proved zero */
    u256_be_set(&a->storage_root, EMPTY_ROOT_BE);
    memset(&s->value, 0, sizeof s->value);
    s->proof_count = 0;

    /* the account RLP changed, so rebuild the state trie and the header */
    uint8_t addr_be[32], akey[32], arlp[160], aleaf[256], state[32];
    u256_to_be_t(&a->address, addr_be);
    t_keccak(addr_be + 12, 20, akey);
    uint32_t arn = t_account_rlp(arlp, a);
    uint32_t aln = t_leaf(aleaf, akey, 0, arlp, arn);
    t_keccak(aleaf, aln, state);

    uint8_t parent[32];
    for (int i = 0; i < 32; i++) parent[i] = (uint8_t)(0x11 * (i + 1));
    uint8_t rlp[2048], digest[32];
    uint32_t rlp_len = make_header(rlp, parent, state, 1000, 1700000000u);
    WitHeaderBlock *h = bh(&B);
    h->blob_len = 0; h->total_len = h->off_blob;        /* rebuild the blob */
    uint32_t rlp_off = blob_put(&B, rlp, rlp_len);
    t_keccak(rlp, rlp_len, digest);
    WitBlockHeader *hd = &hdrs(&B)[0];
    u256_be_set(&hd->block_hash, digest);
    u256_be_set(&hd->state_root, state);
    hd->rlp_off = rlp_off; hd->rlp_len = rlp_len;

    WitBlobRef *pn = (WitBlobRef *)(B.buf + h->off_proof_nodes);
    pn[0].off = blob_put(&B, aleaf, aln); pn[0].len = aln;
    h->n_proof_nodes = 1;
    a->proof_first = 0; a->proof_count = 1;
    s->proof_first = 0; s->proof_count = 0;

    CHECK_EQ(wit_open(&w, B.buf, h->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_OK);

    /* …and a NON-zero value with the same empty-trie proof must not pass */
    slots(&B)[0].value.limb[0] = 1;
    CHECK_EQ(wit_open(&w, B.buf, h->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_SLOT_PROOF);
}

/* Two accounts, so the walk descends a branch rather than reading one leaf,
 * and a third address proved absent through an empty branch slot. */
static void t_branch_descent_and_absence(void) {
    Builder B; WitBundle w;
    build_init(&B);
    WitHeaderBlock *h = bh(&B);

    /* two accounts whose hashed keys start with different nibbles. Search for
     * them rather than assume: the keys are keccak outputs. */
    WitAccount tmpl;
    memset(&tmpl, 0, sizeof tmpl);
    tmpl.code_hash = KECCAK_EMPTY;
    tmpl.code_index = WIT_NONE;
    tmpl.flags = WIT_ACCT_EXISTS;
    u256_be_set(&tmpl.storage_root, EMPTY_ROOT_BE);

    WitAccount cand[2];
    uint8_t ckey[2][32];
    int found = 0;
    for (uint64_t seed = 1; seed < 4096 && found < 2; seed++) {
        WitAccount a = tmpl;
        a.address.limb[0] = seed;
        a.nonce = seed;
        uint8_t be[32], k[32];
        u256_to_be_t(&a.address, be);
        t_keccak(be + 12, 20, k);
        uint8_t n0 = (uint8_t)(k[0] >> 4);
        if (found == 0) { cand[0] = a; memcpy(ckey[0], k, 32); found = 1; }
        else if (n0 != (uint8_t)(ckey[0][0] >> 4)) { cand[1] = a; memcpy(ckey[1], k, 32); found = 2; }
    }
    CHECK(found == 2, "two accounts with distinct leading nibbles");

    /* order them by address, as wit_open requires */
    if (cand[0].address.limb[0] > cand[1].address.limb[0]) {
        WitAccount t = cand[0]; cand[0] = cand[1]; cand[1] = t;
        uint8_t tk[32]; memcpy(tk, ckey[0], 32); memcpy(ckey[0], ckey[1], 32); memcpy(ckey[1], tk, 32);
    }
    accts(&B)[0] = cand[0];
    accts(&B)[1] = cand[1];
    h->n_accounts = 2;

    /* two leaves, each at depth 1, under a branch */
    uint8_t leaf[2][256], lhash[2][32];
    uint32_t llen[2];
    for (int i = 0; i < 2; i++) {
        uint8_t arlp[160];
        uint32_t arn = t_account_rlp(arlp, &accts(&B)[i]);
        llen[i] = t_leaf(leaf[i], ckey[i], 1, arlp, arn);
        t_keccak(leaf[i], llen[i], lhash[i]);
    }
    const uint8_t *child[16] = {0};
    child[ckey[0][0] >> 4] = lhash[0];
    child[ckey[1][0] >> 4] = lhash[1];
    uint8_t branch[640];
    uint32_t blen = t_branch(branch, child, NULL, 0);
    uint8_t state[32];
    t_keccak(branch, blen, state);

    uint8_t parent[32];
    for (int i = 0; i < 32; i++) parent[i] = (uint8_t)(i + 3);
    uint8_t rlp[2048], digest[32];
    uint32_t rlp_len = make_header(rlp, parent, state, 2000, 1700000001u);
    uint32_t rlp_off = blob_put(&B, rlp, rlp_len);
    t_keccak(rlp, rlp_len, digest);
    WitBlockHeader *hd = &hdrs(&B)[0];
    memset(hd, 0, sizeof *hd);
    u256_be_set(&hd->block_hash, digest);
    u256_be_set(&hd->state_root, state);
    u256_be_set(&hd->parent_hash, parent);
    hd->number = 2000; hd->timestamp = 1700000001u;
    hd->rlp_off = rlp_off; hd->rlp_len = rlp_len;
    h->n_headers = 1;

    WitBlobRef *pn = (WitBlobRef *)(B.buf + h->off_proof_nodes);
    uint32_t boff = blob_put(&B, branch, blen);
    pn[0].off = boff; pn[0].len = blen;
    pn[1].off = blob_put(&B, leaf[0], llen[0]); pn[1].len = llen[0];
    pn[2].off = boff; pn[2].len = blen;
    pn[3].off = blob_put(&B, leaf[1], llen[1]); pn[3].len = llen[1];
    h->n_proof_nodes = 4;
    accts(&B)[0].proof_first = 0; accts(&B)[0].proof_count = 2;
    accts(&B)[1].proof_first = 2; accts(&B)[1].proof_count = 2;

    CHECK_EQ(wit_open(&w, B.buf, h->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_OK);

    /* swapping the two leaves must not verify: each key's path decides which
     * branch slot it came from */
    uint32_t t = pn[1].off; pn[1].off = pn[3].off; pn[3].off = t;
    uint32_t tl = pn[1].len; pn[1].len = pn[3].len; pn[3].len = tl;
    CHECK_EQ(wit_open(&w, B.buf, h->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
}

/* An embedded node — a child whose encoding is under 32 bytes and so lives in
 * its parent with no hash of its own. Unreachable in a real secure trie (it
 * would need a ~60-nibble keccak collision), so it is constructed here
 * directly: a branch whose child is an all-empty branch, 18 bytes. */
static void t_embedded_node(void) {
    Builder B; WitBundle w;
    build_init(&B);
    WitHeaderBlock *h = bh(&B);

    WitAccount *a = &accts(&B)[0];
    memset(a, 0, sizeof *a);
    a->address.limb[0] = 0x5151;
    a->code_hash = KECCAK_EMPTY;
    a->code_index = WIT_NONE;
    a->flags = WIT_ACCT_EMPTY;                 /* proved absent */
    u256_be_set(&a->storage_root, EMPTY_ROOT_BE);
    h->n_accounts = 1;

    uint8_t be[32], key[32];
    u256_to_be_t(&a->address, be);
    t_keccak(be + 12, 20, key);

    /* root branch: the key's first nibble leads to an INLINE empty branch, in
     * which the key's second nibble finds nothing */
    uint8_t inner[64];
    uint32_t ilen = t_empty_branch(inner);
    CHECK(ilen < 32, "an all-empty branch is %u bytes, so it embeds", ilen);

    /* build the outer branch by hand: 16 children, the key's nibble holding
     * the inner node's RLP directly rather than a 32-byte hash */
    uint8_t body[640];
    uint32_t n = 0;
    uint8_t first = (uint8_t)(key[0] >> 4);
    for (uint8_t i = 0; i < 16; i++) {
        if (i == first) { memcpy(body + n, inner, ilen); n += ilen; }
        else body[n++] = 0x80;
    }
    body[n++] = 0x80;                          /* no value at the branch */
    uint8_t outer[704];
    uint32_t olen = t_rlp_wrap_list(outer, body, n);
    uint8_t state[32];
    t_keccak(outer, olen, state);

    uint8_t parent[32];
    for (int i = 0; i < 32; i++) parent[i] = (uint8_t)(i + 5);
    uint8_t rlp[2048], digest[32];
    uint32_t rlp_len = make_header(rlp, parent, state, 3000, 1700000002u);
    uint32_t rlp_off = blob_put(&B, rlp, rlp_len);
    t_keccak(rlp, rlp_len, digest);
    WitBlockHeader *hd = &hdrs(&B)[0];
    memset(hd, 0, sizeof *hd);
    u256_be_set(&hd->block_hash, digest);
    u256_be_set(&hd->state_root, state);
    u256_be_set(&hd->parent_hash, parent);
    hd->number = 3000; hd->timestamp = 1700000002u;
    hd->rlp_off = rlp_off; hd->rlp_len = rlp_len;
    h->n_headers = 1;

    WitBlobRef *pn = (WitBlobRef *)(B.buf + h->off_proof_nodes);
    pn[0].off = blob_put(&B, outer, olen); pn[0].len = olen;
    h->n_proof_nodes = 1;
    a->proof_first = 0; a->proof_count = 1;

    CHECK_EQ(wit_open(&w, B.buf, h->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_OK);          /* descended INTO the inline node */

    /* the same proof must not pass for an account claiming to EXIST */
    a->flags = WIT_ACCT_EXISTS;
    CHECK_EQ(wit_open(&w, B.buf, h->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
}

/* An account claimed absent must have zero fields, or something downstream
 * could read a balance out of an account that does not exist. */
static void t_absent_account_must_be_zero(void) {
    Builder B; WitBundle w;
    build_init(&B);
    WitHeaderBlock *h = bh(&B);
    WitAccount *a = &accts(&B)[0];
    memset(a, 0, sizeof *a);
    a->address.limb[0] = 0x9999;
    a->code_hash = KECCAK_EMPTY;
    a->code_index = WIT_NONE;
    a->flags = WIT_ACCT_EMPTY;
    a->balance.limb[0] = 1;                    /* …but with a balance */
    u256_be_set(&a->storage_root, EMPTY_ROOT_BE);
    h->n_accounts = 1;

    uint8_t parent[32], state[32];
    for (int i = 0; i < 32; i++) parent[i] = (uint8_t)(i + 7);
    memcpy(state, EMPTY_ROOT_BE, 32);          /* an empty state trie proves absence */
    uint8_t rlp[2048], digest[32];
    uint32_t rlp_len = make_header(rlp, parent, state, 4000, 1700000003u);
    uint32_t rlp_off = blob_put(&B, rlp, rlp_len);
    t_keccak(rlp, rlp_len, digest);
    WitBlockHeader *hd = &hdrs(&B)[0];
    memset(hd, 0, sizeof *hd);
    u256_be_set(&hd->block_hash, digest);
    u256_be_set(&hd->state_root, state);
    u256_be_set(&hd->parent_hash, parent);
    hd->number = 4000; hd->timestamp = 1700000003u;
    hd->rlp_off = rlp_off; hd->rlp_len = rlp_len;
    h->n_headers = 1;
    a->proof_first = 0; a->proof_count = 0;

    CHECK_EQ(wit_open(&w, B.buf, h->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);

    memset(&a->balance, 0, sizeof a->balance); /* now genuinely empty */
    CHECK_EQ(wit_open(&w, B.buf, h->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_OK);
}


/* ===================================================================== *
 * The structural checks
 *
 * Mutation testing found these. The first version of the proof tests killed
 * only 4 of 12 single-line mutations of wit_mpt.c: they caught every value
 * mismatch and not one STRUCTURAL check, which is the profile of a verifier
 * that works on honest input and accepts forgeries. With these, 11 of 12 die
 * (the twelfth is documented at its site).
 *
 * Each test below is built to fail exactly one check and satisfy every other,
 * which is what makes it evidence about that check rather than about the
 * happy path.
 * ===================================================================== */

/* Install a caller-chosen state root and proof-node list into a one-account
 * bundle, rebuilding the header so the block hash stays consistent. Only the
 * thing under test is wrong. */
static void build_crafted(Builder *B, const WitAccount *proto,
                          const uint8_t state[32],
                          const uint8_t *const *nodes, const uint32_t *node_lens,
                          uint32_t n_nodes) {
    build_init(B);
    WitHeaderBlock *h = bh(B);
    accts(B)[0] = *proto;
    h->n_accounts = 1;

    uint8_t parent[32];
    for (int i = 0; i < 32; i++) parent[i] = (uint8_t)(0x21 + i);
    uint8_t rlp[2048], digest[32];
    uint32_t rlp_len = make_header(rlp, parent, state, 5000, 1700000009u);
    uint32_t rlp_off = blob_put(B, rlp, rlp_len);
    t_keccak(rlp, rlp_len, digest);

    WitBlockHeader *hd = &hdrs(B)[0];
    memset(hd, 0, sizeof *hd);
    u256_be_set(&hd->block_hash, digest);
    u256_be_set(&hd->state_root, state);
    u256_be_set(&hd->parent_hash, parent);
    hd->number = 5000; hd->timestamp = 1700000009u;
    hd->rlp_off = rlp_off; hd->rlp_len = rlp_len;
    h->n_headers = 1;

    WitBlobRef *pn = (WitBlobRef *)(B->buf + h->off_proof_nodes);
    for (uint32_t i = 0; i < n_nodes; i++) {
        pn[i].off = blob_put(B, nodes[i], node_lens[i]);
        pn[i].len = node_lens[i];
    }
    h->n_proof_nodes = n_nodes;
    accts(B)[0].proof_first = 0;
    accts(B)[0].proof_count = n_nodes;
}

static WitAccount acct_proto(uint64_t addr_low, uint64_t nonce) {
    WitAccount a;
    memset(&a, 0, sizeof a);
    a.address.limb[0] = addr_low;
    a.nonce = nonce;
    a.balance.limb[0] = 1234;
    a.code_hash = KECCAK_EMPTY;
    a.code_index = WIT_NONE;
    a.flags = WIT_ACCT_EXISTS;
    u256_be_set(&a.storage_root, EMPTY_ROOT_BE);
    return a;
}

static void key_of(const WitAccount *a, uint8_t out[32]) {
    uint8_t be[32];
    u256_to_be_t(&a->address, be);
    t_keccak(be + 12, 20, out);
}

/* A node that is well-formed, proves the right value, and does NOT hash to the
 * root it is offered against. Only the hash check can catch this — which is
 * the check that makes the whole structure a Merkle tree. */
static void t_node_must_hash_to_its_reference(void) {
    Builder B; WitBundle w;
    WitAccount a = acct_proto(0xa1, 5);
    uint8_t key[32], arlp[160], leaf[256], root[32];
    key_of(&a, key);
    uint32_t arn = t_account_rlp(arlp, &a);
    uint32_t aln = t_leaf(leaf, key, 0, arlp, arn);
    t_keccak(leaf, aln, root);

    const uint8_t *nodes[1] = { leaf };
    uint32_t lens[1] = { aln };

    /* the honest bundle verifies */
    build_crafted(&B, &a, root, nodes, lens, 1);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_OK);

    /* …and one bit off in the root it is checked against does not */
    uint8_t wrong[32];
    memcpy(wrong, root, 32);
    wrong[7] ^= 0x08;
    build_crafted(&B, &a, wrong, nodes, lens, 1);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
}

/* Hash OK, value OK, wrong KEY: two accounts with identical fields and
 * different addresses, where one is offered the other's leaf. Only the path
 * comparison can tell them apart, and without it an attacker proves any
 * address holds whatever some other address holds. */
static void t_path_must_match_the_key(void) {
    Builder B; WitBundle w;
    WitAccount a = acct_proto(0xb1, 9);
    WitAccount other = acct_proto(0xb2, 9);     /* same nonce, balance, roots */
    uint8_t okey[32], arlp[160], leaf[256], root[32];
    key_of(&other, okey);
    uint32_t arn = t_account_rlp(arlp, &other);
    uint32_t aln = t_leaf(leaf, okey, 0, arlp, arn);
    t_keccak(leaf, aln, root);

    /* the two accounts' RLP is byte-identical, so the value check cannot help */
    uint8_t arlp_a[160];
    uint32_t arn_a = t_account_rlp(arlp_a, &a);
    CHECK(arn_a == arn && memcmp(arlp_a, arlp, arn) == 0,
          "the two accounts must encode identically for this test to mean anything");

    const uint8_t *nodes[1] = { leaf };
    uint32_t lens[1] = { aln };
    build_crafted(&B, &a, root, nodes, lens, 1);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
}

/* An extension node, which no earlier test produced: two addresses whose
 * hashed keys share a leading nibble, so the root is extension -> branch ->
 * two leaves. Without it, "is this a leaf or an extension" is never exercised. */
static void t_extension_node(void) {
    Builder B; WitBundle w;
    WitAccount cand[2];
    uint8_t ck[2][32];
    int found = 0;
    for (uint64_t seed = 1; seed < 20000 && found < 2; seed++) {
        WitAccount a = acct_proto(seed, seed & 0x3f);
        uint8_t k[32];
        key_of(&a, k);
        if (found == 0) { cand[0] = a; memcpy(ck[0], k, 32); found = 1; continue; }
        /* share nibble 0, differ at nibble 1 */
        if ((k[0] >> 4) == (ck[0][0] >> 4) && (k[0] & 0x0f) != (ck[0][0] & 0x0f)) {
            cand[1] = a; memcpy(ck[1], k, 32); found = 2;
        }
    }
    CHECK(found == 2, "two accounts sharing one leading nibble");
    if (found != 2) return;
    if (cand[0].address.limb[0] > cand[1].address.limb[0]) {
        WitAccount t = cand[0]; cand[0] = cand[1]; cand[1] = t;
        uint8_t tk[32]; memcpy(tk, ck[0], 32); memcpy(ck[0], ck[1], 32); memcpy(ck[1], tk, 32);
    }

    /* leaves at depth 2 */
    uint8_t leaf[2][256], lh[2][32];
    uint32_t ll[2];
    for (int i = 0; i < 2; i++) {
        uint8_t arlp[160];
        uint32_t arn = t_account_rlp(arlp, &cand[i]);
        ll[i] = t_leaf(leaf[i], ck[i], 2, arlp, arn);
        t_keccak(leaf[i], ll[i], lh[i]);
    }
    /* the branch they hang off, indexed by nibble 1 */
    const uint8_t *child[16] = {0};
    child[ck[0][0] & 0x0f] = lh[0];
    child[ck[1][0] & 0x0f] = lh[1];
    uint8_t branch[640], bh32[32];
    uint32_t blen = t_branch(branch, child, NULL, 0);
    t_keccak(branch, blen, bh32);

    /* the extension: one nibble of shared path, then that branch */
    uint8_t hp[34], body[64], ext[128], root[32];
    uint32_t hpn = t_hp(hp, ck[0], 0, 1, 0);          /* not a leaf */
    uint32_t n = 0;
    n += t_rlp_bytes(body + n, hp, hpn);
    n += t_rlp_bytes(body + n, bh32, 32);
    uint32_t elen = t_rlp_wrap_list(ext, body, n);
    t_keccak(ext, elen, root);

    build_init(&B);
    WitHeaderBlock *h = bh(&B);
    accts(&B)[0] = cand[0];
    accts(&B)[1] = cand[1];
    h->n_accounts = 2;

    uint8_t parent[32];
    for (int i = 0; i < 32; i++) parent[i] = (uint8_t)(0x31 + i);
    uint8_t rlp[2048], digest[32];
    uint32_t rlp_len = make_header(rlp, parent, root, 6000, 1700000010u);
    uint32_t rlp_off = blob_put(&B, rlp, rlp_len);
    t_keccak(rlp, rlp_len, digest);
    WitBlockHeader *hd = &hdrs(&B)[0];
    memset(hd, 0, sizeof *hd);
    u256_be_set(&hd->block_hash, digest);
    u256_be_set(&hd->state_root, root);
    u256_be_set(&hd->parent_hash, parent);
    hd->number = 6000; hd->timestamp = 1700000010u;
    hd->rlp_off = rlp_off; hd->rlp_len = rlp_len;
    h->n_headers = 1;

    WitBlobRef *pn = (WitBlobRef *)(B.buf + h->off_proof_nodes);
    uint32_t eoff = blob_put(&B, ext, elen), boff = blob_put(&B, branch, blen);
    pn[0].off = eoff; pn[0].len = elen;
    pn[1].off = boff; pn[1].len = blen;
    pn[2].off = blob_put(&B, leaf[0], ll[0]); pn[2].len = ll[0];
    pn[3].off = eoff; pn[3].len = elen;
    pn[4].off = boff; pn[4].len = blen;
    pn[5].off = blob_put(&B, leaf[1], ll[1]); pn[5].len = ll[1];
    h->n_proof_nodes = 6;
    accts(&B)[0].proof_first = 0; accts(&B)[0].proof_count = 3;
    accts(&B)[1].proof_first = 3; accts(&B)[1].proof_count = 3;

    CHECK_EQ(wit_open(&w, B.buf, h->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_OK);
}

/* A zero slot offered with an INCLUSION proof. Zero means absent, so this
 * must be rejected — otherwise "the slot is zero" could be backed by a proof
 * that it is something else. */
static void t_zero_slot_rejects_an_inclusion_proof(void) {
    Builder B; WitBundle w;
    build_verifiable(&B);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_OK);                 /* 0x2a, included */

    memset(&slots(&B)[0].value, 0, sizeof slots(&B)[0].value);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_SLOT_PROOF);
}

/* A leaf whose path stops short of the key's 64 nibbles. Cannot arise from a
 * well-formed trie, which is exactly why it has to be rejected explicitly:
 * accepting it would let a leaf one nibble deep stand in for any key below it. */
static void t_leaf_must_consume_the_whole_key(void) {
    Builder B; WitBundle w;
    WitAccount a = acct_proto(0xc1, 4);
    uint8_t key[32], arlp[160];
    key_of(&a, key);
    uint32_t arn = t_account_rlp(arlp, &a);

    /* a leaf with a ONE-nibble path, hung off the root branch */
    uint8_t hp[4], body[256], leaf[256];
    uint32_t hpn = t_hp(hp, key, 1, 1, 1);            /* leaf, 1 nibble */
    uint32_t n = 0;
    n += t_rlp_bytes(body + n, hp, hpn);
    n += t_rlp_bytes(body + n, arlp, arn);
    uint32_t llen = t_rlp_wrap_list(leaf, body, n);
    uint8_t lh[32];
    t_keccak(leaf, llen, lh);

    const uint8_t *child[16] = {0};
    child[key[0] >> 4] = lh;
    uint8_t branch[640], root[32];
    uint32_t blen = t_branch(branch, child, NULL, 0);
    t_keccak(branch, blen, root);

    const uint8_t *nodes[2] = { branch, leaf };
    uint32_t lens[2] = { blen, llen };
    build_crafted(&B, &a, root, nodes, lens, 2);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
}

/* Against the canonical empty root, absence needs no nodes — and offering one
 * must be rejected rather than ignored, or a proof can carry a node whose
 * contents nothing checked. */
static void t_empty_root_takes_no_nodes(void) {
    Builder B; WitBundle w;
    WitAccount a = acct_proto(0xd1, 0);
    a.flags = WIT_ACCT_EMPTY;
    a.nonce = 0;
    memset(&a.balance, 0, sizeof a.balance);

    /* honest: empty root, no nodes */
    build_crafted(&B, &a, EMPTY_ROOT_BE, NULL, NULL, 0);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_OK);

    /* with a node attached */
    uint8_t junk[8] = { 0xc2, 0x80, 0x80 };
    const uint8_t *nodes[1] = { junk };
    uint32_t lens[1] = { 3 };
    build_crafted(&B, &a, EMPTY_ROOT_BE, nodes, lens, 1);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
}

/* An even-length hex-prefix path must zero-pad its first byte's low nibble.
 * If that is not enforced, the same path has two encodings and so the same
 * trie has two roots — which breaks the binding between root and contents. */
static void t_hp_padding_must_be_zero(void) {
    Builder B; WitBundle w;
    WitAccount a = acct_proto(0xe1, 11);
    uint8_t key[32], arlp[160];
    key_of(&a, key);
    uint32_t arn = t_account_rlp(arlp, &a);

    uint8_t hp[34];
    uint32_t hpn = t_hp(hp, key, 0, 64, 1);           /* even: byte 0 is 0x20 */
    CHECK(hp[0] == 0x20, "an even leaf path starts 0x20, got %02x", hp[0]);
    hp[0] = 0x21;                                     /* the illegal padding */

    uint8_t body[256], leaf[320], root[32];
    uint32_t n = 0;
    n += t_rlp_bytes(body + n, hp, hpn);
    n += t_rlp_bytes(body + n, arlp, arn);
    uint32_t llen = t_rlp_wrap_list(leaf, body, n);
    t_keccak(leaf, llen, root);

    const uint8_t *nodes[1] = { leaf };
    uint32_t lens[1] = { llen };
    build_crafted(&B, &a, root, nodes, lens, 1);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
}

/* A child reference that is a string of some length other than 32 is not a
 * node hash. Following it anyway reads past the item. */
static void t_child_reference_must_be_32_bytes(void) {
    Builder B; WitBundle w;
    WitAccount a = acct_proto(0xf1, 2);
    uint8_t key[32];
    key_of(&a, key);

    uint8_t twenty[20];
    memset(twenty, 0xab, sizeof twenty);
    uint8_t body[640], branch[704], root[32];
    uint32_t n = 0;
    for (uint8_t i = 0; i < 16; i++) {
        if (i == (key[0] >> 4)) n += t_rlp_bytes(body + n, twenty, 20);
        else body[n++] = 0x80;
    }
    body[n++] = 0x80;
    uint32_t blen = t_rlp_wrap_list(branch, body, n);
    t_keccak(branch, blen, root);

    const uint8_t *nodes[1] = { branch };
    uint32_t lens[1] = { blen };
    build_crafted(&B, &a, root, nodes, lens, 1);
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_ACCOUNT_PROOF);
}

int main(void) {
    t_open_accepts_minimal();
    t_lookups_refuse_until_verified();
    t_verify_order();
    t_verify_accepts_a_real_bundle();
    t_proofs_catch_tampering();
    t_zero_slot_is_proved_absent();
    t_branch_descent_and_absence();
    t_embedded_node();
    t_absent_account_must_be_zero();
    t_node_must_hash_to_its_reference();
    t_path_must_match_the_key();
    t_extension_node();
    t_zero_slot_rejects_an_inclusion_proof();
    t_leaf_must_consume_the_whole_key();
    t_empty_root_takes_no_nodes();
    t_hp_padding_must_be_zero();
    t_child_reference_must_be_32_bytes();
    t_header_hash_is_checked();
    t_header_fields_must_match_the_rlp();
    t_structural_rejections();
    t_code_padding_is_required();
    t_misses_refuse_when_verified();
    t_binary_search();
    if (failures) { printf("\nwitness: %d FAILURES\n", failures); return 1; }
    printf("witness: all checks pass\n");
    return 0;
}
