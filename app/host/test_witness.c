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

    /* wit_verify must not leave it usable while the MPT walk is unwritten */
    CHECK_EQ(wit_verify(&w), WIT_E_NOT_IMPLEMENTED);
    CHECK(w.verified == 0, "a failed wit_verify must leave the bundle unusable");
    CHECK_EQ(wit_find_account(&w, &addr, NULL, &a), WIT_E_UNVERIFIED);
}

/* Reaching WIT_E_NOT_IMPLEMENTED means checks 1-3 and 6 all PASSED: the
 * header hashed to its claimed block hash, its RLP fields matched the cache,
 * and the code hashes matched. It is the strongest statement available until
 * the proof walk lands. */
static void t_verify_reaches_the_proof_walk(void) {
    Builder B; uint8_t root[32];
    build_minimal(&B, root);
    WitBundle w;
    CHECK_EQ(wit_open(&w, B.buf, bh(&B)->total_len), WIT_OK);
    CHECK_EQ(wit_verify(&w), WIT_E_NOT_IMPLEMENTED);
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
    CHECK_EQ(wit_verify(&w), WIT_E_NOT_IMPLEMENTED);     /* code hash passed */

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

int main(void) {
    t_open_accepts_minimal();
    t_lookups_refuse_until_verified();
    t_verify_reaches_the_proof_walk();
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
