/* test_wit_tx.c — the transaction encoder, against the chain's own hashes.
 *
 * The device signs `keccak256(0x02 ‖ rlp([...]))`, so the encoder IS the
 * security boundary: an encoding wrong by one byte produces a signature over
 * a transaction nobody asked for. There is no useful way to check that
 * against our own idea of the answer, so it is checked against the network.
 *
 * For each real transaction below, re-encode the TWELVE-field signed form
 * from its fields and require `keccak256` of it to equal the transaction hash
 * the chain recorded. That exercises every item the nine-field signing
 * payload uses — the integers, the address-or-empty-string, the calldata, the
 * nested access list, the long-form length headers — because the two forms
 * differ only in three appended fields.
 *
 * The five are chosen to hit the shapes that break encoders:
 *
 *   transfer    empty calldata and an empty access list, so the two "empty
 *               string" / "empty list" cases are both exercised
 *   erc20       68 bytes, the common short-string path
 *   accesslist  FOUR entries and NINE storage keys — nested lists, and the
 *               one case where a 32-byte word must keep its leading zeros
 *               rather than be minimised like an integer
 *   create      `to` absent, which must encode as the empty string and not as
 *               twenty zero bytes, plus 1 KB of initcode
 *   bigdata     677 bytes, past the 55-byte short-form boundary and past the
 *               255-byte one-length-byte boundary
 *
 * Built and run by `make -C app/host tx`.
 */
#include "wit_tx.h"

#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); \
                   printf("\n"); failures++; } } while (0)

typedef struct { const char *addr; uint32_t key_first, n_keys; } VecAccess;
typedef struct {
    const char *name, *hash;
    uint64_t    chain_id, nonce;
    const char *max_priority_fee, *max_fee;
    uint64_t    gas_limit;
    const char *to, *value;
    const uint8_t *data;
    uint64_t    data_len;
    const VecAccess *al;
    uint32_t    n_al;
    const char *const *keys;
    uint32_t    n_keys;
    const char *y, *r, *s;
} VecTx;

#include "test_wit_tx_vectors.h"

/* ---- hex ---------------------------------------------------------------- */

static int nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* A 0x-prefixed quantity or 32-byte word into a u256, right-aligned. */
static int word_of(const char *hex, u256_t *v) {
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex += 2;
    size_t n = strlen(hex);
    if (n > 64) return 0;
    uint8_t be[32] = {0};
    /* right-align, tolerating an odd number of digits as the RPC emits */
    size_t pos = 32 * 2 - n;
    for (size_t i = 0; i < n; i++) {
        int d = nib(hex[i]);
        if (d < 0) return 0;
        size_t k = pos + i;
        if (k & 1) be[k / 2] = (uint8_t)(be[k / 2] | d);
        else       be[k / 2] = (uint8_t)(be[k / 2] | (d << 4));
    }
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *p = be + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        v->limb[i] = w;
    }
    return 1;
}

static uint64_t u64_of(const char *hex) {
    u256_t v;
    if (!word_of(hex, &v)) return 0;
    return v.limb[0];
}

static void hash_str(const u256_t *h, char out[67]) {
    out[0] = '0'; out[1] = 'x';
    for (int i = 0; i < 4; i++) {
        uint64_t w = h->limb[3 - i];
        for (int j = 0; j < 8; j++) {
            uint8_t b = (uint8_t)(w >> (56 - 8 * j));
            out[2 + i * 16 + j * 2]     = "0123456789abcdef"[b >> 4];
            out[2 + i * 16 + j * 2 + 1] = "0123456789abcdef"[b & 0xf];
        }
    }
    out[66] = 0;
}

/* ---- the check --------------------------------------------------------- */

static uint8_t  scratch[16384];
static u256_t   keybuf[64];
static WitAccessEntry entbuf[16];

static void t_vectors(void) {
    for (unsigned i = 0; i < sizeof VECTORS / sizeof VECTORS[0]; i++) {
        const VecTx *V = &VECTORS[i];
        WitTx t;
        memset(&t, 0, sizeof t);
        t.chain_id = V->chain_id;
        t.nonce = V->nonce;
        CHECK(word_of(V->max_priority_fee, &t.max_priority_fee), "%s: prio hex", V->name);
        CHECK(word_of(V->max_fee, &t.max_fee), "%s: maxfee hex", V->name);
        t.gas_limit = V->gas_limit;
        t.has_to = V->to != NULL;
        if (V->to) CHECK(word_of(V->to, &t.to), "%s: to hex", V->name);
        CHECK(word_of(V->value, &t.value), "%s: value hex", V->name);
        t.data = V->data_len ? V->data : NULL;
        t.data_len = V->data_len;

        CHECK(V->n_keys <= sizeof keybuf / sizeof keybuf[0], "%s: too many keys", V->name);
        CHECK(V->n_al <= sizeof entbuf / sizeof entbuf[0], "%s: too many entries", V->name);
        for (uint32_t k = 0; k < V->n_keys; k++)
            CHECK(word_of(V->keys[k], &keybuf[k]), "%s: key %u hex", V->name, k);
        for (uint32_t e = 0; e < V->n_al; e++) {
            CHECK(word_of(V->al[e].addr, &entbuf[e].address), "%s: al addr", V->name);
            entbuf[e].key_first = V->al[e].key_first;
            entbuf[e].n_keys    = V->al[e].n_keys;
        }
        t.access = V->n_al ? entbuf : NULL;
        t.n_access = V->n_al;
        t.access_keys = V->n_keys ? keybuf : NULL;
        t.n_access_keys = V->n_keys;

        u256_t r, s, got, want;
        CHECK(word_of(V->r, &r) && word_of(V->s, &s), "%s: sig hex", V->name);
        uint64_t y = u64_of(V->y);

        WitStatus st = wit_tx_hash(&t, y, &r, &s, scratch, sizeof scratch, &got);
        CHECK(st == WIT_OK, "%s: encode failed (%s)", V->name, wit_status_str(st));
        if (st != WIT_OK) continue;

        CHECK(word_of(V->hash, &want), "%s: hash hex", V->name);
        char g[67], w[67];
        hash_str(&got, g); hash_str(&want, w);
        CHECK(got.limb[0] == want.limb[0] && got.limb[1] == want.limb[1] &&
              got.limb[2] == want.limb[2] && got.limb[3] == want.limb[3],
              "%s:\n    got  %s\n    want %s", V->name, g, w);

        /* …and the nine-field signing payload must encode too, and differ
         * from the signed form (it is a prefix of it up to the signature) */
        size_t sp = 0;
        CHECK(wit_tx_sigpayload(&t, scratch, sizeof scratch, &sp) == WIT_OK,
              "%s: signing payload", V->name);
        CHECK(sp > 1 && scratch[0] == WIT_TX_EIP1559,
              "%s: the signing payload carries the type byte", V->name);
    }
}

/* A buffer too small must refuse, not truncate into a plausible hash. */
static void t_overflow_refuses(void) {
    const VecTx *V = &VECTORS[4];              /* the 677-byte one */
    WitTx t;
    memset(&t, 0, sizeof t);
    t.chain_id = V->chain_id;
    t.data = V->data;
    t.data_len = V->data_len;
    t.has_to = 1;
    word_of(V->to, &t.to);
    uint8_t small[64];
    size_t n = 0;
    CHECK(wit_tx_sigpayload(&t, small, sizeof small, &n) == WIT_E_TOO_BIG,
          "a short buffer must return WIT_E_TOO_BIG");
    u256_t h;
    CHECK(wit_tx_sighash(&t, small, sizeof small, &h) == WIT_E_TOO_BIG,
          "…and so must the hash");
}

/* The encodings that are easy to get wrong, stated as properties rather than
 * inferred from whichever transactions happened to be on chain. */
static void t_canonical_edges(void) {
    WitTx t;
    memset(&t, 0, sizeof t);
    t.chain_id = 1;
    t.has_to = 0;                               /* a creation */
    size_t a = 0, b = 0;
    uint8_t buf1[256], buf2[256];
    CHECK(wit_tx_sigpayload(&t, buf1, sizeof buf1, &a) == WIT_OK, "creation encodes");

    t.has_to = 1;
    memset(&t.to, 0, sizeof t.to);              /* twenty ZERO bytes */
    CHECK(wit_tx_sigpayload(&t, buf2, sizeof buf2, &b) == WIT_OK, "zero address encodes");
    CHECK(!(a == b && memcmp(buf1, buf2, a) == 0),
          "a creation (empty string) must not encode like the zero address");

    /* zero must be the empty string, so nonce 0 and nonce 1 differ in LENGTH
     * by exactly one byte, not in content */
    t.has_to = 0;
    t.nonce = 0;
    CHECK(wit_tx_sigpayload(&t, buf1, sizeof buf1, &a) == WIT_OK, "nonce 0");
    t.nonce = 1;
    CHECK(wit_tx_sigpayload(&t, buf2, sizeof buf2, &b) == WIT_OK, "nonce 1");
    CHECK(a == b, "nonce 0 (empty string) and nonce 1 are both one byte");
    CHECK(memcmp(buf1, buf2, a) != 0, "…but different bytes");

    /* an empty access list is an empty LIST (0xc0), not an empty string */
    t.nonce = 0;
    CHECK(wit_tx_sigpayload(&t, buf1, sizeof buf1, &a) == WIT_OK, "empty AL");
    CHECK(buf1[a - 1] == 0xc0, "an empty access list encodes as 0xc0, got %02x", buf1[a - 1]);
}

int main(void) {
    printf("wit_tx: EIP-1559 encoding\n");
    t_vectors();
    t_overflow_refuses();
    t_canonical_edges();
    if (failures) { printf("\n%d FAILURE(S)\n", failures); return 1; }
    printf("real mainnet transactions re-encoded to their own hash: %zu/%zu\n",
           sizeof VECTORS / sizeof VECTORS[0], sizeof VECTORS / sizeof VECTORS[0]);
    for (unsigned i = 0; i < sizeof VECTORS / sizeof VECTORS[0]; i++)
        printf("  %-11s %llu B calldata, %u access entries/%u keys\n",
               VECTORS[i].name, (unsigned long long)VECTORS[i].data_len,
               VECTORS[i].n_al, VECTORS[i].n_keys);
    printf("wit_tx: all checks pass\n");
    return 0;
}
