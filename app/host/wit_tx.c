/* wit_tx.c — a canonical RLP encoder, and the two hashes. wit_tx.h is the
 * design.
 *
 * Every write goes through `put`, which bounds-checks against the caller's
 * capacity and latches an overflow flag rather than truncating. So the
 * failure mode of a transaction too large for the buffer is WIT_E_TOO_BIG,
 * never a short encoding that hashes to something plausible.
 *
 * The one piece of real care is the long-form length. RLP writes `base + k`
 * followed by the length in k big-endian bytes, k minimal — and writing one
 * byte unconditionally is wrong the moment a payload passes 255. That is not
 * exotic here: a transaction with 1 KB of calldata reaches it immediately.
 * (The same slip, in a test helper, is what `ethereum/tests`' published trie
 * roots caught earlier — see test_mpt_support.h. Once is enough.)
 *
 * Twice, in the event. Getting the branch right is not enough if the shift is
 * wider than the type: the first version of `put_long_len` walked bytes 7
 * down to 0 of a `size_t`, which is correct on a 64-bit host and undefined on
 * the 32-bit device, where it emitted six length bytes for a 622-byte payload
 * and nothing on the host could see it. The lesson that generalises is not
 * about RLP at all — a host test says nothing about a width the host does not
 * have.
 */
#include "wit_tx.h"

#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

/* ---- a bounds-checked output cursor ------------------------------------ */

/* `p == NULL` is the MEASURING mode: lengths accumulate and nothing is
 * written. Every list header needs its payload length before the payload, and
 * measuring is how that happens without a second buffer or a memmove. */
typedef struct { uint8_t *p; size_t cap, n; int over; } Buf;

static void put(Buf *b, const uint8_t *src, size_t n) {
    if (b->n + n > b->cap) { b->over = 1; return; }
    if (b->p && n) memcpy(b->p + b->n, src, n);
    b->n += n;
}
static void put1(Buf *b, uint8_t c) { put(b, &c, 1); }

/* ---- canonical RLP ----------------------------------------------------- */

/* `base + k` then the length in k minimal big-endian bytes.
 *
 * The loop is bounded by `sizeof n` and NOT by 8. `n` is a size_t, which is
 * four bytes on the device: shifting it by 56, 48, 40 or 32 is undefined, and
 * undefined here does not mean harmless. RISC-V's srli uses the low five bits
 * of the shift amount, so `n >> 32` reads back as `n >> 0` and the top of the
 * loop starts emitting bytes that are not part of the length -- a 622-byte
 * payload came out as `fd 02 6e 00 00 02 6e` instead of `f9 02 6e`. Clang,
 * given the same loop at -O2, compiles the shift to a trap instruction.
 *
 * So every item with a payload over 55 bytes was encoded with a corrupt
 * length header on the device and correctly on the host, which is why the
 * re-encode cross-check in txdecode.c refused every transaction carrying real
 * calldata while the host's own tests passed. */
static void put_long_len(Buf *b, uint8_t base, size_t n) {
    uint8_t len[sizeof n];
    unsigned k = 0;
    for (int i = (int)sizeof n - 1; i >= 0; i--) {
        uint8_t c = (uint8_t)(n >> (8 * i));
        if (k || c) len[k++] = c;
    }
    put1(b, (uint8_t)(base + k));
    put(b, len, k);
}

static void rlp_str_hdr(Buf *b, size_t n, const uint8_t *first) {
    if (n == 1 && first && first[0] <= 0x7f) return;     /* the byte is itself */
    if (n <= 55) { put1(b, (uint8_t)(0x80 + n)); return; }
    put_long_len(b, 0xb7, n);
}

static void rlp_bytes(Buf *b, const uint8_t *p, size_t n) {
    rlp_str_hdr(b, n, n ? p : NULL);
    put(b, p, n);
}

static void rlp_list_hdr(Buf *b, size_t n) {
    if (n <= 55) { put1(b, (uint8_t)(0xc0 + n)); return; }
    put_long_len(b, 0xf7, n);
}

/* A minimal big-endian integer. Zero is the EMPTY STRING, not a zero byte. */
static void rlp_u64(Buf *b, uint64_t v) {
    uint8_t be[8];
    unsigned k = 0;
    for (int i = 7; i >= 0; i--) {
        uint8_t c = (uint8_t)(v >> (8 * i));
        if (k || c) be[k++] = c;
    }
    rlp_bytes(b, be, k);
}

static void rlp_u256(Buf *b, const u256_t *v) {
    uint8_t be[32];
    for (int i = 0; i < 4; i++) {
        uint64_t w = v->limb[3 - i];
        for (int j = 0; j < 8; j++) be[i * 8 + j] = (uint8_t)(w >> (56 - 8 * j));
    }
    unsigned i = 0;
    while (i < 32 && be[i] == 0) i++;
    rlp_bytes(b, be + i, 32 - i);
}

/* A 32-byte word with its leading zeros KEPT: an access-list storage key is a
 * fixed-width 32-byte string, not an integer. r and s likewise. */
static void rlp_word32(Buf *b, const u256_t *v) {
    uint8_t be[32];
    for (int i = 0; i < 4; i++) {
        uint64_t w = v->limb[3 - i];
        for (int j = 0; j < 8; j++) be[i * 8 + j] = (uint8_t)(w >> (56 - 8 * j));
    }
    rlp_bytes(b, be, 32);
}

/* An address: twenty bytes, or the empty string when absent (a creation). */
static void rlp_addr(Buf *b, const u256_t *a, int present) {
    if (!present) { rlp_bytes(b, NULL, 0); return; }
    uint8_t be[20];
    uint64_t l0 = a->limb[0], l1 = a->limb[1], l2 = a->limb[2] & 0xFFFFFFFFu;
    for (int i = 0; i < 4; i++) be[i]      = (uint8_t)(l2 >> (24 - 8 * i));
    for (int i = 0; i < 8; i++) be[4 + i]  = (uint8_t)(l1 >> (56 - 8 * i));
    for (int i = 0; i < 8; i++) be[12 + i] = (uint8_t)(l0 >> (56 - 8 * i));
    rlp_bytes(b, be, 20);
}

/* ---- the payload ------------------------------------------------------- */

/* The access list: a list of [address, [key, …]]. Encoded twice — once to
 * measure and once to emit — which is what lets the outer list header be
 * written before the payload without a second buffer or a memmove. */
static void emit_access(const WitTx *t, Buf *b) {
    for (uint32_t i = 0; i < t->n_access; i++) {
        const WitAccessEntry *e = &t->access[i];
        Buf keys = { NULL, (size_t)-1, 0, 0 };              /* measure */
        for (uint32_t k = 0; k < e->n_keys; k++)
            rlp_word32(&keys, &t->access_keys[e->key_first + k]);
        Buf ent = { NULL, (size_t)-1, 0, 0 };
        rlp_addr(&ent, &e->address, 1);
        rlp_list_hdr(&ent, keys.n);
        size_t inner = ent.n + keys.n;

        rlp_list_hdr(b, inner);
        rlp_addr(b, &e->address, 1);
        rlp_list_hdr(b, keys.n);
        for (uint32_t k = 0; k < e->n_keys; k++)
            rlp_word32(b, &t->access_keys[e->key_first + k]);
    }
}

/* The nine or twelve items, in order. `sig` adds y_parity, r and s. */
static void emit_items(const WitTx *t, Buf *b, int sig,
                       uint64_t y, const u256_t *r, const u256_t *s) {
    rlp_u64(b, t->chain_id);
    rlp_u64(b, t->nonce);
    rlp_u256(b, &t->max_priority_fee);
    rlp_u256(b, &t->max_fee);
    rlp_u64(b, t->gas_limit);
    rlp_addr(b, &t->to, t->has_to);
    rlp_u256(b, &t->value);
    rlp_bytes(b, t->data, (size_t)t->data_len);

    Buf al = { NULL, (size_t)-1, 0, 0 };
    emit_access(t, &al);
    rlp_list_hdr(b, al.n);
    emit_access(t, b);

    if (sig) { rlp_u64(b, y); rlp_u256(b, r); rlp_u256(b, s); }
}

static WitStatus encode(const WitTx *t, int sig, uint64_t y, const u256_t *r,
                        const u256_t *s, uint8_t *out, size_t cap, size_t *len) {
    /* measure the payload, so the list header can be written first */
    Buf m = { NULL, (size_t)-1, 0, 0 };
    emit_items(t, &m, sig, y, r, s);

    Buf b = { out, cap, 0, 0 };
    put1(&b, WIT_TX_EIP1559);
    rlp_list_hdr(&b, m.n);
    emit_items(t, &b, sig, y, r, s);
    if (b.over) return WIT_E_TOO_BIG;
    *len = b.n;
    return WIT_OK;
}

WitStatus wit_tx_sigpayload(const WitTx *t, uint8_t *out, size_t cap, size_t *len) {
    return encode(t, 0, 0, NULL, NULL, out, cap, len);
}

WitStatus wit_tx_signed(const WitTx *t, uint64_t y_parity, const u256_t *r,
                        const u256_t *s, uint8_t *out, size_t cap, size_t *len) {
    return encode(t, 1, y_parity, r, s, out, cap, len);
}

static void hash_of(const uint8_t *p, size_t n, u256_t *out) {
    uint8_t h[32];
    eita_keccak256(p, n, h);
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *q = h + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | q[j];
        out->limb[i] = w;
    }
}

WitStatus wit_tx_sighash(const WitTx *t, uint8_t *scratch, size_t cap, u256_t *out) {
    size_t n = 0;
    WitStatus st = wit_tx_sigpayload(t, scratch, cap, &n);
    if (st) return st;
    hash_of(scratch, n, out);
    return WIT_OK;
}

WitStatus wit_tx_hash(const WitTx *t, uint64_t y_parity, const u256_t *r,
                      const u256_t *s, uint8_t *scratch, size_t cap, u256_t *out) {
    size_t n = 0;
    WitStatus st = wit_tx_signed(t, y_parity, r, s, scratch, cap, &n);
    if (st) return st;
    hash_of(scratch, n, out);
    return WIT_OK;
}

WitStatus wit_tx_crosscheck(const WitTx *t, const uint8_t *raw, uint32_t raw_len,
                            uint8_t *scratch, size_t cap) {
    size_t n = 0;
    WitStatus st = wit_tx_sigpayload(t, scratch, cap, &n);
    if (st) return st;
    if (n != (size_t)raw_len) return WIT_E_TX_MISMATCH;
    return memcmp(scratch, raw, n) == 0 ? WIT_OK : WIT_E_TX_MISMATCH;
}
