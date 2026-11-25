/* test_mpt_support.h — building real tries, so the proof walk is tested
 * against structures rather than against itself.
 *
 * The builder is separate from the verifier on purpose: it encodes nodes
 * forwards (path -> hex-prefix -> RLP -> keccak) where the verifier decodes
 * them backwards. A shared helper would let one misunderstanding satisfy both.
 * It is still the same author, so the independent anchor matters: the
 * canonical EMPTY trie root, which no part of this tree computes.
 */
#ifndef EITA_TEST_MPT_SUPPORT_H
#define EITA_TEST_MPT_SUPPORT_H

#include <stdint.h>
#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

/* ---- RLP, forwards ---------------------------------------------------- */

/* The long-form length prefix: `base + k` followed by the length in k
 * big-endian bytes, k minimal. Writing one byte unconditionally is wrong the
 * moment a payload passes 255, and that is not an exotic size — a branch node
 * with eight hash children has a 273-byte payload. The truncated version here
 * emitted `f8 11` for that (claiming 17 bytes), which
 * `trietest_secureTrie.json/"jeff"` caught via test_mpt_conformance.c: our
 * root disagreed with the published one. It could never cause a false pass
 * (wit_mpt.c's `node_payload` rejects a list whose length disagrees with its
 * own size) but it did make a whole class of trie unbuildable by the tests. */
static uint32_t t_rlp_long_len(uint8_t *out, uint8_t base, uint32_t n) {
    uint8_t len[4];
    uint32_t k = 0;
    for (int i = 3; i >= 0; i--) {
        uint8_t c = (uint8_t)(n >> (8 * i));
        if (k || c) len[k++] = c;
    }
    out[0] = (uint8_t)(base + k);
    for (uint32_t i = 0; i < k; i++) out[1 + i] = len[i];
    return 1 + k;
}

static uint32_t t_rlp_bytes(uint8_t *out, const uint8_t *p, uint32_t n) {
    if (n == 1 && p[0] <= 0x7f) { out[0] = p[0]; return 1; }
    if (n <= 55) { out[0] = (uint8_t)(0x80 + n); if (n) memcpy(out + 1, p, n); return 1 + n; }
    uint32_t h = t_rlp_long_len(out, 0xb7, n);
    memcpy(out + h, p, n);
    return h + n;
}

static uint32_t t_rlp_wrap_list(uint8_t *out, const uint8_t *body, uint32_t n) {
    if (n <= 55) { out[0] = (uint8_t)(0xc0 + n); memcpy(out + 1, body, n); return 1 + n; }
    uint32_t h = t_rlp_long_len(out, 0xf7, n);
    memcpy(out + h, body, n);
    return h + n;
}

/* ---- nodes ------------------------------------------------------------ */

/* Hex-prefix encode `nibs` nibbles taken from `src` starting at nibble
 * `from`. `leaf` sets the terminator flag. */
static uint32_t t_hp(uint8_t *out, const uint8_t *src, uint32_t from, uint32_t nibs, int leaf) {
    int odd = (int)(nibs & 1u);
    uint32_t flags = (uint32_t)((leaf ? 2u : 0u) | (odd ? 1u : 0u));
    uint32_t n = 0;
    uint32_t cur = 0;
    uint32_t pos = 0;               /* nibble position within `out` */
    out[0] = (uint8_t)(flags << 4);
    pos = odd ? 1u : 2u;
    n = (nibs + pos + 1u) / 2u;
    memset(out + 1, 0, n - 1);
    out[0] = (uint8_t)(flags << 4);
    for (uint32_t i = 0; i < nibs; i++) {
        uint32_t j = from + i;
        uint8_t v = (j & 1u) ? (uint8_t)(src[j >> 1] & 0x0fu) : (uint8_t)(src[j >> 1] >> 4);
        uint32_t k = pos + i;
        if (k & 1u) out[k >> 1] = (uint8_t)(out[k >> 1] | v);
        else        out[k >> 1] = (uint8_t)(out[k >> 1] | (v << 4));
    }
    (void)cur;
    return n;
}

/* A leaf node whose path is the key's nibbles from `from` to the end. */
static uint32_t t_leaf(uint8_t *out, const uint8_t key[32], uint32_t from,
                       const uint8_t *val, uint32_t val_len) {
    uint8_t hp[34], body[128];
    uint32_t hpn = t_hp(hp, key, from, 64u - from, 1);
    uint32_t n = 0;
    n += t_rlp_bytes(body + n, hp, hpn);
    n += t_rlp_bytes(body + n, val, val_len);
    return t_rlp_wrap_list(out, body, n);
}

/* A branch node: `child[i]` non-NULL means a 32-byte hash reference. */
static uint32_t t_branch(uint8_t *out, const uint8_t *child[16],
                         const uint8_t *val, uint32_t val_len) {
    uint8_t body[640];
    uint32_t n = 0;
    for (int i = 0; i < 16; i++) {
        if (child[i]) n += t_rlp_bytes(body + n, child[i], 32);
        else          n += t_rlp_bytes(body + n, NULL, 0);
    }
    n += t_rlp_bytes(body + n, val, val_len);
    return t_rlp_wrap_list(out, body, n);
}

/* A branch all of whose children are empty: 17 x 0x80 plus a header = 18
 * bytes, so a parent stores it INLINE rather than by hash. The only way to
 * reach the embedded-node path in a test — see wit_mpt.c on why a real secure
 * trie cannot produce one. */
static uint32_t t_empty_branch(uint8_t *out) {
    const uint8_t *child[16] = {0};
    return t_branch(out, child, NULL, 0);
}

static void t_keccak(const uint8_t *p, uint32_t n, uint8_t out[32]) {
    eita_keccak256(p, n, out);
}

#endif
