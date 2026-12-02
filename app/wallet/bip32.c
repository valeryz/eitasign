/* bip32.c — BIP-32 CKDpriv, and the Ethereum address of a private key. */
#include "bip32.h"
#include "sha512.h"
#include <string.h>
#include <stddef.h>
#include "secp256k1.h"

/* keccak256, from the engine (lean/c/keccak.c) — the same implementation the
   EVM uses for KECCAK256 and for transaction hashing. One owner.
 *
 * `size_t`, not `uint64_t`: the engine declares it that way, and on this
 * target size_t is 32 bits. Declaring it wider here would be an ILP32 ABI
 * mismatch that links cleanly on the 64-bit host and passes a garbage length
 * on the device — the same shape as the EvmCallbacks pointer-width bug. */
void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

/* A context is needed for every secp256k1 call. Built once, lazily: on the
   device this is a static 32-byte-aligned scratch area rather than a malloc,
   and the signing context is created by the caller at startup. */
static secp256k1_context *ctx(void) {
    static secp256k1_context *c = 0;
    if (!c) c = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    return c;
}

static void put32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}

Bip32Status bip32_master(Bip32Key *out, const uint8_t *seed, uint32_t seed_len) {
    /* BIP-32: "the seed must be between 128 and 512 bits". A shorter seed is
       refused rather than stretched: stretching would make a weak root look
       like a strong one. */
    if (seed_len < 16 || seed_len > 64) return BIP32_E_SEED_LEN;
    uint8_t I[SHA512_DIGEST];
    hmac_sha512((const uint8_t *)"Bitcoin seed", 12, seed, seed_len, I);
    /* IL is the key, IR the chain code. Reject IL = 0 or IL >= n, which
       `secp256k1_ec_seckey_verify` decides for us. */
    if (!secp256k1_ec_seckey_verify(ctx(), I)) {
        memset(I, 0, sizeof I);
        return BIP32_E_INVALID_KEY;
    }
    memcpy(out->key, I, BIP32_KEY_LEN);
    memcpy(out->chain, I + 32, BIP32_CHAIN_LEN);
    out->depth = 0;
    memset(I, 0, sizeof I);
    return BIP32_OK;
}

Bip32Status bip32_child(Bip32Key *out, const Bip32Key *parent, uint32_t index) {
    if (parent->depth >= BIP32_MAX_DEPTH) return BIP32_E_DEPTH;

    uint8_t data[1 + 65 + 4];
    uint32_t n = 0;

    if (index & BIP32_HARDENED) {
        /* Hardened: 0x00 || ser256(kpar) || ser32(i). The leading zero is what
           makes the hardened and non-hardened inputs impossible to confuse —
           a 33-byte serialised point never starts with 0x00. */
        data[0] = 0x00;
        memcpy(data + 1, parent->key, 32);
        n = 33;
    } else {
        /* Non-hardened: serP(point(kpar)) || ser32(i) — the COMPRESSED point. */
        secp256k1_pubkey pk;
        if (!secp256k1_ec_pubkey_create(ctx(), &pk, parent->key)) return BIP32_E_PUBKEY;
        size_t len = 33;
        if (!secp256k1_ec_pubkey_serialize(ctx(), data, &len, &pk,
                                           SECP256K1_EC_COMPRESSED)) return BIP32_E_PUBKEY;
        n = 33;
    }
    put32be(data + n, index);
    n += 4;

    uint8_t I[SHA512_DIGEST];
    hmac_sha512(parent->chain, BIP32_CHAIN_LEN, data, n, I);

    /* child = parse256(IL) + kpar (mod n). `tweak_add` returns 0 exactly when
       BIP-32 says to skip this index: IL >= n, or the sum is zero. */
    uint8_t k[32];
    memcpy(k, parent->key, 32);
    int ok = secp256k1_ec_seckey_tweak_add(ctx(), k, I);

    if (ok) {
        memcpy(out->key, k, BIP32_KEY_LEN);
        memcpy(out->chain, I + 32, BIP32_CHAIN_LEN);
        out->depth = (uint8_t)(parent->depth + 1);
    }
    memset(I, 0, sizeof I);
    memset(k, 0, sizeof k);
    memset(data, 0, sizeof data);
    return ok ? BIP32_OK : BIP32_E_INVALID_KEY;
}

Bip32Status bip32_derive(Bip32Key *out, const Bip32Key *root,
                         const uint32_t *path, uint32_t n) {
    Bip32Key cur = *root;
    for (uint32_t i = 0; i < n; i++) {
        Bip32Key next;
        Bip32Status st = bip32_child(&next, &cur, path[i]);
        if (st != BIP32_OK) { memset(&cur, 0, sizeof cur); return st; }
        memset(&cur, 0, sizeof cur);
        cur = next;
        memset(&next, 0, sizeof next);
    }
    *out = cur;
    memset(&cur, 0, sizeof cur);
    return BIP32_OK;
}

Bip32Status bip32_parse_path(const char *s, uint32_t *path, uint32_t cap, uint32_t *n) {
    *n = 0;
    if (!s) return BIP32_E_PATH;
    /* The leading "m" is REQUIRED, not optional: this accepts one canonical
       spelling so that two different strings cannot name the same key. The
       signing path itself comes in as binary over the APDU, so nothing is
       lost by being strict here. */
    if (s[0] != 'm' && s[0] != 'M') return BIP32_E_PATH;
    s++;
    if (*s == '\0') return BIP32_OK;          /* "m" alone is the root */
    if (*s != '/') return BIP32_E_PATH;
    while (*s == '/') {
        s++;
        if (*s < '0' || *s > '9') return BIP32_E_PATH;   /* "m//0" and a trailing "/" */
        uint64_t v = 0;
        while (*s >= '0' && *s <= '9') {
            v = v * 10 + (uint64_t)(*s - '0');
            if (v > 0x7fffffffULL) return BIP32_E_PATH;   /* index must fit 31 bits */
            s++;
        }
        uint32_t idx = (uint32_t)v;
        if (*s == '\'' || *s == 'h' || *s == 'H') { idx |= BIP32_HARDENED; s++; }
        if (*n >= cap) return BIP32_E_DEPTH;
        path[(*n)++] = idx;
    }
    return (*s == '\0') ? BIP32_OK : BIP32_E_PATH;
}

Bip32Status bip32_pubkey_uncompressed(uint8_t out[65], const uint8_t key[32]) {
    secp256k1_pubkey pk;
    if (!secp256k1_ec_pubkey_create(ctx(), &pk, key)) return BIP32_E_PUBKEY;
    size_t len = 65;
    if (!secp256k1_ec_pubkey_serialize(ctx(), out, &len, &pk,
                                        SECP256K1_EC_UNCOMPRESSED)) return BIP32_E_PUBKEY;
    return (len == 65) ? BIP32_OK : BIP32_E_PUBKEY;
}

Bip32Status bip32_eth_address(uint8_t out[20], const uint8_t key[32]) {
    uint8_t pub[65];
    Bip32Status st = bip32_pubkey_uncompressed(pub, key);
    if (st != BIP32_OK) return st;
    /* The address is the low 20 bytes of keccak256 over the 64 coordinate
       bytes — the 0x04 prefix is NOT hashed. Hashing all 65 is the classic
       way to get a plausible-looking wrong address. */
    uint8_t h[32];
    eita_keccak256(pub + 1, 64, h);
    memcpy(out, h + 12, 20);
    memset(pub, 0, sizeof pub);
    return BIP32_OK;
}
