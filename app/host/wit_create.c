/* wit_create.c — the two creation-address derivations. wit_create.h is the
 * design; this is 90 lines of hashing with one consensus-critical subtlety.
 *
 * That subtlety is the RLP integer. `rlp([sender, nonce])` encodes the nonce
 * minimally: 0 is the EMPTY STRING (0x80), not a zero byte; 1..0x7f is the
 * bare byte; anything larger is 0x80+len followed by big-endian bytes with no
 * leading zero. Getting it wrong shifts every derived address, silently, and
 * the display would name the wrong contract — so it is tested against real
 * mainnet deployments at nonce 0, 218 (the first case needing 0x81) and 1378
 * (the first needing two bytes).
 */
#include "wit_create.h"

#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

/* 20-byte address from the low 160 bits of a word, big-endian.
 *
 * The `& 0xFFFFFFFFu` is redundant — the shift loop below reads only bits 0-31
 * of that limb, and `limb[3]` is not read at all — so removing it changes
 * nothing, which is why the mutation harness reports it unobservable. It stays
 * because it states the intent: an address is 160 bits, and a word handed to
 * us need not have clean bits above that (a raw stack slot does not). Someone
 * widening the loop without it would silently start reading them. */
static void addr_be20(const u256_t *a, uint8_t out[20]) {
    uint64_t l0 = a->limb[0], l1 = a->limb[1], l2 = a->limb[2] & 0xFFFFFFFFu;
    for (int i = 0; i < 4; i++) out[i]      = (uint8_t)(l2 >> (24 - 8 * i));
    for (int i = 0; i < 8; i++) out[4 + i]  = (uint8_t)(l1 >> (56 - 8 * i));
    for (int i = 0; i < 8; i++) out[12 + i] = (uint8_t)(l0 >> (56 - 8 * i));
}

static void u256_be32(const u256_t *v, uint8_t out[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t w = v->limb[3 - i];
        for (int j = 0; j < 8; j++) out[i * 8 + j] = (uint8_t)(w >> (56 - 8 * j));
    }
}

/* The low 160 bits of a 32-byte hash, as the engine represents an address. */
static void addr_from_hash(const uint8_t h[32], u256_t *out) {
    uint64_t l0 = 0, l1 = 0, l2 = 0;
    for (int i = 0; i < 8; i++) l0 = (l0 << 8) | h[24 + i];
    for (int i = 0; i < 8; i++) l1 = (l1 << 8) | h[16 + i];
    for (int i = 0; i < 4; i++) l2 = (l2 << 8) | h[12 + i];
    out->limb[0] = l0; out->limb[1] = l1; out->limb[2] = l2; out->limb[3] = 0;
}

void wit_create_address(const u256_t *sender, uint64_t nonce, u256_t *out) {
    uint8_t buf[1 + 1 + 20 + 1 + 8];      /* list header, 0x94, addr, int */
    uint32_t n = 0;
    uint8_t body[20 + 1 + 8 + 1];
    uint32_t b = 0;

    body[b++] = 0x94;                      /* a 20-byte string */
    addr_be20(sender, body + b);
    b += 20;

    if (nonce == 0) {
        body[b++] = 0x80;                  /* the EMPTY STRING, not a zero byte */
    } else if (nonce <= 0x7f) {
        body[b++] = (uint8_t)nonce;        /* bare byte, no prefix */
    } else {
        uint8_t be[8];
        uint32_t k = 0;
        for (int i = 7; i >= 0; i--) {
            uint8_t c = (uint8_t)(nonce >> (8 * i));
            if (k || c) be[k++] = c;       /* no leading zero */
        }
        body[b++] = (uint8_t)(0x80 + k);
        for (uint32_t i = 0; i < k; i++) body[b++] = be[i];
    }

    /* The payload is at most 21 + 9 = 30 bytes, so the list header is always
     * the short form and never needs a length of its own. */
    buf[n++] = (uint8_t)(0xc0 + b);
    memcpy(buf + n, body, b);
    n += b;

    uint8_t h[32];
    eita_keccak256(buf, n, h);
    addr_from_hash(h, out);
}

void wit_create2_address(const u256_t *sender, const u256_t *salt,
                         const uint8_t *initcode, uint64_t len, u256_t *out) {
    uint8_t ic[32];
    eita_keccak256(len ? initcode : (const uint8_t *)"", (size_t)len, ic);

    uint8_t buf[1 + 20 + 32 + 32];
    buf[0] = 0xff;
    addr_be20(sender, buf + 1);
    u256_be32(salt, buf + 21);
    memcpy(buf + 53, ic, 32);

    uint8_t h[32];
    eita_keccak256(buf, sizeof buf, h);
    addr_from_hash(h, out);
}

WitStatus wit_describe_deployment(WitDeployment *d, int kind,
                                  const u256_t *deployer, uint64_t nonce,
                                  const u256_t *salt, const u256_t *value,
                                  const uint8_t *initcode, uint64_t initcode_len) {
    if (kind != WIT_CREATE && kind != WIT_CREATE2) return WIT_E_FORK;
    memset(d, 0, sizeof *d);
    d->kind = kind;
    d->deployer = *deployer;
    d->value = *value;
    d->initcode_len = initcode_len;

    uint8_t ic[32];
    eita_keccak256(initcode_len ? initcode : (const uint8_t *)"",
                   (size_t)initcode_len, ic);
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *p = ic + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        d->initcode_hash.limb[i] = w;
    }

    if (kind == WIT_CREATE) {
        d->nonce = nonce;
        wit_create_address(deployer, nonce, &d->address);
    } else {
        d->salt = *salt;
        wit_create2_address(deployer, salt, initcode, initcode_len, &d->address);
    }
    d->constructor_evaluated = 0;      /* see wit_create.h — never silently 1 */
    return WIT_OK;
}
