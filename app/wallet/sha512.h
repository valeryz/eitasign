/* sha512.h — SHA-512, for BIP32's HMAC.
 *
 * Here because BIP32 key derivation is defined in terms of HMAC-SHA512 and
 * nothing else in this tree needs SHA-512: the engine carries keccak (for
 * addresses and tx hashes), sha256 and ripemd160 for the precompiles, but not
 * this one. Freestanding C, no allocation, same shape as the engine's
 * lean/c/sha256.c so a reader can compare them.
 */
#ifndef EITA_WALLET_SHA512_H
#define EITA_WALLET_SHA512_H
#include <stdint.h>

#define SHA512_DIGEST 64
#define SHA512_BLOCK  128

typedef struct {
    uint64_t h[8];
    uint64_t len;                  /* total message bytes */
    uint8_t  buf[SHA512_BLOCK];
    uint32_t buf_len;
} Sha512;

void sha512_init(Sha512 *s);
void sha512_update(Sha512 *s, const uint8_t *p, uint64_t n);
void sha512_final(Sha512 *s, uint8_t out[SHA512_DIGEST]);
void sha512(const uint8_t *p, uint64_t n, uint8_t out[SHA512_DIGEST]);

/* HMAC-SHA512 (RFC 2104). `key` of any length; keys over 128 bytes are hashed
   first, as the construction requires. */
void hmac_sha512(const uint8_t *key, uint64_t key_len,
                 const uint8_t *msg, uint64_t msg_len,
                 uint8_t out[SHA512_DIGEST]);
#endif
