/* sha512.c — SHA-512 and HMAC-SHA512 (FIPS 180-4, RFC 2104). */
#include "sha512.h"
#include <string.h>

static const uint64_t K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (64 - (n))))
#define S0(x) (ROR(x,28) ^ ROR(x,34) ^ ROR(x,39))
#define S1(x) (ROR(x,14) ^ ROR(x,18) ^ ROR(x,41))
#define s0(x) (ROR(x, 1) ^ ROR(x, 8) ^ ((x) >> 7))
#define s1(x) (ROR(x,19) ^ ROR(x,61) ^ ((x) >> 6))
#define CH(x,y,z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))

static uint64_t be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) | ((uint64_t)p[2] << 40)
         | ((uint64_t)p[3] << 32) | ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16)
         | ((uint64_t)p[6] <<  8) |  (uint64_t)p[7];
}
static void put64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}

static void block(Sha512 *s, const uint8_t *p) {
    uint64_t w[80];
    for (int i = 0; i < 16; i++) w[i] = be64(p + 8 * i);
    for (int i = 16; i < 80; i++) w[i] = s1(w[i-2]) + w[i-7] + s0(w[i-15]) + w[i-16];
    uint64_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3];
    uint64_t e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
    for (int i = 0; i < 80; i++) {
        uint64_t t1 = h + S1(e) + CH(e,f,g) + K[i] + w[i];
        uint64_t t2 = S0(a) + MAJ(a,b,c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
    s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

void sha512_init(Sha512 *s) {
    s->h[0] = 0x6a09e667f3bcc908ULL; s->h[1] = 0xbb67ae8584caa73bULL;
    s->h[2] = 0x3c6ef372fe94f82bULL; s->h[3] = 0xa54ff53a5f1d36f1ULL;
    s->h[4] = 0x510e527fade682d1ULL; s->h[5] = 0x9b05688c2b3e6c1fULL;
    s->h[6] = 0x1f83d9abfb41bd6bULL; s->h[7] = 0x5be0cd19137e2179ULL;
    s->len = 0; s->buf_len = 0;
}

void sha512_update(Sha512 *s, const uint8_t *p, uint64_t n) {
    s->len += n;
    while (n) {
        uint32_t want = SHA512_BLOCK - s->buf_len;
        uint32_t take = (n < (uint64_t)want) ? (uint32_t)n : want;
        memcpy(s->buf + s->buf_len, p, take);
        s->buf_len += take; p += take; n -= take;
        if (s->buf_len == SHA512_BLOCK) { block(s, s->buf); s->buf_len = 0; }
    }
}

void sha512_final(Sha512 *s, uint8_t out[SHA512_DIGEST]) {
    /* 0x80, zeros, then the message length in bits as a 128-bit big-endian
       count. Written directly into the block buffer rather than by calling
       `sha512_update`, which would count the padding as message bytes. */
    uint64_t bits = s->len * 8;
    uint32_t i = s->buf_len;
    s->buf[i++] = 0x80;
    if (i > 112) {                       /* no room left for the length field */
        memset(s->buf + i, 0, SHA512_BLOCK - i);
        block(s, s->buf);
        i = 0;
    }
    memset(s->buf + i, 0, 112 - i);
    memset(s->buf + 112, 0, 8);          /* high half: never 2^61 bytes here */
    put64(s->buf + 120, bits);
    block(s, s->buf);
    for (int j = 0; j < 8; j++) put64(out + 8 * j, s->h[j]);
}

void sha512(const uint8_t *p, uint64_t n, uint8_t out[SHA512_DIGEST]) {
    Sha512 s; sha512_init(&s); sha512_update(&s, p, n); sha512_final(&s, out);
}

void hmac_sha512(const uint8_t *key, uint64_t key_len,
                 const uint8_t *msg, uint64_t msg_len,
                 uint8_t out[SHA512_DIGEST]) {
    uint8_t k[SHA512_BLOCK];
    uint8_t inner[SHA512_DIGEST];
    Sha512 s;

    memset(k, 0, sizeof k);
    if (key_len > SHA512_BLOCK) sha512(key, key_len, k);
    else memcpy(k, key, (size_t)key_len);

    uint8_t pad[SHA512_BLOCK];
    for (int i = 0; i < SHA512_BLOCK; i++) pad[i] = k[i] ^ 0x36;
    sha512_init(&s); sha512_update(&s, pad, SHA512_BLOCK);
    sha512_update(&s, msg, msg_len); sha512_final(&s, inner);

    for (int i = 0; i < SHA512_BLOCK; i++) pad[i] = k[i] ^ 0x5c;
    sha512_init(&s); sha512_update(&s, pad, SHA512_BLOCK);
    sha512_update(&s, inner, SHA512_DIGEST); sha512_final(&s, out);

    /* The HMAC key is derived material; do not leave it on the stack. */
    memset(k, 0, sizeof k);
    memset(pad, 0, sizeof pad);
    memset(inner, 0, sizeof inner);
}
