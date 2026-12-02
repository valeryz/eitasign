/* wallet_selftest.c — the signing core's vectors, ON THE TARGET.
 *
 * The host tests (test_sha512, test_bip32, test_sign, test_wallet) are the
 * real suite. This runs a subset of the same published vectors on the board,
 * because the thing most likely to be wrong on a 32-bit target is not the
 * logic — it is libsecp256k1's field and scalar arithmetic, which uses an
 * entirely different backend here (`field_10x26` and `scalar_8x32`) than on
 * the 64-bit host (`field_5x52`, `scalar_4x64`). The host suite cannot
 * exercise that code at all.
 *
 * Same shape as the engine's `eita_selftest`: a bitmask, no allocator, and the
 * check names owned here so no caller can print a stale list.
 */
#include <stdint.h>
#include <string.h>
#include "wallet.h"
#include "bip32.h"
#include "sign.h"
#include "sha512.h"

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

static int eq(const uint8_t *a, const uint8_t *b, uint32_t n) {
    return memcmp(a, b, n) == 0;
}

/* EIP-155's worked example. The signing hash is CHECKED, not assumed: the
   first probe recomputes it from the signing data, so a transcription slip
   in either constant fails here rather than becoming the thing the signer is
   held to. */
static const uint8_t SIG_DATA[] = {
    0xec,0x09,0x85,0x04,0xa8,0x17,0xc8,0x00,0x82,0x52,0x08,0x94,
    0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,
    0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,0x35,
    0x88,0x0d,0xe0,0xb6,0xb3,0xa7,0x64,0x00,0x00,0x80,0x01,0x80,0x80
};
static const uint8_t SIG_HASH[32] = {
    0xda,0xf5,0xa7,0x79,0xae,0x97,0x2f,0x97,0x21,0x97,0x30,0x3d,0x7b,0x57,0x47,0x46,
    0xc7,0xef,0x83,0xea,0xda,0xc0,0xf2,0x79,0x1a,0xd2,0x3d,0xb9,0x2e,0x4c,0x8e,0x53
};
static const uint8_t KEY46[32] = {
    0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,
    0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46,0x46
};
static const uint8_t WANT_R[32] = {
    0x28,0xef,0x61,0x34,0x0b,0xd9,0x39,0xbc,0x21,0x95,0xfe,0x53,0x75,0x67,0x86,0x60,
    0x03,0xe1,0xa1,0x5d,0x3c,0x71,0xff,0x63,0xe1,0x59,0x06,0x20,0xaa,0x63,0x62,0x76
};
static const uint8_t WANT_S[32] = {
    0x67,0xcb,0xe9,0xd8,0x99,0x7f,0x76,0x1a,0xec,0xb7,0x03,0x30,0x4b,0x38,0x00,0xcc,
    0xf5,0x55,0xc9,0xf3,0xdc,0x64,0x21,0x4b,0x29,0x7f,0xb1,0x96,0x6a,0x3b,0x6d,0x83
};
/* The address of KEY46, and of k=1 (the generator's own address). */
static const uint8_t ADDR46[20] = {
    0x9d,0x8a,0x62,0xf6,0x56,0xa8,0xd1,0x61,0x5c,0x12,
    0x94,0xfd,0x71,0xe9,0xcf,0xb3,0xe4,0x85,0x5a,0x4f
};
static const uint8_t KEY1[32] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1
};
static const uint8_t ADDR1[20] = {
    0x7e,0x5f,0x45,0x52,0x09,0x1a,0x69,0x12,0x5d,0x5d,
    0xfc,0xb7,0xb8,0xc2,0x65,0x90,0x29,0x39,0x5b,0xdf
};

/* BIP-32 official test vector 1: seed 000102...0f, master key and chain code.
   Exercises HMAC-SHA512 on the target, which the engine's own self-test does
   not touch (it has sha256 and keccak, not sha512). */
static const uint8_t V1_SEED[16] = {
    0,1,2,3,4,5,6,7,8,9,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
};
static const uint8_t V1_KEY[32] = {
    0xe8,0xf3,0x2e,0x72,0x3d,0xec,0xf4,0x05,0x1a,0xef,0xac,0x8e,0x2c,0x93,0xc9,0xc5,
    0xb2,0x14,0x31,0x38,0x17,0xcd,0xb0,0x1a,0x14,0x94,0xb9,0x17,0xc8,0x43,0x6b,0x35
};
static const uint8_t V1_CHAIN[32] = {
    0x87,0x3d,0xff,0x81,0xc0,0x2f,0x52,0x56,0x23,0xfd,0x1f,0xe5,0x16,0x7e,0xac,0x3a,
    0x55,0xa0,0x49,0xde,0x3d,0x31,0x4b,0xb4,0x2e,0xe2,0x27,0xff,0xed,0x37,0xd5,0x08
};

const char *wallet_selftest_check(unsigned i) {
    static const char *const names[] = {
        "keccak(sigdata)", "sign r", "sign s", "recid==0",
        "deterministic", "addr(key46)", "addr(k=1)",
        "bip32 master key", "bip32 chaincode", "hmac-sha512",
        "sign@path recovers",
    };
    return i < sizeof names / sizeof names[0] ? names[i] : (const char *)0;
}

/** Returns 0, or a bitmask of the checks that failed (bit k = check k). */
uint32_t wallet_selftest(void) {
    uint32_t bad = 0;
    uint8_t h[32];

    /* 0: the vector against itself. */
    eita_keccak256(SIG_DATA, sizeof SIG_DATA, h);
    if (!eq(h, SIG_HASH, 32)) {
        /* Everything below signs this hash, so a mismatch here would make the
           rest meaningless rather than merely failing. Report and stop. */
        return 1u << 0;
    }

    /* 1-3: the published signature. */
    EthSig sig;
    if (eth_sign_hash(&sig, SIG_HASH, KEY46) != SIGN_OK) {
        bad |= (1u << 1) | (1u << 2) | (1u << 3);
    } else {
        if (!eq(sig.r, WANT_R, 32)) bad |= 1u << 1;
        if (!eq(sig.s, WANT_S, 32)) bad |= 1u << 2;
        if (sig.recid != 0)         bad |= 1u << 3;
    }

    /* 4: RFC 6979 — the same hash and key twice must be bit-identical. On a
       device with no entropy it can trust across a reset, a nonce that varied
       would leak the key. */
    {
        EthSig a, b;
        if (eth_sign_hash(&a, SIG_HASH, KEY46) != SIGN_OK ||
            eth_sign_hash(&b, SIG_HASH, KEY46) != SIGN_OK ||
            memcmp(&a, &b, sizeof a) != 0) bad |= 1u << 4;
    }

    /* 5-6: addresses, which exercise point multiplication and keccak. */
    {
        uint8_t a[20];
        if (bip32_eth_address(a, KEY46) != BIP32_OK || !eq(a, ADDR46, 20)) bad |= 1u << 5;
        if (bip32_eth_address(a, KEY1) != BIP32_OK || !eq(a, ADDR1, 20))   bad |= 1u << 6;
    }

    /* 7-8: BIP-32 vector 1's master key and chain code. */
    {
        Bip32Key root;
        if (bip32_master(&root, V1_SEED, sizeof V1_SEED) != BIP32_OK) {
            bad |= (1u << 7) | (1u << 8);
        } else {
            if (!eq(root.key, V1_KEY, 32))     bad |= 1u << 7;
            if (!eq(root.chain, V1_CHAIN, 32)) bad |= 1u << 8;
        }
    }

    /* 9: HMAC-SHA512 against RFC 4231 case 2, whose key is short and whose
       message is longer than nothing — enough to catch a broken block loop. */
    {
        static const uint8_t want[64] = {
            0x16,0x4b,0x7a,0x7b,0xfc,0xf8,0x19,0xe2,0xe3,0x95,0xfb,0xe7,0x3b,0x56,0xe0,0xa3,
            0x87,0xbd,0x64,0x22,0x2e,0x83,0x1f,0xd6,0x10,0x27,0x0c,0xd7,0xea,0x25,0x05,0x54,
            0x97,0x58,0xbf,0x75,0xc0,0x5a,0x99,0x4a,0x6d,0x03,0x4f,0x65,0xf8,0xf0,0xe6,0xfd,
            0xca,0xea,0xb1,0xa3,0x4d,0x4a,0x6b,0x4b,0x63,0x6e,0x07,0x0a,0x38,0xbc,0xe7,0x37
        };
        uint8_t got[64];
        hmac_sha512((const uint8_t *)"Jefe", 4,
                    (const uint8_t *)"what do ya want for nothing?", 28, got);
        if (!eq(got, want, 64)) bad |= 1u << 9;
    }

    /* 10: the firmware surface end to end — sign at a path, and check the
       signature's r against signing the same hash with the key derived at that
       path directly. Ties wallet_sign to the derivation it claims to use. */
    {
        uint8_t seed[32];
        for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(i + 1);
        const uint32_t path[5] = { 44u | BIP32_HARDENED, 60u | BIP32_HARDENED,
                                   0u | BIP32_HARDENED, 0u, 0u };
        uint8_t r[32], s[32], recid;
        Bip32Key root, leaf;
        EthSig direct;
        if (wallet_sign(r, s, &recid, seed, sizeof seed, path, 5, SIG_HASH) != WALLET_OK ||
            bip32_master(&root, seed, sizeof seed) != BIP32_OK ||
            bip32_derive(&leaf, &root, path, 5) != BIP32_OK ||
            eth_sign_hash(&direct, SIG_HASH, leaf.key) != SIGN_OK ||
            !eq(r, direct.r, 32) || !eq(s, direct.s, 32) || recid != direct.recid) {
            bad |= 1u << 10;
        }
        memset(&root, 0, sizeof root);
        memset(&leaf, 0, sizeof leaf);
    }

    return bad;
}
