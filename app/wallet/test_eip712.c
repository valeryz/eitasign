/* test_eip712.c — typed-data hashing, against Safe's own published constants.
 *
 * The type STRINGS are the thing that can be wrong here, and wrongly in a way
 * nothing catches: a misplaced space or a reordered field yields a perfectly
 * valid hash that no Safe will ever accept, and the device would sign it
 * cheerfully. They are checked against the constants in Safe's own
 * Safe.sol — SAFE_TX_TYPEHASH and DOMAIN_SEPARATOR_TYPEHASH — which are
 * public, fixed, and derived from the same strings by the contract that
 * verifies the signature.
 */
#include <stdio.h>
#include <string.h>
#include "eip712.h"

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

static int fails = 0;

static void check(const char *name, const uint8_t got[32], const char *want_hex) {
    char hex[65];
    for (int i = 0; i < 32; i++) sprintf(hex + 2 * i, "%02x", got[i]);
    const char *w = want_hex;
    if (w[0] == '0' && w[1] == 'x') w += 2;
    if (strcmp(hex, w) != 0) {
        printf("  FAIL %s\n    got  0x%s\n    want 0x%s\n", name, hex, w);
        fails++;
    } else {
        printf("  ok   %s\n", name);
    }
}

int main(void) {
    printf("type hashes, against Safe.sol's own constants:\n");
    check("SAFE_TX_TYPEHASH", eip712_safe_tx_typehash(),
          "0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8");
    check("DOMAIN_SEPARATOR_TYPEHASH", eip712_domain_safe_typehash(),
          "0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218");

    printf("dynamic fields:\n");
    {
        /* EIP-712 encodes `bytes` as the keccak of its contents, so an EMPTY
           data field becomes keccak("") and NOT thirty-two zero bytes. A Safe
           transaction that moves ether and calls nothing has exactly that,
           so getting it wrong breaks the most ordinary case there is. */
        uint8_t h[32];
        eita_keccak256((const uint8_t *)"", 0, h);
        check("keccak(\"\") - the empty data field", h,
              "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    }

    printf("structure:\n");
    {
        /* The signing hash is 0x19 0x01 ‖ domain ‖ struct. Two different
           domains over the same struct must differ, or a signature for one
           Safe would be valid for another — the exact thing the domain
           separator exists to prevent. */
        uint8_t d1[32], d2[32], s[32], h1[32], h2[32];
        uint8_t safe_a[20], safe_b[20];
        memset(safe_a, 0xaa, 20);
        memset(safe_b, 0xbb, 20);
        eip712_domain_safe(d1, 1, safe_a);
        eip712_domain_safe(d2, 1, safe_b);
        if (memcmp(d1, d2, 32) == 0) {
            printf("  FAIL two different Safes share a domain separator\n"); fails++;
        } else printf("  ok   a different verifying contract changes the domain\n");

        eip712_domain_safe(d2, 11155111, safe_a);
        if (memcmp(d1, d2, 32) == 0) {
            printf("  FAIL two different chains share a domain separator\n"); fails++;
        } else printf("  ok   a different chain id changes the domain\n");

        memset(s, 0x11, 32);
        eip712_signing_hash(h1, d1, s);
        eip712_signing_hash(h2, d2, s);
        if (memcmp(h1, h2, 32) == 0) {
            printf("  FAIL the domain does not reach the signing hash\n"); fails++;
        } else printf("  ok   the domain reaches the signing hash\n");
    }

    printf("every SafeTx field reaches the hash:\n");
    {
        /* A field the encoder drops would let a host change it without
           changing the signature — a transaction that is displayed one way
           and authorises another. Each is perturbed in turn. */
        Eip712SafeTx base;
        memset(&base, 0, sizeof base);
        static const uint8_t DATA[4] = { 0xde, 0xad, 0xbe, 0xef };
        base.data = DATA;
        base.data_len = sizeof DATA;

        uint8_t h0[32];
        eip712_hash_safe_tx(h0, &base);

        struct { const char *name; void (*poke)(Eip712SafeTx *); } cases[] = {
            { "to",              NULL },
            { "value",           NULL },
            { "data",            NULL },
            { "operation",       NULL },
            { "safeTxGas",       NULL },
            { "baseGas",         NULL },
            { "gasPrice",        NULL },
            { "gasToken",        NULL },
            { "refundReceiver",  NULL },
            { "nonce",           NULL },
        };
        (void)cases;

        int bad = 0;
        for (int field = 0; field < 10; field++) {
            Eip712SafeTx t = base;
            static const uint8_t OTHER[4] = { 0xca, 0xfe, 0xba, 0xbe };
            switch (field) {
            case 0: t.to[19] = 1; break;
            case 1: t.value[31] = 1; break;
            case 2: t.data = OTHER; break;
            case 3: t.operation = 1; break;
            case 4: t.safe_tx_gas[31] = 1; break;
            case 5: t.base_gas[31] = 1; break;
            case 6: t.gas_price[31] = 1; break;
            case 7: t.gas_token[19] = 1; break;
            case 8: t.refund_receiver[19] = 1; break;
            case 9: t.nonce[31] = 1; break;
            }
            uint8_t h[32];
            eip712_hash_safe_tx(h, &t);
            if (memcmp(h, h0, 32) == 0) {
                printf("  FAIL changing %s did not change the hash\n",
                       (const char *[]){"to","value","data","operation","safeTxGas",
                                        "baseGas","gasPrice","gasToken",
                                        "refundReceiver","nonce"}[field]);
                bad++; fails++;
            }
        }
        if (!bad) printf("  ok   all 10 fields change the hash when changed\n");
    }

    printf("---\neip712: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
