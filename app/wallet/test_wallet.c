/* test_wallet.c — the firmware-facing surface.
 *
 * The properties here are the ones the two-function shape exists to provide,
 * so they are worth testing rather than assuming:
 *
 *   - the address at a path agrees with deriving it the long way
 *   - a signature made at a path recovers to the address at that path, which
 *     is the only check that ties "what the screen showed" to "what signed"
 *   - a bad path or seed refuses rather than returning a zero address that a
 *     caller might display
 */
#include <stdio.h>
#include <string.h>
#include "wallet.h"
#include "bip32.h"
#include "sign.h"
#include "secp256k1.h"
#include "secp256k1_recovery.h"

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

static int fails = 0;

static void hex(const uint8_t *p, int n, char *out) {
    for (int i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", p[i]);
}

/* Recover the signer's address from (hash, r, s, recid) — an independent route
   to the address, through code the wallet does not use for signing. */
static int recover_addr(uint8_t out[20], const uint8_t hash[32],
                        const uint8_t r[32], const uint8_t s[32], uint8_t recid) {
    secp256k1_context *c = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    uint8_t compact[64];
    memcpy(compact, r, 32);
    memcpy(compact + 32, s, 32);
    secp256k1_ecdsa_recoverable_signature sig;
    if (!secp256k1_ecdsa_recoverable_signature_parse_compact(c, &sig, compact, recid)) {
        secp256k1_context_destroy(c); return 0;
    }
    secp256k1_pubkey pk;
    if (!secp256k1_ecdsa_recover(c, &pk, &sig, hash)) {
        secp256k1_context_destroy(c); return 0;
    }
    uint8_t pub[65]; size_t len = 65;
    secp256k1_ec_pubkey_serialize(c, pub, &len, &pk, SECP256K1_EC_UNCOMPRESSED);
    secp256k1_context_destroy(c);
    uint8_t h[32];
    eita_keccak256(pub + 1, 64, h);
    memcpy(out, h + 12, 20);
    return 1;
}

int main(void) {
    /* A fixed seed stands in for the sealed device-bound blob: the keystore
       part is Rust and lives on the board, but everything below it is
       deterministic in the seed, so it is testable here. */
    uint8_t seed[32];
    for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(i + 1);

    /* m/44'/60'/0'/0/0 */
    const uint32_t path[5] = { 44u | BIP32_HARDENED, 60u | BIP32_HARDENED,
                               0u | BIP32_HARDENED, 0u, 0u };

    printf("address:\n");
    uint8_t addr[20];
    if (wallet_address(addr, seed, sizeof seed, path, 5) != WALLET_OK) {
        printf("  FAIL wallet_address refused\n"); return 1;
    }
    char a[41]; hex(addr, 20, a);
    printf("  ok   m/44'/60'/0'/0/0 -> 0x%s\n", a);

    /* ...and the same address derived the long way, through bip32 directly.
       Agreement means the shim is not quietly deriving something else. */
    {
        Bip32Key root, leaf;
        uint8_t addr2[20];
        if (bip32_master(&root, seed, sizeof seed) != BIP32_OK ||
            bip32_derive(&leaf, &root, path, 5) != BIP32_OK ||
            bip32_eth_address(addr2, leaf.key) != BIP32_OK) {
            printf("  FAIL long-way derivation refused\n"); fails++;
        } else if (memcmp(addr, addr2, 20) != 0) {
            char b[41]; hex(addr2, 20, b);
            printf("  FAIL shim and direct derivation disagree\n    %s vs %s\n", a, b);
            fails++;
        } else printf("  ok   agrees with deriving it directly\n");
    }

    /* A different path must give a different address. */
    {
        const uint32_t other[5] = { 44u | BIP32_HARDENED, 60u | BIP32_HARDENED,
                                    0u | BIP32_HARDENED, 0u, 1u };
        uint8_t addr2[20];
        if (wallet_address(addr2, seed, sizeof seed, other, 5) != WALLET_OK) {
            printf("  FAIL index 1 refused\n"); fails++;
        } else if (memcmp(addr, addr2, 20) == 0) {
            printf("  FAIL .../0/0 and .../0/1 gave the same address\n"); fails++;
        } else {
            char b[41]; hex(addr2, 20, b);
            printf("  ok   .../0/1 is a different account (0x%s)\n", b);
        }
    }

    printf("sign, and recover the signer:\n");
    {
        uint8_t hash[32];
        eita_keccak256((const uint8_t *)"a transaction", 13, hash);
        uint8_t r[32], s[32], recid;
        if (wallet_sign(r, s, &recid, seed, sizeof seed, path, 5, hash) != WALLET_OK) {
            printf("  FAIL wallet_sign refused\n"); fails++;
        } else {
            uint8_t rec[20];
            if (!recover_addr(rec, hash, r, s, recid)) {
                printf("  FAIL could not recover a public key\n"); fails++;
            } else if (memcmp(rec, addr, 20) != 0) {
                char b[41]; hex(rec, 20, b);
                printf("  FAIL the signature recovers to 0x%s, not 0x%s\n", b, a);
                fails++;
            } else
                printf("  ok   the signature recovers to the address shown (recid %u)\n", recid);
        }
    }

    printf("refusals:\n");
    {
        uint8_t out[20];
        uint8_t short_seed[8] = {1,2,3,4,5,6,7,8};
        if (wallet_address(out, short_seed, sizeof short_seed, path, 5) == WALLET_OK) {
            printf("  FAIL an 8-byte seed was accepted\n"); fails++;
        } else printf("  ok   a seed under BIP-32's 16-byte minimum is refused\n");

        uint32_t deep[WALLET_MAX_PATH + 1];
        for (unsigned i = 0; i < sizeof deep / sizeof deep[0]; i++) deep[i] = i;
        if (wallet_address(out, seed, sizeof seed, deep,
                           (uint32_t)(sizeof deep / sizeof deep[0])) == WALLET_OK) {
            printf("  FAIL an over-long path was accepted\n"); fails++;
        } else printf("  ok   a path longer than WALLET_MAX_PATH is refused\n");

        /* A refused call must leave a zeroed address, not a stale one: a
           caller that ignores the status should display nothing usable. */
        memset(out, 0xaa, sizeof out);
        wallet_address(out, short_seed, sizeof short_seed, path, 5);
        int all_zero = 1;
        for (int i = 0; i < 20; i++) if (out[i]) all_zero = 0;
        if (!all_zero) {
            printf("  FAIL a refused address call left stale bytes behind\n"); fails++;
        } else printf("  ok   a refused call zeroes its output\n");

        uint8_t rr[32], ss[32], rc;
        uint8_t hash[32] = {0};
        memset(rr, 0xaa, 32); memset(ss, 0xaa, 32); rc = 0xaa;
        wallet_sign(rr, ss, &rc, short_seed, sizeof short_seed, path, 5, hash);
        all_zero = (rc == 0);
        for (int i = 0; i < 32; i++) if (rr[i] || ss[i]) all_zero = 0;
        if (!all_zero) {
            printf("  FAIL a refused signing call left stale bytes behind\n"); fails++;
        } else printf("  ok   a refused signing call zeroes r, s and recid\n");
    }

    printf("---\nwallet: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
