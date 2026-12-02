/* test_bip32.c — BIP-32 derivation and Ethereum addresses.
 *
 * Two modes:
 *   (no args)  path parsing, and privkey -> address against published pairs
 *   --derive   print "<seedhex> <path> <keyhex> <chainhex>" lines for
 *              check-bip32.py to compare with the official BIP-32 vectors
 *
 * The official vectors express expected results as Base58 xprv strings. This
 * device never serialises an extended key, so rather than add Base58 and
 * SHA-256d to the firmware tree purely to read a test fixture, the vectors are
 * decoded in Python and compared against the raw key and chain code.
 */
#include <stdio.h>
#include <string.h>
#include "bip32.h"

static int fails = 0;

static void hex(const uint8_t *p, int n, char *out) {
    for (int i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", p[i]);
}

static int unhex(const char *s, uint8_t *out, int max) {
    int n = 0;
    while (s[0] && s[1] && n < max) {
        int hi = (s[0] <= '9') ? s[0] - '0' : (s[0] | 32) - 'a' + 10;
        int lo = (s[1] <= '9') ? s[1] - '0' : (s[1] | 32) - 'a' + 10;
        out[n++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    return n;
}

static void addr_case(const char *name, const char *keyhex, const char *want) {
    uint8_t key[32], addr[20];
    char got[41];
    unhex(keyhex, key, 32);
    if (bip32_eth_address(addr, key) != BIP32_OK) {
        printf("  FAIL %s (derivation refused)\n", name); fails++; return;
    }
    hex(addr, 20, got);
    if (strcmp(got, want) != 0) {
        printf("  FAIL %s\n    got  0x%s\n    want 0x%s\n", name, got, want); fails++;
    } else printf("  ok   %s -> 0x%s\n", name, got);
}

static void path_case(const char *s, int want_ok, uint32_t want_n, const char *why) {
    uint32_t path[BIP32_MAX_DEPTH], n = 0;
    Bip32Status st = bip32_parse_path(s, path, BIP32_MAX_DEPTH, &n);
    int ok = (st == BIP32_OK);
    if (ok != want_ok || (want_ok && n != want_n)) {
        printf("  FAIL path \"%s\": st=%d n=%u (%s)\n", s, (int)st, n, why); fails++;
    } else printf("  ok   path \"%s\" %s\n", s, want_ok ? "accepted" : "refused");
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--derive") == 0) {
        /* The official BIP-32 vectors' seeds, and the paths each one tests.
           Printed, not checked here: check-bip32.py owns the expectations. */
        struct { const char *seed; const char *path; } cases[] = {
            /* test vector 1 */
            { "000102030405060708090a0b0c0d0e0f", "m" },
            { "000102030405060708090a0b0c0d0e0f", "m/0'" },
            { "000102030405060708090a0b0c0d0e0f", "m/0'/1" },
            { "000102030405060708090a0b0c0d0e0f", "m/0'/1/2'" },
            { "000102030405060708090a0b0c0d0e0f", "m/0'/1/2'/2" },
            { "000102030405060708090a0b0c0d0e0f", "m/0'/1/2'/2/1000000000" },
            /* test vector 2 — a 64-byte seed */
            { "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2"
              "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m" },
            { "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2"
              "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0" },
            { "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2"
              "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0/2147483647'" },
            { "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a2"
              "9f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542", "m/0/2147483647'/1" },
            /* test vector 3 — a leading-zero key, the case that breaks
               implementations that trim or left-align the 32-byte key */
            { "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4ac"
              "ba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be", "m" },
            { "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4ac"
              "ba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be", "m/0'" },
            /* the Ethereum path this device actually uses */
            { "000102030405060708090a0b0c0d0e0f", "m/44'/60'/0'/0/0" },
        };
        for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            uint8_t seed[64];
            int sl = unhex(cases[i].seed, seed, 64);
            Bip32Key root, leaf;
            if (bip32_master(&root, seed, (uint32_t)sl) != BIP32_OK) {
                printf("# master failed for %s\n", cases[i].seed); continue;
            }
            uint32_t path[BIP32_MAX_DEPTH], n = 0;
            if (bip32_parse_path(cases[i].path, path, BIP32_MAX_DEPTH, &n) != BIP32_OK) {
                printf("# bad path %s\n", cases[i].path); continue;
            }
            if (bip32_derive(&leaf, &root, path, n) != BIP32_OK) {
                printf("# derive failed for %s\n", cases[i].path); continue;
            }
            char k[65], c[65];
            hex(leaf.key, 32, k);
            hex(leaf.chain, 32, c);
            printf("%s %s %s %s\n", cases[i].seed, cases[i].path, k, c);
        }
        return 0;
    }

    printf("path parsing:\n");
    path_case("m", 1, 0, "the root alone");
    path_case("m/0", 1, 1, "one level");
    path_case("m/44'/60'/0'/0/0", 1, 5, "the Ethereum path");
    path_case("m/44h/60h/0h/0/0", 1, 5, "h for hardened");
    /* Refused on purpose: exactly one canonical spelling is accepted. The
       path the device actually signs under arrives as BINARY from the Ledger
       APDU (a component count plus 32-bit big-endian indices), so this parser
       exists for configuration and tests only — every extra form it accepts
       is a way for two strings to mean the same key with no caller that
       needs it. */
    path_case("44'/60'/0'/0/0", 0, 0, "a bare path without the m/ prefix");
    path_case("m/", 0, 0, "a trailing slash is not a level");
    path_case("m//0", 0, 0, "an empty level");
    path_case("m/0/x", 0, 0, "a non-numeric level");
    path_case("m/2147483648", 0, 0, "an index that does not fit 31 bits");
    path_case("m/0/1/2/3/4/5/6/7/8", 0, 0, "deeper than BIP32_MAX_DEPTH");

    printf("privkey -> address:\n");
    /* k = 1: the generator point's own address. Published in many places and
       independently checkable, which is why it is the anchor here. */
    addr_case("k=1",
      "0000000000000000000000000000000000000000000000000000000000000001",
      "7e5f4552091a69125d5dfcb7b8c2659029395bdf");
    /* k = 2 */
    addr_case("k=2",
      "0000000000000000000000000000000000000000000000000000000000000002",
      "2b5ad5c4795c026514f8317c7a215e218dccd6cf");
    /* EIP-155's example signing key. */
    addr_case("EIP-155 example key",
      "4646464646464646464646464646464646464646464646464646464646464646",
      "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f");

    printf("---\nbip32: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
