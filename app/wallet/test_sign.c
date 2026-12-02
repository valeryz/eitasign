/* test_sign.c — ECDSA signing against EIP-155's own worked example.
 *
 * EIP-155 publishes a complete chain for one transaction: the signing data,
 * its hash, the private key, and the resulting v/r/s. That makes it a rare
 * end-to-end vector where nothing has to be taken on trust.
 *
 * The first thing this does is CROSS-CHECK the vector against itself:
 * keccak256(signing data) must equal the published signing hash. If a digit of
 * either string were transcribed wrong, that check fails before any signature
 * is produced — so a typo cannot quietly become the thing the signer is held
 * to. (Worth doing: my own recollection of this hash was wrong, and only the
 * spec and the keccak agreeing settled it.)
 */
#include <stdio.h>
#include <string.h>
#include "sign.h"
#include "bip32.h"

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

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

static void eq(const char *name, const uint8_t *got, int n, const char *want) {
    char buf[257];
    hex(got, n, buf);
    if (strcmp(buf, want) != 0) {
        printf("  FAIL %s\n    got  %s\n    want %s\n", name, buf, want);
        fails++;
    } else printf("  ok   %s\n", name);
}

/* EIP-155's example, quoted from the spec. */
static const char *SIGNING_DATA =
    "ec098504a817c800825208943535353535353535353535353535353535353535"
    "880de0b6b3a764000080018080";
static const char *SIGNING_HASH =
    "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53";
static const char *KEY =
    "4646464646464646464646464646464646464646464646464646464646464646";
/* The spec prints r and s in decimal; these are those integers in hex.
     r = 18515461264373351373200002665853028612451056578545711640558177340181847433846
     s = 46948507304638947509940763649030358759909902576025900602547168820602576006531 */
static const char *WANT_R =
    "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276";
static const char *WANT_S =
    "67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83";
#define WANT_V 37
#define CHAIN_ID 1

int main(void) {
    uint8_t data[128], hash[32], key[32];
    int dlen = unhex(SIGNING_DATA, data, sizeof data);

    printf("the vector against itself:\n");
    eita_keccak256(data, (size_t)dlen, hash);
    eq("keccak256(signing data) == published signing hash", hash, 32, SIGNING_HASH);
    if (fails) {
        printf("---\nsign: FAIL — the vector is inconsistent, so nothing below is meaningful\n");
        return 1;
    }

    printf("signing:\n");
    unhex(KEY, key, 32);
    EthSig sig;
    if (eth_sign_hash(&sig, hash, key) != SIGN_OK) {
        printf("  FAIL signing refused\n");
        return 1;
    }
    eq("r", sig.r, 32, WANT_R);
    eq("s", sig.s, 32, WANT_S);

    uint64_t v = eth_v_eip155(sig.recid, CHAIN_ID);
    if (v != WANT_V) {
        printf("  FAIL v: got %llu want %d (recid=%u)\n",
               (unsigned long long)v, WANT_V, sig.recid);
        fails++;
    } else printf("  ok   v == %d (recid %u, chain %d)\n", WANT_V, sig.recid, CHAIN_ID);

    /* RFC 6979: the same hash and key must give the same signature every time.
       A device that produced two different signatures for one transaction
       would be leaking nonce entropy, and this is the cheapest check for it. */
    printf("determinism:\n");
    EthSig again;
    if (eth_sign_hash(&again, hash, key) != SIGN_OK) {
        printf("  FAIL second signing refused\n"); fails++;
    } else if (memcmp(&sig, &again, sizeof sig) != 0) {
        printf("  FAIL the same input signed twice gave two signatures\n"); fails++;
    } else printf("  ok   signing the same hash twice is bit-identical\n");

    /* The signer's own address, from the same key, via the derivation path
       code: ties the signing key to the address the device would display. */
    printf("the signer:\n");
    uint8_t addr[20];
    if (bip32_eth_address(addr, key) != BIP32_OK) {
        printf("  FAIL address derivation refused\n"); fails++;
    } else {
        eq("address of the signing key", addr, 20,
           "9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f");
    }

    /* A different hash must give a different signature — a signer that ignored
       its input would pass every check above. */
    printf("the hash is actually used:\n");
    uint8_t other[32];
    memcpy(other, hash, 32);
    other[31] ^= 0x01;
    EthSig sig2;
    if (eth_sign_hash(&sig2, other, key) != SIGN_OK) {
        printf("  FAIL signing refused\n"); fails++;
    } else if (memcmp(sig2.r, sig.r, 32) == 0 && memcmp(sig2.s, sig.s, 32) == 0) {
        printf("  FAIL one bit of the hash changed and the signature did not\n"); fails++;
    } else printf("  ok   a one-bit hash change changes the signature\n");

    /* An invalid key is refused rather than signed with. Zero and n are the
       two boundaries that matter. */
    printf("invalid keys:\n");
    uint8_t zero[32] = {0};
    if (eth_sign_hash(&sig2, hash, zero) == SIGN_OK) {
        printf("  FAIL signed with a zero key\n"); fails++;
    } else printf("  ok   a zero key is refused\n");
    uint8_t n_order[32];
    unhex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", n_order, 32);
    if (eth_sign_hash(&sig2, hash, n_order) == SIGN_OK) {
        printf("  FAIL signed with a key equal to the group order\n"); fails++;
    } else printf("  ok   a key equal to n is refused\n");

    printf("---\nsign: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
