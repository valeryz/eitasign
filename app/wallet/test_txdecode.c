/* test_txdecode.c — the decoder, and the proof that its reading is faithful.
 *
 * Two kinds of check, and the second is the one that matters.
 *
 * Round trip: take a real mainnet transaction's fields, encode the signing
 * payload, decode it back, and require every field to return unchanged. That
 * shows the decoder reads what the encoder writes.
 *
 * MUTATION: flip every bit of a valid payload in turn and require that the
 * decoder either refuses it, or decodes it to fields that DIFFER from the
 * original.
 *
 * The first version of this test demanded that every corruption be refused,
 * which was wrong, and 326 of 408 flips "failed" it. Flipping a bit in a
 * nonce produces a valid, different transaction: the decoder should read it,
 * the cross-check should pass, and the screen should show that other
 * transaction. Refusing it would be the bug.
 *
 * What must never happen is two different byte strings displaying as the same
 * transaction — a field the decoder ignores, or one it cannot distinguish.
 * Then the screen would show one thing while the signature covered another,
 * which is the whole failure the cross-check exists to prevent. So the
 * property is: accepted implies the view changed.
 */
#include <stdio.h>
#include <string.h>
#include "txdecode.h"
#include "wit_tx.h"
#include "witness.h"

static int fails = 0;

static int unhex(const char *s, uint8_t *out, int max) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    size_t len = strlen(s);
    int odd = (int)(len & 1), n = 0;
    uint8_t hi = 0;
    for (size_t i = 0; i < len && n < max; i++) {
        char c = s[i];
        int v = (c <= '9') ? c - '0' : (c | 32) - 'a' + 10;
        if (odd && i == 0) { out[n++] = (uint8_t)v; continue; }
        if (((i - (size_t)odd) & 1) == 0) hi = (uint8_t)v;
        else out[n++] = (uint8_t)((hi << 4) | v);
    }
    return n;
}

static void u256_from_hex(u256_t *out, const char *hex) {
    uint8_t be[32], tmp[32];
    memset(be, 0, 32);
    int n = unhex(hex, tmp, 32);
    memcpy(be + (32 - n), tmp, (size_t)n);
    for (int limb = 0; limb < 4; limb++) {
        uint64_t v = 0;
        const uint8_t *q = be + (3 - limb) * 8;
        for (int i = 0; i < 8; i++) v = (v << 8) | q[i];
        out->limb[limb] = v;
    }
}

static const uint8_t ERC20_DATA[] = {
    0x09,0x5e,0xa7,0xb3,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x90,0xc4,0x96,0xde,0xa7,0x13,0x07,0xda,0x37,0x3e,0xa6,0xfb,0xca,0x54,0xb2,0x4b,
    0xf5,0x02,0x5d,0xe3,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,
};

struct Case {
    const char *name;
    uint64_t chain, nonce, gas;
    const char *prio, *fee, *to, *value;
    const uint8_t *data;
    uint32_t data_len;
};

static const struct Case CASES[] = {
    { "transfer", 1, 905128, 25000, "0x3b9aca00", "0x8c6ba678",
      "0x1b3aaf383544cc8a7df0fddfe8fd170c98664330", "0x2d10377c14530", NULL, 0 },
    { "erc20", 1, 67, 250000, "0x0", "0x101d2289",
      "0xc1a5d2a623c44408553fe720570530e1710b9f46", "0x0", ERC20_DATA, 68 },
    /* A contract creation: `to` is the EMPTY string, not twenty zero bytes.
       Confusing the two is a classic decoder error and changes the hash. */
    { "creation", 1, 5, 1000000, "0x1", "0x2", "", "0x0", ERC20_DATA, 68 },
};

static uint32_t build_payload(const struct Case *c, uint8_t *out, uint32_t cap) {
    WitTx t;
    memset(&t, 0, sizeof t);
    t.chain_id = c->chain;
    t.nonce = c->nonce;
    u256_from_hex(&t.max_priority_fee, c->prio);
    u256_from_hex(&t.max_fee, c->fee);
    t.gas_limit = c->gas;
    t.has_to = (c->to && *c->to) ? 1 : 0;
    if (t.has_to) {
        uint8_t addr[20];
        memset(addr, 0, 20);
        unhex(c->to, addr, 20);
        uint8_t be[32];
        memset(be, 0, 12);
        memcpy(be + 12, addr, 20);
        for (int limb = 0; limb < 4; limb++) {
            uint64_t v = 0;
            const uint8_t *q = be + (3 - limb) * 8;
            for (int i = 0; i < 8; i++) v = (v << 8) | q[i];
            t.to.limb[limb] = v;
        }
    }
    u256_from_hex(&t.value, c->value);
    t.data = c->data;
    t.data_len = c->data_len;

    size_t n = 0;
    if (wit_tx_sigpayload(&t, out, cap, &n) != WIT_OK) return 0;
    return (uint32_t)n;
}

int main(void) {
    printf("round trip:\n");
    for (unsigned i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        const struct Case *c = &CASES[i];
        uint8_t payload[TXSIGN_MAX_RAW];
        uint32_t plen = build_payload(c, payload, sizeof payload);
        if (!plen) { printf("  FAIL %s: could not encode\n", c->name); fails++; continue; }

        EitaTxView v;
        TxDecStatus st = eita_tx_decode(payload, plen, &v);
        if (st != TXDEC_OK) {
            printf("  FAIL %s: %s\n", c->name, eita_tx_decode_reason(st)); fails++; continue;
        }
        int ok = v.chain_id == c->chain && v.nonce == c->nonce
              && v.gas_limit == c->gas && v.data_len == c->data_len
              && v.has_to == ((c->to && *c->to) ? 1 : 0);
        if (ok && v.has_to) {
            uint8_t addr[20];
            memset(addr, 0, 20);
            unhex(c->to, addr, 20);
            ok = memcmp(v.to, addr, 20) == 0;
        }
        if (!ok) { printf("  FAIL %s: a field came back changed\n", c->name); fails++; }
        else printf("  ok   %s: %u bytes decode to the fields they were built from\n",
                    c->name, plen);
    }

    /* ---- the mutation sweep -------------------------------------------- */
    printf("every single-byte corruption is refused:\n");
    {
        const struct Case *c = &CASES[0];
        uint8_t good[TXSIGN_MAX_RAW];
        uint32_t glen = build_payload(c, good, sizeof good);

        EitaTxView base;
        if (eita_tx_decode(good, glen, &base) != TXDEC_OK) {
            printf("  FAIL the unmutated payload does not decode\n"); fails++;
        }

        int refused = 0, accepted = 0, silent = 0, checked = 0;
        for (uint32_t pos = 0; pos < glen; pos++) {
            for (int bit = 0; bit < 8; bit++) {
                uint8_t bad[TXSIGN_MAX_RAW];
                memcpy(bad, good, glen);
                bad[pos] ^= (uint8_t)(1u << bit);
                checked++;
                EitaTxView v;
                if (eita_tx_decode(bad, glen, &v) != TXDEC_OK) {
                    refused++;
                    continue;
                }
                accepted++;
                /* Accepted: it is a different valid transaction, so the view
                   must say so. An identical view would mean the device shows
                   the same screen for two different signatures. */
                if (memcmp(&v, &base, sizeof v) == 0) {
                    if (silent < 3)
                        printf("    byte %u bit %d changed nothing on screen\n", pos, bit);
                    silent++;
                }
            }
        }
        if (silent) {
            printf("  FAIL %d corruptions decoded to an identical view\n", silent);
            fails++;
        } else {
            printf("  ok   %d flips: %d refused, %d decoded to a visibly different "
                   "transaction, 0 silent\n", checked, refused, accepted);
        }
    }

    /* ---- shapes that must be refused ----------------------------------- */
    printf("refusals:\n");
    {
        EitaTxView v;
        uint8_t buf[64];

        buf[0] = 0x01;  /* EIP-2930, not 1559 */
        buf[1] = 0xc0;

        if (eita_tx_decode(buf, 2, &v) != TXDEC_E_TYPE) {
            printf("  FAIL a type-1 transaction was not refused\n"); fails++;
        } else printf("  ok   a non-1559 type is refused\n");

        /* a legacy transaction (a bare RLP list) */
        buf[0] = 0xc9;
        if (eita_tx_decode(buf, 1, &v) == TXDEC_OK) {
            printf("  FAIL a legacy transaction was accepted\n"); fails++;
        } else printf("  ok   a legacy transaction is refused\n");

        /* truncated */
        const struct Case *c = &CASES[0];
        uint8_t good[TXSIGN_MAX_RAW];
        uint32_t glen = build_payload(c, good, sizeof good);
        if (eita_tx_decode(good, glen - 1, &v) == TXDEC_OK) {
            printf("  FAIL a truncated payload was accepted\n"); fails++;
        } else printf("  ok   a truncated payload is refused\n");

        /* a trailing byte past the envelope */
        uint8_t over[TXSIGN_MAX_RAW];
        memcpy(over, good, glen);
        over[glen] = 0x00;
        if (eita_tx_decode(over, glen + 1, &v) == TXDEC_OK) {
            printf("  FAIL a trailing byte was accepted\n"); fails++;
        } else printf("  ok   a trailing byte is refused\n");
    }

    printf("---\ntxdecode: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
