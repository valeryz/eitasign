/* test_txsign.c — the packed wire format, against real mainnet transactions.
 *
 * `txsign.c` adds a parser in front of an encoder that was already checked
 * against the chain. A parser is exactly where a field can land in the wrong
 * slot and still produce a plausible transaction, so it is checked the same
 * way: pack a real transaction's fields, prepare, assemble with the real
 * signature, and hash the result. If it equals the hash the CHAIN recorded,
 * then every field went where it belonged — a wrong nonce, a swapped fee, a
 * misplaced byte of the address all change that hash.
 *
 * This is a check against the network, not against this repo.
 */
#include <stdio.h>
#include <string.h>
#include "txsign.h"

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

static int fails = 0;

static int unhex(const char *s, uint8_t *out, int max) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    int n = 0;
    size_t len = strlen(s);
    /* odd-length hex is left-padded, as JSON-RPC quantities are */
    uint8_t hi_pending = 0;
    int odd = (int)(len & 1);
    for (size_t i = 0; i < len && n < max; i++) {
        char c = s[i];
        int v = (c <= '9') ? c - '0' : (c | 32) - 'a' + 10;
        if (odd && i == 0) { out[n++] = (uint8_t)v; continue; }
        if (((i - (size_t)odd) & 1) == 0) hi_pending = (uint8_t)v;
        else out[n++] = (uint8_t)((hi_pending << 4) | v);
    }
    return n;
}

/* A hex quantity into a 32-byte big-endian field, right-aligned. */
static void be32_from_hex(uint8_t out[32], const char *hex) {
    uint8_t tmp[32];
    memset(out, 0, 32);
    int n = unhex(hex, tmp, 32);
    memcpy(out + (32 - n), tmp, (size_t)n);
}

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (56 - 8 * i));
}
static void put_be32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (24 - 8 * i));
}

/* Build the packed wire format txsign.h documents. */
static uint32_t pack(uint8_t *out, uint64_t chain, uint64_t nonce,
                     const char *prio_hex, const char *fee_hex, uint64_t gas,
                     const char *to_hex, const char *value_hex,
                     const uint8_t *data, uint32_t data_len) {
    uint8_t *p = out;
    put_be64(p, chain); p += 8;
    put_be64(p, nonce); p += 8;
    be32_from_hex(p, prio_hex); p += 32;
    be32_from_hex(p, fee_hex);  p += 32;
    put_be64(p, gas); p += 8;
    *p++ = (to_hex && *to_hex) ? 1 : 0;
    {
        uint8_t addr[20];
        memset(addr, 0, 20);
        if (to_hex && *to_hex) unhex(to_hex, addr, 20);
        memcpy(p, addr, 20);
        p += 20;
    }
    be32_from_hex(p, value_hex); p += 32;
    put_be32(p, data_len); p += 4;
    if (data_len) { memcpy(p, data, data_len); p += data_len; }
    return (uint32_t)(p - out);
}

struct Case {
    const char *name;
    const char *tx_hash;        /* what the chain recorded */
    uint64_t chain, nonce;
    const char *prio, *fee;
    uint64_t gas;
    const char *to, *value;
    const uint8_t *data;
    uint32_t data_len;
    const char *y_parity, *r, *s;
};

/* Mainnet transactions, from app/host/test_wit_tx_vectors.h. Only those
   without an access list: the packed format does not carry one, and a
   transaction that needs one is refused rather than signed without it. */
static const uint8_t ERC20_DATA[] = {
    0x09,0x5e,0xa7,0xb3,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x90,0xc4,0x96,0xde,0xa7,0x13,0x07,0xda,0x37,0x3e,0xa6,0xfb,0xca,0x54,0xb2,0x4b,
    0xf5,0x02,0x5d,0xe3,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
    0xff,0xff,0xff,0xff,
};

static const struct Case CASES[] = {
    { "transfer", "0x84e0190ad7992f949654be27c9372cd41237dca0ed7d2bfeb7bc294d7c92441f",
      1, 905128, "0x3b9aca00", "0x8c6ba678", 25000,
      "0x1b3aaf383544cc8a7df0fddfe8fd170c98664330", "0x2d10377c14530",
      NULL, 0,
      "0x1",
      "0xb3c9d628493732d332f502d821d44e22830399fb73593219df39912d925633c0",
      "0x5c953a98db4c108a342d7b188857d31566bd3774887b70077ffef03b472dac22" },
    { "erc20", "0x3bf70f49cb3bec49644227eea146ef670166593b8083e2bd680f14eee8b28725",
      1, 67, "0x0", "0x101d2289", 250000,
      "0xc1a5d2a623c44408553fe720570530e1710b9f46", "0x0",
      ERC20_DATA, 68,
      "0x0",
      "0x7edf9690e8af62157e3638b85b7f7ebb84f829b7c4c087452ba3b508b67f6a81",
      "0x75a27b943e0a82f27410ed27c0a3261b4628920122ecbfea2b89e2803e794298" },
};

int main(void) {
    for (unsigned i = 0; i < sizeof CASES / sizeof CASES[0]; i++) {
        const struct Case *c = &CASES[i];
        uint8_t packed[TXSIGN_HEADER_LEN + TXSIGN_MAX_DATA];
        uint32_t plen = pack(packed, c->chain, c->nonce, c->prio, c->fee, c->gas,
                             c->to, c->value, c->data, c->data_len);

        EitaTxView view;
        uint8_t hash[32];
        if (eita_tx_prepare(packed, plen, &view, hash) != TXSIGN_OK) {
            printf("  FAIL %s: prepare refused\n", c->name); fails++; continue;
        }

        /* The view must describe what was packed — it is what the screen
           shows, so a field that drifts here is a transaction displayed as
           something other than what is signed. */
        if (view.nonce != c->nonce || view.gas_limit != c->gas ||
            view.chain_id != c->chain || view.data_len != c->data_len) {
            printf("  FAIL %s: the view disagrees with the packed fields\n", c->name);
            fails++; continue;
        }

        uint8_t r[32], s[32], parity[32];
        be32_from_hex(r, c->r);
        be32_from_hex(s, c->s);
        be32_from_hex(parity, c->y_parity);

        uint8_t raw[TXSIGN_MAX_RAW];
        uint32_t raw_len = 0;
        if (eita_tx_assemble(packed, plen, r, s, parity[31], raw, sizeof raw,
                             &raw_len) != TXSIGN_OK) {
            printf("  FAIL %s: assemble refused\n", c->name); fails++; continue;
        }

        uint8_t got[32];
        eita_keccak256(raw, raw_len, got);
        uint8_t want[32];
        unhex(c->tx_hash, want, 32);

        if (memcmp(got, want, 32) != 0) {
            printf("  FAIL %s: transaction hash\n    got  0x", c->name);
            for (int k = 0; k < 32; k++) printf("%02x", got[k]);
            printf("\n    want %s\n", c->tx_hash);
            fails++;
        } else {
            printf("  ok   %s: re-encoded to the hash the chain recorded (%u bytes)\n",
                   c->name, raw_len);
        }
    }

    /* Refusals. A truncated transaction is a DIFFERENT transaction, so the
       parser must not accept a length that disagrees with its contents. */
    {
        uint8_t packed[TXSIGN_HEADER_LEN + 16];
        uint32_t plen = pack(packed, 1, 1, "0x1", "0x2", 21000,
                             "0x1b3aaf383544cc8a7df0fddfe8fd170c98664330", "0x0",
                             NULL, 0);
        EitaTxView v; uint8_t h[32];
        if (eita_tx_prepare(packed, plen - 1, &v, h) == TXSIGN_OK) {
            printf("  FAIL a short blob was accepted\n"); fails++;
        } else printf("  ok   a blob shorter than its fields is refused\n");

        /* data_len claiming more than arrived */
        uint8_t *dl = packed + 8 + 8 + 32 + 32 + 8 + 1 + 20 + 32;
        put_be32(dl, 64);
        if (eita_tx_prepare(packed, plen, &v, h) == TXSIGN_OK) {
            printf("  FAIL a lying data_len was accepted\n"); fails++;
        } else printf("  ok   a data_len longer than the blob is refused\n");
    }

    printf("---\ntxsign: %s (%d failures)\n", fails ? "FAIL" : "PASS", fails);
    return fails != 0;
}
