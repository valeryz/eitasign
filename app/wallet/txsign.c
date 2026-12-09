/* txsign.c — the host's packed fields to a signed EIP-1559 transaction. */
#include "txsign.h"
#include "wit_tx.h"
#include "witness.h"
#include <string.h>

static uint64_t be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)  |  (uint32_t)p[3];
}

/* A 32-byte big-endian string into the engine's limb order. */
static void be_to_u256(u256_t *out, const uint8_t *be) {
    for (int limb = 0; limb < 4; limb++) {
        uint64_t v = 0;
        /* limb 0 is the LEAST significant: the last 8 bytes. */
        const uint8_t *p = be + (3 - limb) * 8;
        for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
        out->limb[limb] = v;
    }
}

/* Parse `packed` into a WitTx. `data` points into `packed`, so the caller's
   buffer must outlive the WitTx — it always does here, both callers being
   single expressions over the same argument. */
static TxSignStatus parse(const uint8_t *packed, uint32_t len, WitTx *t,
                          EitaTxView *view) {
    if (len < TXSIGN_HEADER_LEN) return TXSIGN_E_SHORT;

    const uint8_t *p = packed;
    memset(t, 0, sizeof *t);

    t->chain_id = be64(p);                p += 8;
    t->nonce    = be64(p);                p += 8;
    be_to_u256(&t->max_priority_fee, p);  p += 32;
    be_to_u256(&t->max_fee, p);           p += 32;
    t->gas_limit = be64(p);               p += 8;
    t->has_to    = (*p != 0);             p += 1;
    /* An address is 20 bytes right-aligned in a 256-bit word, as everywhere
       else in the engine: the high 12 bytes are zero. */
    {
        uint8_t addr_be[32];
        memset(addr_be, 0, 12);
        memcpy(addr_be + 12, p, 20);
        be_to_u256(&t->to, addr_be);
    }
    const uint8_t *to_bytes = p;          p += 20;
    be_to_u256(&t->value, p);
    const uint8_t *value_be = p;          p += 32;
    uint32_t data_len = be32(p);          p += 4;

    if (data_len > TXSIGN_MAX_DATA) return TXSIGN_E_TOO_BIG;
    if ((uint64_t)(p - packed) + data_len != (uint64_t)len) return TXSIGN_E_SHORT;

    t->data     = data_len ? p : NULL;
    t->data_len = data_len;

    if (view) {
        memset(view, 0, sizeof *view);
        memcpy(view->to, to_bytes, 20);
        view->has_to = t->has_to ? 1 : 0;
        memcpy(view->value, value_be, 32);
        memcpy(view->max_fee, packed + 8 + 8 + 32, 32);
        memcpy(view->max_priority_fee, packed + 8 + 8, 32);
        view->chain_id  = t->chain_id;
        view->nonce     = t->nonce;
        view->gas_limit = t->gas_limit;
        view->data_len  = data_len;
        if (data_len >= 4) {
            memcpy(view->selector, p, 4);
            view->has_selector = 1;
        }
    }
    return TXSIGN_OK;
}

TxSignStatus eita_tx_prepare(const uint8_t *packed, uint32_t packed_len,
                             EitaTxView *view, uint8_t out_hash[32]) {
    WitTx t;
    TxSignStatus st = parse(packed, packed_len, &t, view);
    if (st != TXSIGN_OK) return st;

    static uint8_t scratch[TXSIGN_MAX_RAW];
    u256_t hash;
    if (wit_tx_sighash(&t, scratch, sizeof scratch, &hash) != WIT_OK)
        return TXSIGN_E_ENCODE;

    /* The hash as 32 big-endian bytes, which is what the signer takes. */
    for (int limb = 0; limb < 4; limb++) {
        uint64_t v = hash.limb[3 - limb];
        for (int i = 0; i < 8; i++)
            out_hash[limb * 8 + i] = (uint8_t)(v >> (56 - 8 * i));
    }
    return TXSIGN_OK;
}

TxSignStatus eita_tx_assemble(const uint8_t *packed, uint32_t packed_len,
                              const uint8_t r[32], const uint8_t s[32],
                              uint8_t recid,
                              uint8_t *out_raw, uint32_t out_cap,
                              uint32_t *out_len) {
    WitTx t;
    TxSignStatus st = parse(packed, packed_len, &t, NULL);
    if (st != TXSIGN_OK) return st;

    u256_t rr, ss;
    be_to_u256(&rr, r);
    be_to_u256(&ss, s);

    size_t written = 0;
    /* EIP-2718 typed: `v` is the bare y-parity, not EIP-155's form. The chain
       id is already inside the signed payload, so replay protection does not
       ride on this byte. */
    if (wit_tx_signed(&t, (uint64_t)recid, &rr, &ss, out_raw, out_cap, &written) != WIT_OK)
        return TXSIGN_E_ENCODE;

    *out_len = (uint32_t)written;
    return TXSIGN_OK;
}
