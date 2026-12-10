/* safetx.c -- parse an out-of-band SafeTx preimage, and prove it against the
   hash being signed. See safetx.h for why this is sound. */
#include "safetx.h"
#include <string.h>

/* Every field is copied out at a fixed offset rather than cast over the
   buffer: the packed form is big-endian and unaligned, and this core TRAPS
   misaligned loads, so a struct overlay would fault on hardware while
   passing every host test. */
static uint64_t be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

SafeTxStatus safetx_parse(const uint8_t *packed, size_t len,
                          SafeTxPreimage *out) {
    if (len < SAFETX_HEADER_LEN) return SAFETX_E_SHORT;
    if (packed[0] != SAFETX_MAGIC_0 || packed[1] != SAFETX_MAGIC_1 ||
        packed[2] != SAFETX_MAGIC_2 || packed[3] != SAFETX_MAGIC_3)
        return SAFETX_E_MAGIC;
    if (packed[4] != SAFETX_VERSION) return SAFETX_E_VERSION;

    const uint8_t *p = packed + 5;
    memset(out, 0, sizeof *out);

    out->chain_id = be64(p);                        p += 8;
    memcpy(out->safe, p, 20);                       p += 20;
    memcpy(out->to, p, 20);                         p += 20;
    memcpy(out->value, p, 32);                      p += 32;
    out->operation = *p;                            p += 1;
    memcpy(out->safe_tx_gas, p, 32);                p += 32;
    memcpy(out->base_gas, p, 32);                   p += 32;
    memcpy(out->gas_price, p, 32);                  p += 32;
    memcpy(out->gas_token, p, 20);                  p += 20;
    memcpy(out->refund_receiver, p, 20);            p += 20;
    memcpy(out->nonce, p, 32);                      p += 32;
    uint32_t dlen = be32(p);                        p += 4;

    if (dlen > SAFETX_MAX_DATA) return SAFETX_E_TOO_BIG;
    if (len - SAFETX_HEADER_LEN < dlen) return SAFETX_E_SHORT;
    /* Trailing bytes are refused rather than ignored. Two different messages
       that parse to the same fields would let a helper show one thing to a
       log and another to the device. */
    if (len - SAFETX_HEADER_LEN != dlen) return SAFETX_E_TRAILING;

    out->data_len = dlen;
    if (dlen) memcpy(out->data, p, dlen);
    return SAFETX_OK;
}

void safetx_fields(const SafeTxPreimage *p, Eip712SafeTx *out) {
    memcpy(out->to, p->to, 20);
    memcpy(out->value, p->value, 32);
    out->data = p->data;
    out->data_len = p->data_len;
    out->operation = p->operation;
    memcpy(out->safe_tx_gas, p->safe_tx_gas, 32);
    memcpy(out->base_gas, p->base_gas, 32);
    memcpy(out->gas_price, p->gas_price, 32);
    memcpy(out->gas_token, p->gas_token, 20);
    memcpy(out->refund_receiver, p->refund_receiver, 20);
    memcpy(out->nonce, p->nonce, 32);
}

void safetx_hash(const SafeTxPreimage *p, uint8_t out[32]) {
    uint8_t domain[32], hs[32];
    Eip712SafeTx t;
    eip712_domain_safe(domain, p->chain_id, p->safe);
    safetx_fields(p, &t);
    eip712_hash_safe_tx(hs, &t);
    eip712_signing_hash(out, domain, hs);
}

int safetx_matches(const SafeTxPreimage *p,
                   const uint8_t domain[32], const uint8_t hash_struct[32]) {
    uint8_t d[32], hs[32];
    Eip712SafeTx t;

    /* BOTH halves are checked. The struct hash alone would leave the domain
       free, and the domain is what binds this approval to one Safe on one
       chain: the same fields under a different verifyingContract authorise a
       different wallet's funds. */
    eip712_domain_safe(d, p->chain_id, p->safe);
    if (memcmp(d, domain, 32) != 0) return 0;

    safetx_fields(p, &t);
    eip712_hash_safe_tx(hs, &t);
    return memcmp(hs, hash_struct, 32) == 0;
}

SafeTxCheck safetx_check(const uint8_t *packed, size_t len,
                         const uint8_t domain[32],
                         const uint8_t hash_struct[32],
                         SafeTxView *out, SafeTxStatus *status) {
    /* On the stack rather than static: 2 KiB of calldata that outlives the
       request is a stale preimage waiting to be shown next to the wrong
       signature. */
    SafeTxPreimage p;
    SafeTxStatus st = safetx_parse(packed, len, &p);
    if (status) *status = st;
    if (st != SAFETX_OK) return SAFETX_MALFORMED;
    if (!safetx_matches(&p, domain, hash_struct)) return SAFETX_MISMATCH;

    memset(out, 0, sizeof *out);
    out->chain_id = p.chain_id;
    out->data_len = p.data_len;
    memcpy(out->safe, p.safe, 20);
    memcpy(out->to, p.to, 20);
    memcpy(out->value, p.value, 32);
    memcpy(out->nonce, p.nonce, 32);
    out->operation = p.operation;
    if (p.data_len >= 4) {
        memcpy(out->selector, p.data, 4);
        out->has_selector = 1;
    }
    return SAFETX_VERIFIED;
}
