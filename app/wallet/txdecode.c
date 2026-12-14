/* txdecode.c — decode a host's transaction, then prove the decode. */
#include "txdecode.h"
#include "wit_tx.h"
#include "witness.h"
#include <string.h>

/* ---- a minimal RLP reader ---------------------------------------------- *
 * Only what the nine-field payload needs. Every function bounds-checks
 * against the buffer it was given and reports a failure rather than reading
 * past it: this parses bytes chosen by whoever is on the other end of a USB
 * cable.
 */

typedef struct {
    const uint8_t *p;      /* the item's payload */
    uint32_t       len;    /* its length */
    int            is_list;
    uint32_t       consumed; /* header + payload, from the item's first byte */
} RlpItem;

static int rlp_read(const uint8_t *buf, uint32_t len, RlpItem *it) {
    if (len < 1) return -1;
    uint8_t b = buf[0];

    if (b <= 0x7f) {                      /* a single byte, value is itself */
        it->p = buf; it->len = 1; it->is_list = 0; it->consumed = 1;
        return 0;
    }
    if (b <= 0xb7) {                      /* short string */
        uint32_t n = (uint32_t)(b - 0x80);
        if (len < 1 + n) return -1;
        it->p = buf + 1; it->len = n; it->is_list = 0; it->consumed = 1 + n;
        return 0;
    }
    if (b <= 0xbf) {                      /* long string */
        uint32_t nl = (uint32_t)(b - 0xb7);
        if (nl > 4 || len < 1 + nl) return -1;
        uint32_t n = 0;
        for (uint32_t i = 0; i < nl; i++) n = (n << 8) | buf[1 + i];
        /* canonical: the long form is not used for lengths under 56, and the
           length itself must not have a leading zero */
        if (n < 56 || buf[1] == 0) return -1;
        if (len < 1 + nl + n) return -1;
        it->p = buf + 1 + nl; it->len = n; it->is_list = 0;
        it->consumed = 1 + nl + n;
        return 0;
    }
    if (b <= 0xf7) {                      /* short list */
        uint32_t n = (uint32_t)(b - 0xc0);
        if (len < 1 + n) return -1;
        it->p = buf + 1; it->len = n; it->is_list = 1; it->consumed = 1 + n;
        return 0;
    }
    {                                     /* long list */
        uint32_t nl = (uint32_t)(b - 0xf7);
        if (nl > 4 || len < 1 + nl) return -1;
        uint32_t n = 0;
        for (uint32_t i = 0; i < nl; i++) n = (n << 8) | buf[1 + i];
        if (n < 56 || buf[1] == 0) return -1;
        if (len < 1 + nl + n) return -1;
        it->p = buf + 1 + nl; it->len = n; it->is_list = 1;
        it->consumed = 1 + nl + n;
        return 0;
    }
}

/* A scalar: a big-endian string with no leading zero, as RLP requires. */
static int rlp_u64(const RlpItem *it, uint64_t *out) {
    if (it->is_list || it->len > 8) return -1;
    /* The single-byte form holds its own value, and 0 encodes as the EMPTY
       string — so a length of 1 whose byte is below 0x80 is the value, and a
       length of 0 is zero. */
    if (it->len == 0) { *out = 0; return 0; }
    if (it->len > 1 && it->p[0] == 0) return -1;   /* non-canonical */
    uint64_t v = 0;
    for (uint32_t i = 0; i < it->len; i++) v = (v << 8) | it->p[i];
    *out = v;
    return 0;
}

static int rlp_u256(const RlpItem *it, u256_t *out) {
    if (it->is_list || it->len > 32) return -1;
    if (it->len > 1 && it->p[0] == 0) return -1;
    uint8_t be[32];
    memset(be, 0, sizeof be);
    memcpy(be + (32 - it->len), it->p, it->len);
    for (int limb = 0; limb < 4; limb++) {
        uint64_t v = 0;
        const uint8_t *q = be + (3 - limb) * 8;
        for (int i = 0; i < 8; i++) v = (v << 8) | q[i];
        out->limb[limb] = v;
    }
    return 0;
}

/* …and the same value as 32 big-endian bytes, for the screen. */
static void rlp_be32(const RlpItem *it, uint8_t out[32]) {
    memset(out, 0, 32);
    if (it->len <= 32) memcpy(out + (32 - it->len), it->p, it->len);
}

const char *eita_tx_decode_reason(TxDecStatus st) {
    switch (st) {
    case TXDEC_OK:             return "ok";
    case TXDEC_E_TYPE:         return "not an EIP-1559 transaction";
    case TXDEC_E_RLP:          return "the encoding is malformed";
    case TXDEC_E_ACCESS_LIST:  return "access lists are not supported";
    case TXDEC_E_TOO_BIG:      return "the call data is too large";
    case TXDEC_E_MISMATCH:     return "re-encoding did not match";
    case TXDEC_E_ENCODE:       return "the transaction is too large to re-encode";
    default:                   return "unknown";
    }
}

TxDecStatus eita_tx_decode(const uint8_t *raw, uint32_t len, EitaTxView *view) {
    return eita_tx_decode_ex(raw, len, view, NULL);
}

TxDecStatus eita_tx_decode_ex(const uint8_t *raw, uint32_t len,
                              EitaTxView *view, TxDecDiag *diag) {
    return eita_tx_decode_full(raw, len, view, diag, NULL);
}

TxDecStatus eita_tx_decode_full(const uint8_t *raw, uint32_t len,
                                EitaTxView *view, TxDecDiag *diag,
                                WitTx *out_tx) {
    if (diag) { diag->reenc_len = 0; diag->first_diff = 0; }
    memset(view, 0, sizeof *view);
    if (len < 2 || raw[0] != WIT_TX_EIP1559) return TXDEC_E_TYPE;

    RlpItem list;
    if (rlp_read(raw + 1, len - 1, &list) != 0 || !list.is_list)
        return TXDEC_E_RLP;
    /* The envelope must account for every byte: trailing data would mean the
       host sent something this does not understand. */
    if (1 + list.consumed != len) return TXDEC_E_RLP;

    /* Nine fields, in order. */
    RlpItem f[9];
    const uint8_t *p = list.p;
    uint32_t left = list.len;
    for (int i = 0; i < 9; i++) {
        if (rlp_read(p, left, &f[i]) != 0) return TXDEC_E_RLP;
        p += f[i].consumed;
        left -= f[i].consumed;
    }
    if (left != 0) return TXDEC_E_RLP;      /* a tenth field */

    WitTx t;
    memset(&t, 0, sizeof t);

    if (rlp_u64(&f[0], &t.chain_id) != 0) return TXDEC_E_RLP;
    if (rlp_u64(&f[1], &t.nonce) != 0) return TXDEC_E_RLP;
    if (rlp_u256(&f[2], &t.max_priority_fee) != 0) return TXDEC_E_RLP;
    if (rlp_u256(&f[3], &t.max_fee) != 0) return TXDEC_E_RLP;
    if (rlp_u64(&f[4], &t.gas_limit) != 0) return TXDEC_E_RLP;

    /* `to`: twenty bytes, or the EMPTY string for a contract creation. Those
       are different transactions and must not be confused — twenty zero bytes
       is an address, not an absence. */
    if (f[5].is_list) return TXDEC_E_RLP;
    if (f[5].len == 0) {
        t.has_to = 0;
    } else if (f[5].len == 20) {
        t.has_to = 1;
        uint8_t be[32];
        memset(be, 0, 12);
        memcpy(be + 12, f[5].p, 20);
        for (int limb = 0; limb < 4; limb++) {
            uint64_t v = 0;
            const uint8_t *q = be + (3 - limb) * 8;
            for (int i = 0; i < 8; i++) v = (v << 8) | q[i];
            t.to.limb[limb] = v;
        }
        memcpy(view->to, f[5].p, 20);
    } else {
        return TXDEC_E_RLP;
    }

    if (rlp_u256(&f[6], &t.value) != 0) return TXDEC_E_RLP;

    if (f[7].is_list) return TXDEC_E_RLP;
    if (f[7].len > TXSIGN_MAX_DATA) return TXDEC_E_TOO_BIG;
    t.data = f[7].len ? f[7].p : NULL;
    t.data_len = f[7].len;

    if (!f[8].is_list) return TXDEC_E_RLP;
    if (f[8].len != 0) return TXDEC_E_ACCESS_LIST;

    /* THE CHECK. Re-encode the fields with the encoder that produces what is
       signed, and require the bytes back. A field read into the wrong slot,
       a length misread, a scalar taken as an address — each changes the
       encoding, so surviving this means the decode is the transaction. */
    static uint8_t scratch[TXSIGN_MAX_RAW];
    size_t n = 0;
    WitStatus wst = wit_tx_sigpayload(&t, scratch, sizeof scratch, &n);
    if (wst != WIT_OK) return TXDEC_E_ENCODE;
    if (n != (size_t)len || memcmp(scratch, raw, n) != 0) {
        if (diag) {
            uint32_t i = 0, bound = (n < (size_t)len) ? (uint32_t)n : len;
            while (i < bound && scratch[i] == raw[i]) i++;
            diag->reenc_len = (uint32_t)n;
            diag->first_diff = i;
        }
        return TXDEC_E_MISMATCH;
    }

    view->has_to    = t.has_to ? 1 : 0;
    view->chain_id  = t.chain_id;
    view->nonce     = t.nonce;
    view->gas_limit = t.gas_limit;
    view->data_len  = t.data_len;
    rlp_be32(&f[6], view->value);
    rlp_be32(&f[3], view->max_fee);
    rlp_be32(&f[2], view->max_priority_fee);
    if (t.data_len >= 4) {
        memcpy(view->selector, t.data, 4);
        view->has_selector = 1;
    }
    // `t.data` points INTO `raw`, so the caller keeps `raw` alive for as long
    // as it uses this. Copying it instead would need a buffer the size of the
    // largest calldata, which is the thing the cross-check above exists to
    // make unnecessary.
    if (out_tx) *out_tx = t;
    return TXDEC_OK;
}
