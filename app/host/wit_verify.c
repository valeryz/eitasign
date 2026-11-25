/* wit_verify.c — binding the bundle to one block hash the user can check.
 *
 * The chain of custody, in the order it has to be established (witness.h):
 *
 *   1. keccak256(anchor header RLP) == headers[0].block_hash
 *   2. parentHash / stateRoot / number / timestamp parsed OUT of that RLP
 *      match the cached fields, so nothing in the struct is trusted
 *   3. headers[i+1].block_hash == headers[i].parent_hash — the BLOCKHASH window
 *   4. every account proves against headers[0].state_root        (MPT)
 *   5. every slot proves against its account's storage_root       (MPT)
 *   6. keccak256(code) == account.code_hash
 *
 * 1-3 and 6 are here and are pure hashing plus RLP structure. 4 and 5 are the
 * Merkle-Patricia walk, in wit_mpt.c.
 *
 * `verified` is set only when every one of the six passes, and nothing else in
 * the tree sets it, so a bundle that fails any check cannot be read at all.
 */
#include "witness.h"

#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

/* wit_mpt.c */
WitStatus wit_mpt_account(const WitBundle *b, const u256_t *state_root, const WitAccount *a);
WitStatus wit_mpt_slot(const WitBundle *b, const u256_t *storage_root, const WitSlot *s);

/* ---- minimal RLP, enough for a block header ---------------------------- *
 * A header is a list of items; we need items 0 (parentHash), 3 (stateRoot),
 * 8 (number) and 11 (timestamp). Only what that needs is implemented, and
 * every length is checked against the remaining bytes before it is used.    */

typedef struct { const uint8_t *p; uint32_t len; } RlpItem;

/* Decode one item at *pos. On success *pos advances past it. */
static WitStatus rlp_next(const uint8_t *buf, uint32_t len, uint32_t *pos, RlpItem *out) {
    if (*pos >= len) return WIT_E_HEADER_RLP;
    uint8_t b = buf[*pos];
    uint32_t hdr, plen;
    if (b <= 0x7f)            { hdr = 0; plen = 1; }                 /* single byte */
    else if (b <= 0xb7)       { hdr = 1; plen = (uint32_t)(b - 0x80); }
    else if (b <= 0xbf) {
        uint32_t n = (uint32_t)(b - 0xb7);
        if (n > 4 || *pos + 1u + n > len) return WIT_E_HEADER_RLP;
        plen = 0;
        for (uint32_t i = 0; i < n; i++) plen = (plen << 8) | buf[*pos + 1 + i];
        hdr = 1 + n;
    }
    else if (b <= 0xf7)       { hdr = 1; plen = (uint32_t)(b - 0xc0); }   /* short list */
    else {
        uint32_t n = (uint32_t)(b - 0xf7);
        if (n > 4 || *pos + 1u + n > len) return WIT_E_HEADER_RLP;
        plen = 0;
        for (uint32_t i = 0; i < n; i++) plen = (plen << 8) | buf[*pos + 1 + i];
        hdr = 1 + n;
    }
    if ((uint64_t)*pos + hdr + plen > (uint64_t)len) return WIT_E_HEADER_RLP;
    out->p = buf + *pos + hdr;
    out->len = plen;
    *pos += hdr + plen;
    return WIT_OK;
}

/* The payload of the outer list. */
static WitStatus rlp_list(const uint8_t *buf, uint32_t len, RlpItem *out) {
    if (len == 0 || buf[0] < 0xc0) return WIT_E_HEADER_RLP;
    uint32_t pos = 0;
    return rlp_next(buf, len, &pos, out);
}

/* A 32-byte RLP string as a u256 (big-endian). Rejects any other length: a
 * hash field that is not 32 bytes is a malformed header, not a short integer. */
static WitStatus rlp_hash32(const RlpItem *it, u256_t *out) {
    if (it->len != 32) return WIT_E_HEADER_RLP;
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *p = it->p + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        out->limb[i] = w;
    }
    return WIT_OK;
}

/* A minimal-length big-endian RLP integer as u64. */
static WitStatus rlp_u64(const RlpItem *it, uint64_t *out) {
    if (it->len > 8) return WIT_E_HEADER_RLP;
    if (it->len > 1 && it->p[0] == 0) return WIT_E_HEADER_RLP;   /* not minimal */
    uint64_t v = 0;
    for (uint32_t i = 0; i < it->len; i++) v = (v << 8) | it->p[i];
    *out = v;
    return WIT_OK;
}

static int u256_eq(const u256_t *a, const u256_t *b) {
    return a->limb[0] == b->limb[0] && a->limb[1] == b->limb[1] &&
           a->limb[2] == b->limb[2] && a->limb[3] == b->limb[3];
}

/* Field indices in a block header's RLP list (unchanged from frontier through
 * Cancun — the post-London additions are all appended). */
enum { HDR_PARENT = 0, HDR_STATE_ROOT = 3, HDR_NUMBER = 8, HDR_TIMESTAMP = 11,
       HDR_MIN_FIELDS = 15 };

static WitStatus check_header(const WitBundle *b, const WitBlockHeader *hd) {
    const uint8_t *rlp = b->blob + hd->rlp_off;
    uint32_t len = hd->rlp_len;

    /* 1. the hash the user is shown is the hash of these bytes */
    uint8_t digest[32];
    eita_keccak256(rlp, len, digest);
    u256_t got;
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *p = digest + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        got.limb[i] = w;
    }
    if (!u256_eq(&got, &hd->block_hash)) return WIT_E_HEADER_HASH;

    /* 2. the fields come out of the RLP, not out of the struct */
    RlpItem list;
    WitStatus st = rlp_list(rlp, len, &list);
    if (st) return st;

    uint32_t pos = 0;
    u256_t parent, state_root;
    uint64_t number = 0, timestamp = 0;
    int seen = 0;
    for (uint32_t i = 0; pos < list.len; i++) {
        RlpItem it;
        if ((st = rlp_next(list.p, list.len, &pos, &it))) return st;
        switch (i) {
        case HDR_PARENT:      if ((st = rlp_hash32(&it, &parent))) return st; seen++; break;
        case HDR_STATE_ROOT:  if ((st = rlp_hash32(&it, &state_root))) return st; seen++; break;
        case HDR_NUMBER:      if ((st = rlp_u64(&it, &number))) return st; seen++; break;
        case HDR_TIMESTAMP:   if ((st = rlp_u64(&it, &timestamp))) return st; seen++; break;
        default: break;
        }
        if (i + 1 >= HDR_MIN_FIELDS && seen == 4 && pos >= list.len) break;
    }
    if (seen != 4) return WIT_E_HEADER_RLP;

    if (!u256_eq(&parent, &hd->parent_hash))      return WIT_E_HEADER_RLP;
    if (!u256_eq(&state_root, &hd->state_root))   return WIT_E_HEADER_RLP;
    if (number != hd->number)                     return WIT_E_HEADER_RLP;
    if (timestamp != hd->timestamp)               return WIT_E_HEADER_RLP;
    return WIT_OK;
}

static WitStatus check_code(const WitBundle *b) {
    static const u256_t keccak_empty = {{
        0x7bfad8045d85a470ULL, 0xe500b653ca82273bULL,
        0x927e7db2dcc703c0ULL, 0xc5d2460186f7233cULL }};
    for (uint32_t i = 0; i < b->h->n_accounts; i++) {
        const WitAccount *a = &b->accounts[i];
        if (a->code_index == WIT_NONE) {
            /* no bytes carried: only legal for an account with no code */
            if (!u256_eq(&a->code_hash, &keccak_empty) &&
                !(a->flags & WIT_ACCT_EMPTY)) return WIT_E_NO_CODE;
            continue;
        }
        const WitCode *c = &b->codes[a->code_index];
        uint8_t digest[32];
        eita_keccak256(b->blob + c->blob_off, c->len, digest);
        u256_t got;
        for (int k = 0; k < 4; k++) {
            uint64_t w = 0;
            const uint8_t *p = digest + (3 - k) * 8;
            for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
            got.limb[k] = w;
        }
        if (!u256_eq(&got, &a->code_hash)) return WIT_E_CODE_HASH;
        /* the padding evm_state.h requires must actually be zero, or a PUSH
         * at the end of the code reads whatever the producer left there */
        const uint8_t *pad = b->blob + c->blob_off + c->len;
        for (uint32_t j = 0; j < c->pad_len; j++)
            if (pad[j] != 0) return WIT_E_CODE_PAD;
    }
    return WIT_OK;
}

WitStatus wit_verify(WitBundle *b) {
    WitStatus st;
    b->verified = 0;
    if (!b->h || b->h->n_headers == 0) return WIT_E_TRUNCATED;

    /* 1-2, every carried header */
    for (uint32_t i = 0; i < b->h->n_headers; i++)
        if ((st = check_header(b, &b->headers[i]))) return st;

    /* 3. the window is a chain back from the anchor */
    for (uint32_t i = 0; i + 1 < b->h->n_headers; i++) {
        if (b->headers[i + 1].number + 1 != b->headers[i].number) return WIT_E_HEADER_CHAIN;
        if (!u256_eq(&b->headers[i + 1].block_hash, &b->headers[i].parent_hash))
            return WIT_E_HEADER_CHAIN;
    }

    /* 6. code is self-verifying against its account */
    if ((st = check_code(b))) return st;

    /* 4. every account against the anchor's state root */
    for (uint32_t i = 0; i < b->h->n_accounts; i++)
        if ((st = wit_mpt_account(b, &b->headers[0].state_root, &b->accounts[i]))) return st;

    /* 5. every slot against its own account's storage root */
    for (uint32_t i = 0; i < b->h->n_slots; i++) {
        const WitSlot *s = &b->slots[i];
        const WitAccount *a = &b->accounts[s->account];
        if ((st = wit_mpt_slot(b, &a->storage_root, s))) return st;
    }

    b->verified = 1;
    return WIT_OK;
}
