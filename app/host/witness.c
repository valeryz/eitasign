/* witness.c — opening a bundle and looking things up in it. witness.h is the
 * design; this is the mechanics. No allocation, no copying: every accessor
 * returns a pointer into the caller's buffer.
 *
 * `wit_open` is deliberately paranoid. The bundle is attacker-controlled
 * input: it arrives over USB from a host that may be compromised, and the
 * whole point of the device is to be right anyway. So every offset, length,
 * count and index is checked before anything reads through it, the ordering
 * invariant the binary searches rely on is CHECKED rather than assumed, and
 * duplicates are rejected so that "which entry wins" is never a question.
 */
#include "witness.h"

#include <string.h>

/* ---- u256 comparison, on the engine's limb order ----------------------- *
 * limb[0] is least significant (evm_state.h), so an ordering comparison walks
 * from limb[3] down. Addresses and slot keys are compared as 256-bit numbers,
 * which is the canonical order the bundle must be sorted in.               */
static int u256_cmp(const u256_t *a, const u256_t *b) {
    for (int i = 3; i >= 0; i--) {
        if (a->limb[i] < b->limb[i]) return -1;
        if (a->limb[i] > b->limb[i]) return 1;
    }
    return 0;
}

const char *wit_status_str(WitStatus s) {
    switch (s) {
    case WIT_OK:               return "ok";
    case WIT_E_MAGIC:          return "not a witness bundle";
    case WIT_E_TRUNCATED:      return "witness bundle is truncated";
    case WIT_E_ALIGN:          return "witness bundle is misaligned";
    case WIT_E_ORDER:          return "witness bundle is not in canonical order";
    case WIT_E_DUPLICATE:      return "witness bundle has duplicate entries";
    case WIT_E_RANGE:          return "witness bundle has an out-of-range index";
    case WIT_E_UNVERIFIED:     return "witness bundle has not been verified";
    case WIT_E_HEADER_HASH:    return "block header does not hash to its block hash";
    case WIT_E_HEADER_CHAIN:   return "block headers do not form a chain";
    case WIT_E_HEADER_RLP:     return "block header is malformed";
    case WIT_E_ACCOUNT_PROOF:  return "an account does not prove against the state root";
    case WIT_E_SLOT_PROOF:     return "a storage slot does not prove against its account";
    case WIT_E_CODE_HASH:      return "contract code does not match its code hash";
    case WIT_E_CODE_PAD:       return "contract code is not padded";
    case WIT_E_NO_ACCOUNT:     return "the transaction reads an account not in the witness";
    case WIT_E_NO_SLOT:        return "the transaction reads a storage slot not in the witness";
    case WIT_E_NO_CODE:        return "the transaction runs code not in the witness";
    case WIT_E_NO_BLOCKHASH:   return "the transaction reads a block hash not in the witness";
    case WIT_E_TOO_BIG:        return "the transaction's working set is too large for this device";
    case WIT_E_FORK:           return "this device does not implement that fork";
    case WIT_E_UNSUPPORTED:    return "the transaction uses a feature this device cannot evaluate yet";
    case WIT_E_TX_MISMATCH:    return "the transaction's bytes and fields disagree";
    case WIT_E_NOT_IMPLEMENTED: return "this device cannot yet check that witness";
    case WIT_E_DEPTH:          return "the transaction nests calls deeper than this device can evaluate";
    case WIT_E_NO_FRAMES:      return "this device has no room to evaluate a sub-call";
    case WIT_E_PRECOMPILE:     return "the transaction calls a precompiled contract this device does not implement";
    case WIT_E_DELEGATION:     return "the transaction calls an account that delegates its code (EIP-7702)";
    case WIT_E_NO_CREATE:      return "the transaction deploys a contract, which this device cannot evaluate yet";
    case WIT_E_NO_SELFDESTRUCT: return "the transaction self-destructs a contract, which this device cannot evaluate yet";
    case WIT_E_REVERT:         return "a reverting sub-call's state could not be restored";
    case WIT_E_BALANCE:        return "the sender cannot afford this transaction";
    }
    return "unknown witness error";
}

/* ---- structural validation --------------------------------------------- */

/* `off .. off + n*size` lies inside the buffer, and `off` is 8-aligned.
 * Computed in 64-bit so that a hostile count cannot wrap. */
static WitStatus section_ok(size_t len, uint32_t off, uint64_t n, uint64_t size) {
    if (off % 8u) return WIT_E_ALIGN;
    uint64_t end = (uint64_t)off + n * size;
    if (end > (uint64_t)len) return WIT_E_TRUNCATED;
    return WIT_OK;
}

WitStatus wit_open(WitBundle *b, const uint8_t *buf, size_t len) {
    memset(b, 0, sizeof *b);
    if (!buf || len < sizeof(WitHeaderBlock)) return WIT_E_TRUNCATED;
    /* the buffer itself must be 8-aligned: every section is read as u256_t and
     * bao1x traps a misaligned load (witness.h) */
    if ((uintptr_t)buf % 8u) return WIT_E_ALIGN;

    const WitHeaderBlock *h = (const WitHeaderBlock *)buf;
    if (h->magic != WIT_MAGIC || h->version != WIT_VERSION) return WIT_E_MAGIC;
    if (h->total_len != len) return WIT_E_TRUNCATED;

    if (h->n_accounts > WIT_MAX_ACCOUNTS || h->n_slots > WIT_MAX_SLOTS ||
        h->n_codes > WIT_MAX_CODES || h->n_headers > WIT_MAX_HEADERS)
        return WIT_E_TOO_BIG;
    if (h->n_headers == 0) return WIT_E_TRUNCATED;   /* no anchor, no trust */

    WitStatus st;
    if ((st = section_ok(len, h->off_accounts,    h->n_accounts,    sizeof(WitAccount))))     return st;
    if ((st = section_ok(len, h->off_slots,       h->n_slots,       sizeof(WitSlot))))        return st;
    if ((st = section_ok(len, h->off_codes,       h->n_codes,       sizeof(WitCode))))        return st;
    if ((st = section_ok(len, h->off_headers,     h->n_headers,     sizeof(WitBlockHeader)))) return st;
    if ((st = section_ok(len, h->off_proof_nodes, h->n_proof_nodes, sizeof(WitBlobRef))))     return st;
    if ((st = section_ok(len, h->off_blob,        h->blob_len,      1)))                      return st;

    b->buf         = buf;
    b->len         = len;
    b->h           = h;
    b->accounts    = (const WitAccount *)    (buf + h->off_accounts);
    b->slots       = (const WitSlot *)       (buf + h->off_slots);
    b->codes       = (const WitCode *)       (buf + h->off_codes);
    b->headers     = (const WitBlockHeader *)(buf + h->off_headers);
    b->proof_nodes = (const WitBlobRef *)    (buf + h->off_proof_nodes);
    b->blob        = buf + h->off_blob;
    b->verified    = 0;

    /* every blob reference inside the blob */
    for (uint32_t i = 0; i < h->n_proof_nodes; i++) {
        uint64_t end = (uint64_t)b->proof_nodes[i].off + b->proof_nodes[i].len;
        if (end > (uint64_t)h->blob_len) return WIT_E_TRUNCATED;
    }
    for (uint32_t i = 0; i < h->n_codes; i++) {
        const WitCode *c = &b->codes[i];
        if (c->pad_len < WIT_CODE_PAD) return WIT_E_CODE_PAD;
        uint64_t end = (uint64_t)c->blob_off + c->len + c->pad_len;
        if (end > (uint64_t)h->blob_len) return WIT_E_TRUNCATED;
    }
    for (uint32_t i = 0; i < h->n_headers; i++) {
        uint64_t end = (uint64_t)b->headers[i].rlp_off + b->headers[i].rlp_len;
        if (end > (uint64_t)h->blob_len) return WIT_E_TRUNCATED;
    }
    if ((uint64_t)h->off_tx + h->tx_len > (uint64_t)h->blob_len) return WIT_E_TRUNCATED;

    /* accounts: strictly ascending by address, indices in range, and each
     * account's slot run inside the slots section */
    for (uint32_t i = 0; i < h->n_accounts; i++) {
        const WitAccount *a = &b->accounts[i];
        if (i) {
            int c = u256_cmp(&b->accounts[i - 1].address, &a->address);
            if (c == 0) return WIT_E_DUPLICATE;
            if (c > 0)  return WIT_E_ORDER;
        }
        if (a->code_index != WIT_NONE && a->code_index >= h->n_codes) return WIT_E_RANGE;
        if ((uint64_t)a->slot_first + a->slot_count > (uint64_t)h->n_slots) return WIT_E_RANGE;
        if ((uint64_t)a->proof_first + a->proof_count > (uint64_t)h->n_proof_nodes) return WIT_E_RANGE;
    }

    /* slots: ascending by (account, key), each pointing at its own account,
     * and each account's declared run matching where its slots actually are */
    for (uint32_t i = 0; i < h->n_slots; i++) {
        const WitSlot *s = &b->slots[i];
        if (s->account >= h->n_accounts) return WIT_E_RANGE;
        if ((uint64_t)s->proof_first + s->proof_count > (uint64_t)h->n_proof_nodes) return WIT_E_RANGE;
        if (i) {
            const WitSlot *p = &b->slots[i - 1];
            if (s->account < p->account) return WIT_E_ORDER;
            if (s->account == p->account) {
                int c = u256_cmp(&p->key, &s->key);
                if (c == 0) return WIT_E_DUPLICATE;
                if (c > 0)  return WIT_E_ORDER;
            }
        }
    }
    for (uint32_t i = 0; i < h->n_accounts; i++) {
        const WitAccount *a = &b->accounts[i];
        for (uint32_t j = 0; j < a->slot_count; j++)
            if (b->slots[a->slot_first + j].account != i) return WIT_E_ORDER;
    }
    return WIT_OK;
}

/* ---- lookups ----------------------------------------------------------- */

WitStatus wit_find_account(const WitBundle *b, const u256_t *addr,
                           uint32_t *index, const WitAccount **out) {
    if (!b->verified) return WIT_E_UNVERIFIED;
    uint32_t lo = 0, hi = b->h->n_accounts;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        int c = u256_cmp(&b->accounts[mid].address, addr);
        if (c == 0) {
            if (index) *index = mid;
            if (out) *out = &b->accounts[mid];
            return WIT_OK;
        }
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return WIT_E_NO_ACCOUNT;
}

WitStatus wit_find_slot(const WitBundle *b, uint32_t account, const u256_t *key,
                        const u256_t **out) {
    if (!b->verified) return WIT_E_UNVERIFIED;
    if (account >= b->h->n_accounts) return WIT_E_RANGE;
    const WitAccount *a = &b->accounts[account];
    uint32_t lo = a->slot_first, hi = a->slot_first + a->slot_count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        int c = u256_cmp(&b->slots[mid].key, key);
        if (c == 0) {
            if (out) *out = &b->slots[mid].value;
            return WIT_OK;
        }
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return WIT_E_NO_SLOT;
}

WitStatus wit_find_code(const WitBundle *b, uint32_t account,
                        const uint8_t **code, uint64_t *len) {
    if (!b->verified) return WIT_E_UNVERIFIED;
    if (account >= b->h->n_accounts) return WIT_E_RANGE;
    const WitAccount *a = &b->accounts[account];
    if (a->code_index == WIT_NONE) {
        /* No code carried. That is correct only for an account with no code;
         * an account WITH code whose bytes were left out is a refusal, not an
         * empty program — running the wrong code is the worst outcome here. */
        static const u256_t keccak_empty = {{
            /* keccak256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470,
               as four little-endian limbs */
            0x7bfad8045d85a470ULL, 0xe500b653ca82273bULL,
            0x927e7db2dcc703c0ULL, 0xc5d2460186f7233cULL }};
        if (u256_cmp(&a->code_hash, &keccak_empty) != 0) return WIT_E_NO_CODE;
        if (code) *code = b->blob;      /* a valid, never-dereferenced pointer */
        if (len) *len = 0;
        return WIT_OK;
    }
    const WitCode *c = &b->codes[a->code_index];
    if (code) *code = b->blob + c->blob_off;
    if (len) *len = c->len;
    return WIT_OK;
}

WitStatus wit_find_block_hash(const WitBundle *b, uint64_t number, u256_t *out) {
    if (!b->verified) return WIT_E_UNVERIFIED;
    for (uint32_t i = 0; i < b->h->n_headers; i++)
        if (b->headers[i].number == number) {
            if (out) *out = b->headers[i].block_hash;
            return WIT_OK;
        }
    /* EVM semantics for a number outside the last 256 blocks is zero, but this
     * device cannot tell "outside the window" from "the producer left it out",
     * so it refuses. The producer must carry the window it claims. */
    return WIT_E_NO_BLOCKHASH;
}

WitStatus wit_anchor(const WitBundle *b, uint64_t *number, u256_t *block_hash) {
    if (!b->h || b->h->n_headers == 0) return WIT_E_TRUNCATED;
    if (number) *number = b->headers[0].number;
    if (block_hash) *block_hash = b->headers[0].block_hash;
    return WIT_OK;
}

WitStatus wit_tx(const WitBundle *b, const uint8_t **tx, uint32_t *len) {
    if (!b->h) return WIT_E_TRUNCATED;
    if (tx) *tx = b->blob + b->h->off_tx;
    if (len) *len = b->h->tx_len;
    return WIT_OK;
}
