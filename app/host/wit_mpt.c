/* wit_mpt.c — the Merkle-Patricia proof walk.
 *
 * This is the step that turns "the producer says slot X is 42" into "slot X is
 * 42 at the state root inside the block header the user is looking at". It is
 * the most security-critical code in the host layer: a bug here accepts a
 * forged state and the device signs a transaction whose effect it has
 * mis-described. So the implementation is deliberately narrow and refuses
 * everything it is not sure about.
 *
 * ## The two proofs
 *
 *   account:  key = keccak256(address)        root = header.stateRoot
 *             value = RLP[nonce, balance, storageRoot, codeHash]
 *   slot:     key = keccak256(slot key)       root = account.storageRoot
 *             value = RLP(minimal big-endian of the value)
 *
 * Both are "secure" tries — the key is a hash, so the path is 64 nibbles and
 * its depth is bounded in practice by the number of accounts, not by anything
 * an attacker picks.
 *
 * ## Absence is a proof too, and it has to be
 *
 * A storage slot holding zero is ABSENT from the trie, not present-with-zero;
 * so is an account that does not exist. If absence were unprovable the device
 * could never confirm that a slot really is zero, and "not in the bundle"
 * would have to mean "probably zero" — the exact collapse witness.h exists to
 * prevent. So the walk returns inclusion and exclusion as distinct outcomes
 * and the caller checks which one it expected.
 *
 * ## Why the proof nodes must be in root-to-leaf order
 *
 * The alternative is to hash every node up front and look each child up by
 * hash, which needs scratch space proportional to the proof and makes the cost
 * quadratic in a bundle an attacker sizes. Ordered nodes let the walk hash
 * each one exactly once, with no scratch and no search: node 0 must hash to
 * the root, and node i+1 must hash to the reference we just followed.
 *
 * That is what `eth_getProof` returns, and treating the order as part of the
 * format matches the canonical-order checks `wit_open` already makes. A
 * producer that shuffles them gets a refusal, not a slow path.
 *
 * ## What is claimed, and what is not
 *
 * The walk is tested against tries that test_witness.c builds with its own
 * forward encoder, anchored on the canonical empty-trie root. Those tests are
 * MUTATION-TESTED: twelve single-line mutations of the checks below, eleven of
 * which fail at least one test. The twelfth is noted at its site and is
 * defensive rather than load-bearing.
 *
 * That matters because the first version of those tests killed only four of
 * the twelve: they caught every value mismatch and no structural check at all,
 * which is the profile of a verifier that works on honest input and accepts
 * forgeries. "The tests pass" was not evidence; "the tests fail when the check
 * is removed" is.
 *
 * ## Conformance — the gate that used to be open here
 *
 * Both of those were statements about tests written by the same author as the
 * verifier, so a shared misunderstanding of Ethereum's encoding would have
 * satisfied both. `test_mpt_conformance.c` closes that, two ways:
 *
 * * **25 published trie roots** from `ethereum/tests` (`TrieTests/*.json`,
 *   including the secure-trie variants whose keys are keccak hashes, as ours
 *   are) are reproduced by the test's forward encoder — and that encoder is
 *   compared byte for byte against `test_mpt_support.h`'s wherever both can
 *   encode a node (90 leaves, 37 branches), so the roots pin the encoder the
 *   other tests actually build with, not a copy of it.
 * * **one real `eth_getProof` response**, mainnet block 26494183, walked end
 *   to end: `keccak256(header RLP)` equals the block hash three independent
 *   RPC endpoints report, the state root is parsed out of those bytes, WETH's
 *   account proves against it, three storage slots prove against its storage
 *   root (one of them zero, proved by ABSENCE), a second account proves
 *   NON-EXISTENT, and `keccak256(code) == codeHash`. Seven single-byte
 *   negative controls on that bundle each require a named refusal.
 *
 * One block and one contract is a conformance witness, not a survey. What it
 * does establish is that this file reads the encoding the network actually
 * uses, which is what no amount of self-built tries could.
 */
#include "witness.h"

#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

/* ------------------------------------------------------------------ RLP ---
 * A second, independent RLP decoder from the one in wit_verify.c, because
 * that one is specialised to a block header's flat list and this one has to
 * walk nested nodes. Shared helpers would have to serve both and would be
 * harder to read than either. */

typedef struct { const uint8_t *p; uint32_t len; int is_list; } Rlp;

static WitStatus rlp_at(const uint8_t *buf, uint32_t len, uint32_t *pos, Rlp *out) {
    if (*pos >= len) return WIT_E_SLOT_PROOF;
    uint8_t b = buf[*pos];
    uint32_t hdr, plen;
    int list = 0;
    if (b <= 0x7f) {
        out->p = buf + *pos; out->len = 1; out->is_list = 0;
        *pos += 1;
        return WIT_OK;
    } else if (b <= 0xb7) { hdr = 1; plen = (uint32_t)(b - 0x80); }
    else if (b <= 0xbf) {
        uint32_t n = (uint32_t)(b - 0xb7);
        if (n > 4 || (uint64_t)*pos + 1 + n > len) return WIT_E_SLOT_PROOF;
        plen = 0; for (uint32_t i = 0; i < n; i++) plen = (plen << 8) | buf[*pos + 1 + i];
        hdr = 1 + n;
    } else if (b <= 0xf7) { hdr = 1; plen = (uint32_t)(b - 0xc0); list = 1; }
    else {
        uint32_t n = (uint32_t)(b - 0xf7);
        if (n > 4 || (uint64_t)*pos + 1 + n > len) return WIT_E_SLOT_PROOF;
        plen = 0; for (uint32_t i = 0; i < n; i++) plen = (plen << 8) | buf[*pos + 1 + i];
        hdr = 1 + n; list = 1;
    }
    if ((uint64_t)*pos + hdr + plen > (uint64_t)len) return WIT_E_SLOT_PROOF;
    out->p = buf + *pos + hdr;
    out->len = plen;
    out->is_list = list;
    *pos += hdr + plen;
    return WIT_OK;
}

/* A trie node is 2 items (leaf or extension) or 17 (branch); anything else is
 * malformed. Two entry points, because a node reaches us two ways: as a
 * standalone proof entry (with its list header) or EMBEDDED in its parent,
 * where `rlp_at` has already consumed the header and left us the payload. */
#define MPT_MAX_ITEMS 17

static WitStatus items_of_payload(const uint8_t *pay, uint32_t len, Rlp *items, uint32_t *n) {
    uint32_t pos = 0;
    *n = 0;
    while (pos < len) {
        if (*n == MPT_MAX_ITEMS) return WIT_E_SLOT_PROOF;
        WitStatus st = rlp_at(pay, len, &pos, &items[*n]);
        if (st) return st;
        (*n)++;
    }
    if (*n != 2 && *n != 17) return WIT_E_SLOT_PROOF;
    return WIT_OK;
}

/* The outer list's payload, for a node that arrived as its own proof entry. */
static WitStatus node_payload(const uint8_t *node, uint32_t len,
                              const uint8_t **pay, uint32_t *pay_len) {
    uint32_t pos = 0;
    Rlp outer;
    WitStatus st = rlp_at(node, len, &pos, &outer);
    if (st) return st;
    if (!outer.is_list || pos != len) return WIT_E_SLOT_PROOF;
    *pay = outer.p;
    *pay_len = outer.len;
    return WIT_OK;
}

/* ------------------------------------------------- keys and encodings --- */

/* nibble i of a byte string, most significant first */
static uint8_t nib(const uint8_t *k, uint32_t i) {
    return (i & 1u) ? (uint8_t)(k[i >> 1] & 0x0fu) : (uint8_t)(k[i >> 1] >> 4);
}

/* Hex-prefix decoding (the "compact" encoding). The first nibble carries two
 * flags: bit 1 = this is a leaf (the path terminates), bit 0 = the path has an
 * odd number of nibbles, in which case the low nibble of byte 0 is already
 * part of it. */
static WitStatus hp_decode(const Rlp *it, int *is_leaf, uint32_t *first_nib, uint32_t *n_nibs) {
    if (it->len == 0) return WIT_E_SLOT_PROOF;
    uint8_t flags = (uint8_t)(it->p[0] >> 4);
    if (flags > 3) return WIT_E_SLOT_PROOF;
    *is_leaf = (flags & 2) != 0;
    int odd = (flags & 1) != 0;
    if (!odd && (it->p[0] & 0x0fu)) return WIT_E_SLOT_PROOF;   /* must be zero-padded */
    *first_nib = odd ? 1u : 2u;
    *n_nibs = it->len * 2u - *first_nib;
    return WIT_OK;
}

static void u256_to_be(const u256_t *v, uint8_t out[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t w = v->limb[3 - i];
        for (int j = 0; j < 8; j++) out[i * 8 + j] = (uint8_t)(w >> (56 - 8 * j));
    }
}

/* ------------------------------------------------------------- the walk --- */

typedef enum { MPT_INCLUDED, MPT_EXCLUDED } MptOutcome;

/* Walk `key` (32 bytes) from `root` through the ordered proof nodes.
 *
 * On MPT_INCLUDED, *val / *val_len is the leaf's value, pointing into the
 * bundle. On MPT_EXCLUDED the key is proved absent. Any inconsistency —
 * a node that does not hash to its reference, a malformed node, a path that
 * does not match, nodes left over or missing — is `fail`. */
static WitStatus mpt_walk(const WitBundle *b, const u256_t *root,
                          const uint8_t key[32],
                          uint32_t proof_first, uint32_t proof_count,
                          WitStatus fail,
                          MptOutcome *outcome, const uint8_t **val, uint32_t *val_len) {
    uint8_t expect[32];
    u256_to_be(root, expect);

    /* The empty trie contains nothing, and no node can hash to its root. */
    static const uint8_t EMPTY_ROOT[32] = {
        0x56,0xe8,0x1f,0x17,0x1b,0xcc,0x55,0xa6,0xff,0x83,0x45,0xe6,0x92,0xc0,0xf8,0x6e,
        0x5b,0x48,0xe0,0x1b,0x99,0x6c,0xad,0xc0,0x01,0x62,0x2f,0xb5,0xe3,0x63,0xb4,0x21 };
    if (memcmp(expect, EMPTY_ROOT, 32) == 0) {
        if (proof_count != 0) return fail;
        *outcome = MPT_EXCLUDED;
        return WIT_OK;
    }

    uint32_t consumed = 0;          /* key nibbles matched so far */
    uint32_t idx = 0;               /* next unused proof node */
    const uint8_t *pay = NULL;      /* the current node's item payload */
    uint32_t pay_len = 0;
    int embedded = 0;               /* the payload came from a parent, unhashed */

    for (;;) {
        if (!embedded) {
            if (idx >= proof_count) return fail;        /* the proof ends mid-path */
            const WitBlobRef *r = &b->proof_nodes[proof_first + idx++];
            const uint8_t *node = b->blob + r->off;
            uint8_t h[32];
            eita_keccak256(node, r->len, h);
            if (memcmp(h, expect, 32) != 0) return fail;
            if (node_payload(node, r->len, &pay, &pay_len)) return fail;
        }
        embedded = 0;

        Rlp it[MPT_MAX_ITEMS];
        uint32_t n = 0;
        if (items_of_payload(pay, pay_len, it, &n)) return fail;

        const Rlp *child;
        if (n == 17) {
            /* branch: sixteen children, plus a value for a key ending here */
            if (consumed == 64) {
                if (idx != proof_count) return fail;    /* unused nodes */
                if (it[16].len == 0) *outcome = MPT_EXCLUDED;
                else { *outcome = MPT_INCLUDED; *val = it[16].p; *val_len = it[16].len; }
                return WIT_OK;
            }
            child = &it[nib(key, consumed)];
            consumed++;
        } else {
            int is_leaf; uint32_t first, nibs;
            if (hp_decode(&it[0], &is_leaf, &first, &nibs)) return fail;
            if (consumed + nibs > 64) return fail;
            for (uint32_t i = 0; i < nibs; i++) {
                uint32_t j = first + i;
                uint8_t pn = (j & 1u) ? (uint8_t)(it[0].p[j >> 1] & 0x0fu)
                                      : (uint8_t)(it[0].p[j >> 1] >> 4);
                if (pn != nib(key, consumed + i)) {
                    /* The path diverges: the key cannot be anywhere under this
                     * node, which IS a proof of absence. */
                    if (idx != proof_count) return fail;
                    *outcome = MPT_EXCLUDED;
                    return WIT_OK;
                }
            }
            consumed += nibs;
            if (is_leaf) {
                if (consumed != 64) return fail;        /* a leaf must end the key */
                if (idx != proof_count) return fail;
                *outcome = MPT_INCLUDED;
                *val = it[1].p;
                *val_len = it[1].len;
                return WIT_OK;
            }
            child = &it[1];                             /* extension */
        }

        if (child->len == 0) {                          /* an empty slot: absent */
            if (idx != proof_count) return fail;
            *outcome = MPT_EXCLUDED;
            return WIT_OK;
        }
        if (!child->is_list) {
            /* A node reference is always a 32-byte hash. The length check is
             * defensive rather than load-bearing: removing it is not
             * observable through this file's tests, because a walk that
             * follows 32 bytes read from a shorter item then runs out of
             * proof nodes or mismatches the next hash. It stays because the
             * alternative is performing a 12-byte over-read of an
             * attacker-supplied buffer to find that out. */
            if (child->len != 32) return fail;
            memcpy(expect, child->p, 32);               /* follow the hash */
            continue;
        }
        /* An embedded node: a node whose encoding is under 32 bytes lives in
         * its parent instead of being referenced by hash, so it consumes no
         * proof entry and there is no hash to check. `rlp_at` already stripped
         * its header, so the payload is what we have. */
        pay = child->p;
        pay_len = child->len;
        embedded = 1;
    }
}

/* ---------------------------------------------- expected leaf values --- */

/* RLP of a minimal big-endian integer, which is how the trie stores a nonce,
 * a balance and a storage value. Zero encodes as the empty string. */
static uint32_t rlp_uint(const u256_t *v, uint8_t *out) {
    uint8_t be[32];
    u256_to_be(v, be);
    uint32_t i = 0;
    while (i < 32 && be[i] == 0) i++;
    uint32_t n = 32 - i;
    if (n == 0) { out[0] = 0x80; return 1; }
    if (n == 1 && be[31] <= 0x7f) { out[0] = be[31]; return 1; }
    out[0] = (uint8_t)(0x80 + n);
    memcpy(out + 1, be + i, n);
    return 1 + n;
}

static uint32_t rlp_hash(const u256_t *v, uint8_t *out) {
    out[0] = 0xa0;
    u256_to_be(v, out + 1);
    return 33;
}

/* RLP[nonce, balance, storageRoot, codeHash] — the account as the state trie
 * stores it. */
static uint32_t rlp_account(const WitAccount *a, uint8_t *out) {
    uint8_t body[128];
    uint32_t n = 0;
    u256_t nonce = {{ a->nonce, 0, 0, 0 }};
    n += rlp_uint(&nonce, body + n);
    n += rlp_uint(&a->balance, body + n);
    n += rlp_hash(&a->storage_root, body + n);
    n += rlp_hash(&a->code_hash, body + n);
    if (n <= 55) { out[0] = (uint8_t)(0xc0 + n); memcpy(out + 1, body, n); return 1 + n; }
    out[0] = 0xf8; out[1] = (uint8_t)n; memcpy(out + 2, body, n);
    return 2 + n;
}

/* ------------------------------------------------------- the entry points --- */

WitStatus wit_mpt_account(const WitBundle *b, const u256_t *state_root,
                          const WitAccount *a) {
    uint8_t addr_be[32], key[32];
    u256_to_be(&a->address, addr_be);
    eita_keccak256(addr_be + 12, 20, key);          /* the low 20 bytes */

    MptOutcome out;
    const uint8_t *val = NULL;
    uint32_t val_len = 0;
    WitStatus st = mpt_walk(b, state_root, key, a->proof_first, a->proof_count,
                            WIT_E_ACCOUNT_PROOF, &out, &val, &val_len);
    if (st) return st;

    if (a->flags & WIT_ACCT_EMPTY) {
        /* claimed absent: the proof must say so, and the fields must be zero
         * so nothing downstream can read a balance out of a missing account */
        if (out != MPT_EXCLUDED) return WIT_E_ACCOUNT_PROOF;
        if (a->nonce || a->balance.limb[0] || a->balance.limb[1] ||
            a->balance.limb[2] || a->balance.limb[3]) return WIT_E_ACCOUNT_PROOF;
        return WIT_OK;
    }
    if (out != MPT_INCLUDED) return WIT_E_ACCOUNT_PROOF;

    uint8_t want[160];
    uint32_t want_len = rlp_account(a, want);
    if (val_len != want_len || memcmp(val, want, want_len) != 0) return WIT_E_ACCOUNT_PROOF;
    return WIT_OK;
}

WitStatus wit_mpt_slot(const WitBundle *b, const u256_t *storage_root,
                       const WitSlot *s) {
    uint8_t key_be[32], key[32];
    u256_to_be(&s->key, key_be);
    eita_keccak256(key_be, 32, key);

    MptOutcome out;
    const uint8_t *val = NULL;
    uint32_t val_len = 0;
    WitStatus st = mpt_walk(b, storage_root, key, s->proof_first, s->proof_count,
                            WIT_E_SLOT_PROOF, &out, &val, &val_len);
    if (st) return st;

    int is_zero = !(s->value.limb[0] | s->value.limb[1] | s->value.limb[2] | s->value.limb[3]);
    if (is_zero) {
        /* A zero slot is ABSENT from the trie — that is what makes "proved
         * zero" a real statement rather than an assumption. */
        return (out == MPT_EXCLUDED) ? WIT_OK : WIT_E_SLOT_PROOF;
    }
    if (out != MPT_INCLUDED) return WIT_E_SLOT_PROOF;

    uint8_t want[40];
    uint32_t want_len = rlp_uint(&s->value, want);
    if (val_len != want_len || memcmp(val, want, want_len) != 0) return WIT_E_SLOT_PROOF;
    return WIT_OK;
}
