/* test_mpt_conformance.c — evidence from OUTSIDE this repository.
 *
 * ## Why this file exists
 *
 * wit_mpt.c's header names the gap this file closes. The proof walk is tested
 * in test_witness.c against tries that test_mpt_support.h builds with its own
 * forward encoder, and those tests are mutation-tested, which is good evidence
 * that the checks are load-bearing. It is NOT evidence of conformance: the
 * builder and the verifier share an author, so one misunderstanding of
 * Ethereum's encoding would satisfy both and the tests would still pass.
 *
 * Everything here therefore comes from a source this tree did not write:
 * ethereum/tests' published trie roots, and a real mainnet `eth_getProof`.
 * Provenance — exact URLs, request parameters and sha256 of every response —
 * is in test_mpt_vectors.h, which is generated, not hand-transcribed.
 *
 * ## Part A — official trie roots pin the forward encoder
 *
 * ethereum/tests publishes sets of key/value pairs together with the root hash
 * the trie must have. This file builds each of those tries with
 * test_mpt_support.h's encoder — the same t_hp / t_rlp_bytes /
 * t_rlp_wrap_list primitives test_witness.c builds its tries from, extended
 * here with the general insert (extensions, inline children, branch values)
 * that arbitrary key sets need — and asserts the root equals the official one.
 *
 * What that establishes, exactly: if our encoder reproduces official roots,
 * the encoding is conformant, and since the verifier is tested against that
 * encoder, the verifier's decoding is transitively pinned.
 *
 * That is weaker than verifying a real proof. It says our hex-prefix encoding,
 * our node shapes and our RLP agree with the reference implementations on 25
 * published cases; it does not by itself say the walk in wit_mpt.c accepts
 * real-world proofs or rejects real-world forgeries.
 *
 * The generalised node encoders below are checked against the narrower helpers
 * they extend (c_leaf_node vs t_leaf, c_branch_node vs t_branch) on every node
 * where both apply, so "the encoder the official roots pin" and "the encoder
 * test_witness.c uses" are the same bytes and not merely similar code.
 *
 * ## Part B — one real proof, verified end to end
 *
 * Part A says nothing about `eth_getProof`'s node ordering, its exclusion
 * proofs, or real header RLP. So Part B carries one real mainnet block: its
 * header bytes, an account proof for WETH, three storage proofs (a 32-byte
 * value, a one-byte value, and a slot that is absent because it is zero), a
 * proof that an account does not exist, and the contract's code. Those four
 * JSON-RPC responses were assembled into a witness bundle by a script outside
 * this tree, so the bundle also exercises wit_open against a producer that is
 * not test_witness.c's builder.
 *
 * The whole chain of custody in witness.h runs on that data:
 *   keccak256(header RLP) == the block hash a user can check on any explorer
 *     -> stateRoot parsed out of those bytes
 *     -> WETH's nonce/balance/storageRoot/codeHash, by Merkle-Patricia proof
 *     -> three storage slots, against that storageRoot
 *     -> keccak256(code) == codeHash
 * This is one block and one contract, so it is a conformance witness, not a
 * survey: it shows the format and the walk handle real data, and it would
 * catch an encoding misunderstanding that both the builder and the verifier
 * shared. Each negative control at the end flips one byte of that bundle and
 * requires the named refusal, so a pass here cannot be vacuous.
 *
 * ## What this found
 *
 * One defect, in test_mpt_support.h and not in the device code:
 * `t_rlp_wrap_list` truncated a list-payload length over 255 bytes to a single
 * byte, which an ordinary branch node with eight or more hash children
 * reaches — so a whole class of trie was unbuildable by the tests. Found by
 * `trietest_secureTrie.json/"jeff"`, whose root branch has a 273-byte payload.
 * Fixed 2026-11-25; the check at its site is now a regression test for the
 * fix.
 *
 * Built and run by `make -C app/host conformance`. Host-only, under
 * ASan/UBSan; needs no network at run time.
 */
#include "witness.h"
#include "test_mpt_support.h"
#include "test_mpt_vectors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void eita_keccak256(const uint8_t *in, size_t len, uint8_t out[32]);

/* wit_mpt.c — the two entry points under test (declared as in wit_verify.c). */
WitStatus wit_mpt_account(const WitBundle *b, const u256_t *state_root, const WitAccount *a);
WitStatus wit_mpt_slot(const WitBundle *b, const u256_t *storage_root, const WitSlot *s);

static int failures;
static unsigned checked_roots, checked_acct_proofs, checked_leaf_vs_t_leaf,
                checked_branch_vs_t_branch, long_list_used;
static int mainnet_verified;

#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); \
                   printf("\n"); failures++; } } while (0)
#define CHECK_EQ(got, want) do { \
    WitStatus g_ = (got), w_ = (want); \
    if (g_ != w_) { printf("FAIL %s:%d: got %d (%s), want %d (%s)\n", __FILE__, __LINE__, \
                           (int)g_, wit_status_str(g_), (int)w_, wit_status_str(w_)); \
                    failures++; } } while (0)

/* A hard stop, not a CHECK: these are the test's own capacity limits, not
 * claims about the code under test, and continuing past one would make
 * everything below it meaningless rather than merely wrong. */
#define MUST(cond, msg) do { \
    if (!(cond)) { printf("ABORT %s:%d: %s\n", __FILE__, __LINE__, msg); exit(2); } \
    } while (0)

/* ---- the vector files' own little encoding ----------------------------- *
 * ethereum/tests writes a byte string either as "0x" + hex or as ASCII. Both
 * appear, sometimes in the same test, so the decode has to be the same one the
 * reference clients apply.                                                  */

static int hexv(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static uint32_t vdecode(const char *s, uint8_t *out, uint32_t cap) {
    size_t n = strlen(s);
    if (n >= 2 && s[0] == '0' && s[1] == 'x') {
        uint32_t m = 0;
        for (size_t i = 2; i + 1 < n; i += 2) {
            int hi = hexv(s[i]), lo = hexv(s[i + 1]);
            if (hi < 0 || lo < 0 || m >= cap) return 0xffffffffu;
            out[m++] = (uint8_t)(hi * 16 + lo);
        }
        return m;
    }
    if (n > cap) return 0xffffffffu;
    memcpy(out, s, n);
    return (uint32_t)n;
}

/* A 0x-prefixed 32-byte hash as the engine's u256 (limb[0] least significant,
 * so the big-endian bytes come in backwards). */
static void u256_from_hex(const char *s, u256_t *out) {
    uint8_t be[32] = {0};
    uint32_t n = vdecode(s, be, 32);
    if (n == 0xffffffffu) n = 0;
    /* right-align: "0x12" is the number 0x12, not 0x1200..00 */
    uint8_t r[32] = {0};
    if (n <= 32) memcpy(r + (32 - n), be, n);
    for (int i = 0; i < 4; i++) {
        uint64_t w = 0;
        const uint8_t *p = r + (3 - i) * 8;
        for (int j = 0; j < 8; j++) w = (w << 8) | p[j];
        out->limb[i] = w;
    }
}

static int u256_same(const u256_t *a, const u256_t *b) {
    return a->limb[0] == b->limb[0] && a->limb[1] == b->limb[1] &&
           a->limb[2] == b->limb[2] && a->limb[3] == b->limb[3];
}

/* ------------------------------------------------------------------------- *
 * A general trie builder, on test_mpt_support.h's primitives
 *
 * test_mpt_support.h encodes the three node shapes test_witness.c needs: a
 * full-depth leaf, a branch of hash children, and an all-empty branch. An
 * arbitrary key set needs more: leaves at any depth, extension nodes, branch
 * values, and children whose encoding is under 32 bytes and therefore lives
 * inline in the parent. Those are added here, on top of the same t_hp,
 * t_rlp_bytes and t_rlp_wrap_list, and cross-checked against t_leaf and
 * t_branch wherever both can encode the same node.
 * ------------------------------------------------------------------------- */

#define C_MAX_ENTRIES 64
#define C_MAX_KEY     64        /* bytes */
#define C_MAX_VAL    128        /* bytes */
#define C_MAX_ENC   1024        /* a branch of 16 hash children is 532 */
#define C_MAX_NODES  192

typedef struct {
    uint8_t  key[C_MAX_KEY];
    uint32_t klen;             /* bytes; the path is 2*klen nibbles */
    uint8_t  val[C_MAX_VAL];
    uint32_t vlen;
} CEntry;

typedef struct CNode {
    uint8_t       enc[C_MAX_ENC];
    uint32_t      enc_len;
    uint8_t       hash[32];
    int           is_branch;
    int           is_leaf;                  /* for a 2-item node */
    uint32_t      path_nibs;                /* for a 2-item node */
    uint8_t       path[2u * C_MAX_KEY];     /* its nibbles, for proof extraction */
    struct CNode *kid[16];     /* branch children; kid[0] is an extension's */
} CNode;

static CNode c_pool[C_MAX_NODES];
static uint32_t c_pool_used;

static CNode *c_alloc(void) {
    if (c_pool_used >= C_MAX_NODES) return NULL;
    CNode *n = &c_pool[c_pool_used++];
    memset(n, 0, sizeof *n);
    return n;
}

/* nibble i of a byte string, most significant first */
static uint8_t c_nib(const uint8_t *k, uint32_t i) {
    return (i & 1u) ? (uint8_t)(k[i >> 1] & 0x0fu) : (uint8_t)(k[i >> 1] >> 4);
}

/* An RLP list header for any payload length, encoded independently of
 * `t_rlp_wrap_list` so the two can be compared. Both branches are counted, so
 * the test can say how much of its evidence went through the shared helper and
 * how much through this file's own encoder. */
static uint32_t c_rlp_list(uint8_t *out, const uint8_t *body, uint32_t n) {
    if (n <= 255) return t_rlp_wrap_list(out, body, n);
    long_list_used++;
    out[0] = 0xf9;
    out[1] = (uint8_t)(n >> 8);
    out[2] = (uint8_t)n;
    memcpy(out + 3, body, n);
    return 3 + n;
}

/* ---- the long-length list header, which an official vector caught --------
 *
 * `t_rlp_wrap_list` used to emit a one-byte length (`0xf8`, len) for every
 * payload over 55 bytes, so any payload of 256 bytes or more got a length byte
 * truncated to 8 bits. A branch node with k children referenced by
 * 32-byte hash has a payload of 32k + 17 bytes, which passes 255 at k = 8,
 * so this is reachable by an ordinary trie, not an exotic one.
 *
 * trietest_secureTrie.json/"jeff" contains exactly such a node — its root
 * branch has 8 hash children and a 273-byte payload:
 *
 *   correct:            f9 01 11  + 273 bytes   (276-byte node)
 *   t_rlp_wrap_list:    f8 11     + 273 bytes   (275-byte node, claiming 17)
 *
 * `t_rlp_bytes` has the same truncation for strings over 255 bytes (`0xb8`
 * plus one length byte), which no trie value in these vectors reaches.
 *
 * It is NOT fixed here, deliberately: a wrong edit to the builder the proof
 * verifier is tested against is worse than a documented defect, and it belongs
 * to whoever owns test_mpt_support.h.
 *
 * It could never have caused a FALSE PASS — the helper lives only in
 * test_mpt_support.h, no device code calls it, and the builder hashes whatever
 * bytes it emitted, so a test building such a branch hands wit_mpt.c a node
 * whose outer list length disagrees with its own size, which
 * `node_payload`'s `pos != len` check rejects. The effect was a whole class of
 * trie being unbuildable by the tests, not a wrong answer.
 *
 * FIXED 2026-11-25 (`t_rlp_long_len`). The check below is now a REGRESSION
 * test for the fix rather than a characterisation of the bug: it asserts the
 * helper agrees byte for byte with this file's independent encoder on exactly
 * the payload sizes that used to diverge. Kept rather than deleted, because a
 * bug an official vector found is worth a permanent test.                   */
static unsigned long_len_nodes_checked;

static void check_long_list_header(const uint8_t *correct, uint32_t correct_len,
                                   const uint8_t *helper, uint32_t helper_len,
                                   uint32_t payload) {
    long_len_nodes_checked++;
    CHECK(correct[0] == 0xf9 && correct[1] == (uint8_t)(payload >> 8) &&
          correct[2] == (uint8_t)payload && correct_len == payload + 3,
          "the long-form list header is itself wrong");
    CHECK(helper_len == correct_len && memcmp(helper, correct, correct_len) == 0,
          "t_rlp_wrap_list disagrees on a %u-byte payload: gave %02x %02x %02x "
          "(len %u), want %02x %02x %02x (len %u). The 2026-11-25 long-length "
          "fix has regressed.",
          payload, helper[0], helper[1], helper[2], helper_len,
          correct[0], correct[1], correct[2], correct_len);
}

/* A 2-item node. `leaf` chooses the hex-prefix terminator flag and whether the
 * second item is a value (RLP string) or an already-encoded child reference. */
static uint32_t c_leaf_node(uint8_t *out, const uint8_t *key, uint32_t from,
                            uint32_t nibs, const uint8_t *val, uint32_t vlen) {
    uint8_t hp[C_MAX_KEY + 2], body[C_MAX_ENC];
    MUST(vlen <= 255, "t_rlp_bytes truncates a string length over 255");
    uint32_t hpn = t_hp(hp, key, from, nibs, 1);
    uint32_t n = t_rlp_bytes(body, hp, hpn);
    n += t_rlp_bytes(body + n, val, vlen);
    uint32_t len = c_rlp_list(out, body, n);

    /* Where t_leaf can encode this very node, it must produce the same bytes:
     * that is what makes the official roots below evidence about the encoder
     * test_witness.c uses, and not just about this file's copy of one. */
    if (from + nibs == 64 && vlen <= 80 && n <= 255) {
        uint8_t ref[C_MAX_ENC];
        uint32_t rl = t_leaf(ref, key, from, val, vlen);
        CHECK(rl == len && memcmp(ref, out, len) == 0,
              "c_leaf_node disagrees with t_leaf at depth %u", from);
        checked_leaf_vs_t_leaf++;
    }
    return len;
}

static uint32_t c_ext_node(uint8_t *out, const uint8_t *key, uint32_t from,
                           uint32_t nibs, const uint8_t *ref, uint32_t ref_len) {
    uint8_t hp[C_MAX_KEY + 2], body[C_MAX_ENC];
    uint32_t hpn = t_hp(hp, key, from, nibs, 0);
    uint32_t n = t_rlp_bytes(body, hp, hpn);
    memcpy(body + n, ref, ref_len);        /* a reference is already RLP */
    n += ref_len;
    return c_rlp_list(out, body, n);
}

/* A branch whose children arrive as encoded references: a 33-byte RLP string
 * holding a hash, or a short node's own encoding inlined. */
static uint32_t c_branch_node(uint8_t *out, const uint8_t *ref[16],
                              const uint32_t ref_len[16],
                              const uint8_t *val, uint32_t vlen) {
    uint8_t body[C_MAX_ENC];
    uint32_t n = 0;
    int all_hashes = 1;
    for (int i = 0; i < 16; i++) {
        if (ref[i]) {
            memcpy(body + n, ref[i], ref_len[i]);
            n += ref_len[i];
            if (ref_len[i] != 33) all_hashes = 0;
        } else {
            n += t_rlp_bytes(body + n, NULL, 0);
        }
    }
    n += t_rlp_bytes(body + n, val, vlen);
    uint32_t len = c_rlp_list(out, body, n);

    /* Same cross-check as for leaves: t_branch covers the all-hash-children,
     * no-value case, and must agree byte for byte — except on the one payload
     * length it cannot represent, which is characterised rather than fixed. */
    if (all_hashes && vlen == 0) {
        const uint8_t *child[16];
        for (int i = 0; i < 16; i++) child[i] = ref[i] ? ref[i] + 1 : NULL;
        uint8_t refenc[C_MAX_ENC];
        uint32_t rl = t_branch(refenc, child, NULL, 0);
        if (n > 255) {
            check_long_list_header(out, len, refenc, rl, n);
        } else {
            CHECK(rl == len && memcmp(refenc, out, len) == 0,
                  "c_branch_node disagrees with t_branch");
            checked_branch_vs_t_branch++;
        }
    }
    return len;
}

/* How a parent refers to a child: by hash if the child's encoding is 32 bytes
 * or more, otherwise by inlining the child's encoding. */
static uint32_t c_ref_of(const CNode *nd, uint8_t *out) {
    if (nd->enc_len < 32) {
        memcpy(out, nd->enc, nd->enc_len);
        return nd->enc_len;
    }
    return t_rlp_bytes(out, nd->hash, 32);
}

static void c_finish(CNode *n) { t_keccak(n->enc, n->enc_len, n->hash); }

/* Build the subtree holding `idx[0..n)` (indices into `e`, sorted by nibble
 * path) at nibble depth `depth`. Returns NULL only on pool exhaustion. */
static CNode *c_build(const CEntry *e, const uint32_t *idx, uint32_t n, uint32_t depth) {
    CNode *nd = c_alloc();
    if (!nd) return NULL;

    if (n == 1) {
        const CEntry *x = &e[idx[0]];
        nd->is_leaf = 1;
        nd->path_nibs = x->klen * 2u - depth;
        for (uint32_t i = 0; i < nd->path_nibs; i++) nd->path[i] = c_nib(x->key, depth + i);
        nd->enc_len = c_leaf_node(nd->enc, x->key, depth, nd->path_nibs, x->val, x->vlen);
        c_finish(nd);
        return nd;
    }

    /* The longest nibble prefix all of these keys share past `depth`. Zero if
     * any key ends here, because then this level has to be a branch. */
    uint32_t cp = 0;
    for (;;) {
        uint32_t at = depth + cp;
        int stop = 0;
        for (uint32_t i = 0; i < n; i++)
            if (e[idx[i]].klen * 2u <= at) { stop = 1; break; }
        if (stop) break;
        uint8_t c = c_nib(e[idx[0]].key, at);
        for (uint32_t i = 1; i < n; i++)
            if (c_nib(e[idx[i]].key, at) != c) { stop = 1; break; }
        if (stop) break;
        cp++;
    }

    if (cp > 0) {
        CNode *kid = c_build(e, idx, n, depth + cp);
        if (!kid) return NULL;
        uint8_t ref[C_MAX_ENC];
        uint32_t rl = c_ref_of(kid, ref);
        nd->kid[0] = kid;
        nd->path_nibs = cp;
        for (uint32_t i = 0; i < cp; i++) nd->path[i] = c_nib(e[idx[0]].key, depth + i);
        nd->enc_len = c_ext_node(nd->enc, e[idx[0]].key, depth, cp, ref, rl);
        c_finish(nd);
        return nd;
    }

    nd->is_branch = 1;
    const uint8_t *ref[16] = {0};
    uint32_t ref_len[16] = {0};
    uint8_t refbuf[16][40];   /* a reference is 33 bytes, or an inlined node under 32 */
    const uint8_t *bval = NULL;
    uint32_t bvlen = 0;

    for (uint32_t i = 0; i < n; i++) {
        const CEntry *x = &e[idx[i]];
        if (x->klen * 2u == depth) { bval = x->val; bvlen = x->vlen; }
    }
    for (int d = 0; d < 16; d++) {
        uint32_t sub[C_MAX_ENTRIES], m = 0;
        for (uint32_t i = 0; i < n; i++) {
            const CEntry *x = &e[idx[i]];
            if (x->klen * 2u > depth && c_nib(x->key, depth) == (uint8_t)d) sub[m++] = idx[i];
        }
        if (!m) continue;
        CNode *kid = c_build(e, sub, m, depth + 1);
        if (!kid) return NULL;
        nd->kid[d] = kid;
        ref_len[d] = c_ref_of(kid, refbuf[d]);
        ref[d] = refbuf[d];
    }
    nd->enc_len = c_branch_node(nd->enc, ref, ref_len, bval, bvlen);
    c_finish(nd);
    return nd;
}

/* The trie's root hash. An empty trie is keccak256(RLP("")), which is the one
 * anchor no part of this tree computes from its own encoder. */
static int c_root(const CEntry *e, uint32_t n, uint8_t out[32]) {
    c_pool_used = 0;
    if (n == 0) {
        uint8_t empty = 0x80;
        t_keccak(&empty, 1, out);
        return 1;
    }
    uint32_t idx[C_MAX_ENTRIES];
    for (uint32_t i = 0; i < n; i++) idx[i] = i;
    /* sort by nibble path, which for whole bytes is memcmp with the shorter
     * key first on a tie */
    for (uint32_t i = 1; i < n; i++)
        for (uint32_t j = i; j > 0; j--) {
            const CEntry *a = &e[idx[j - 1]], *b = &e[idx[j]];
            uint32_t m = a->klen < b->klen ? a->klen : b->klen;
            int c = memcmp(a->key, b->key, m);
            if (c == 0) c = (a->klen < b->klen) ? -1 : (a->klen > b->klen);
            if (c <= 0) break;
            uint32_t t = idx[j - 1]; idx[j - 1] = idx[j]; idx[j] = t;
        }
    CNode *root = c_build(e, idx, n, 0);
    if (!root) return 0;
    memcpy(out, root->hash, 32);
    return 1;
}

/* The nodes a proof for `key` consists of, root to leaf: the root always, and
 * every descendant that is referenced by hash. A child small enough to be
 * inlined consumes no proof entry — which is the rule wit_mpt.c's embedded-node
 * path implements. */
static uint32_t c_collect(const CNode *root, const uint8_t *key, uint32_t key_nibs,
                          const CNode *out[], uint32_t cap) {
    uint32_t n = 0, depth = 0;
    const CNode *nd = root;
    if (cap == 0) return 0;
    out[n++] = nd;
    for (;;) {
        const CNode *kid = NULL;
        if (nd->is_branch) {
            if (depth >= key_nibs) return n;              /* value sits in slot 16 */
            kid = nd->kid[c_nib(key, depth)];
            depth++;
        } else {
            /* A 2-item node whose path does not match the key is where an
             * exclusion proof ends: nothing below it can hold the key, so the
             * proof must not carry anything below it either. */
            if (depth + nd->path_nibs > key_nibs) return n;
            for (uint32_t i = 0; i < nd->path_nibs; i++)
                if (nd->path[i] != c_nib(key, depth + i)) return n;
            if (nd->is_leaf) return n;
            kid = nd->kid[0];
            depth += nd->path_nibs;
        }
        if (!kid) return n;                               /* an empty slot: absent */
        nd = kid;
        if (nd->enc_len >= 32) {
            if (n >= cap) return n;
            out[n++] = nd;
        }
    }
}

/* ------------------------------------------------------------------------- *
 * Part A — the official roots
 * ------------------------------------------------------------------------- */

/* Apply a vector's ops to a key/value set. An empty or absent value deletes,
 * which is how ethereum/tests writes a removal. `secure` hashes the key, which
 * is what makes the path 64 nibbles and the trie the shape wit_mpt.c walks. */
static uint32_t apply_ops(const TrieVector *v, CEntry *e, int reversed) {
    uint32_t n = 0;
    for (unsigned oi = 0; oi < v->n_ops; oi++) {
        const TrieOp *op = &v->ops[reversed ? (v->n_ops - 1 - oi) : oi];
        uint8_t raw[C_MAX_KEY], key[C_MAX_KEY], val[C_MAX_VAL];
        uint32_t rawn = vdecode(op->k, raw, sizeof raw);
        MUST(rawn != 0xffffffffu, "key too long");
        uint32_t klen;
        if (v->secure) { t_keccak(raw, rawn, key); klen = 32; }
        else           { memcpy(key, raw, rawn); klen = rawn; }

        uint32_t vlen = 0;
        if (op->v) {
            vlen = vdecode(op->v, val, sizeof val);
            MUST(vlen != 0xffffffffu, "value too long");
        }

        uint32_t at = n;
        for (uint32_t i = 0; i < n; i++)
            if (e[i].klen == klen && memcmp(e[i].key, key, klen) == 0) { at = i; break; }
        if (vlen == 0) {                                  /* a deletion */
            if (at < n) { e[at] = e[n - 1]; n--; }
            continue;
        }
        MUST(at < C_MAX_ENTRIES, "too many entries");
        if (at == n) n++;
        memset(&e[at], 0, sizeof e[at]);
        memcpy(e[at].key, key, klen); e[at].klen = klen;
        memcpy(e[at].val, val, vlen); e[at].vlen = vlen;
    }
    return n;
}

static void official_trie_roots(void) {
    for (unsigned i = 0; i < N_TRIE_VECTORS; i++) {
        const TrieVector *v = &trie_vectors[i];
        static CEntry e[C_MAX_ENTRIES];
        uint32_t n = apply_ops(v, e, 0);

        uint8_t root[32], want[32];
        CHECK(c_root(e, n, root), "%s/%s: node pool exhausted", v->file, v->name);
        uint32_t wn = vdecode(v->root, want, 32);
        CHECK(wn == 32, "%s/%s: bad expected root in the vector table", v->file, v->name);
        CHECK(memcmp(root, want, 32) == 0,
              "%s/%s: root mismatch\n     got  %02x%02x%02x%02x...%02x%02x%02x%02x\n"
              "     want %s", v->file, v->name,
              root[0], root[1], root[2], root[3], root[28], root[29], root[30], root[31],
              v->root);
        checked_roots++;

        /* The "anyorder" files exist to say the root does not depend on
         * insertion order. Those vectors have no deletions, so replaying them
         * backwards must land on the same root. */
        if (!v->ordered) {
            static CEntry e2[C_MAX_ENTRIES];
            uint32_t n2 = apply_ops(v, e2, 1);
            uint8_t root2[32];
            CHECK(c_root(e2, n2, root2), "%s/%s: node pool exhausted", v->file, v->name);
            CHECK(memcmp(root, root2, 32) == 0,
                  "%s/%s: root depends on insertion order", v->file, v->name);
        }
    }
}

/* ------------------------------------------------------------------------- *
 * Part A' — the account tries, walked by wit_mpt.c
 *
 * hex_encoded_securetrie_test is a state trie: its keys are keccak256(address)
 * and its values are RLP[nonce, balance, storageRoot, codeHash]. So once the
 * root matches the official one, the proofs taken out of that trie can be
 * handed to wit_mpt_account and checked against a root this tree did not
 * choose. wit_mpt_account re-encodes the account from the decomposed fields
 * and compares against the leaf bytes, so the account RLP in wit_mpt.c is
 * pinned by the official values too.
 * ------------------------------------------------------------------------- */

/* wit_mpt_account and wit_mpt_slot read only `proof_nodes` and `blob` out of
 * the bundle, so a bundle with just those two set is enough to drive them
 * without building a whole witness. */
#define PF_MAX_NODES 32
#define PF_BLOB_CAP  8192

typedef struct {
    WitBundle   b;
    WitBlobRef  refs[PF_MAX_NODES];
    uint8_t     blob[PF_BLOB_CAP];
    uint32_t    n_refs, used;
} ProofBuf;

static int pf_fill(ProofBuf *p, const CNode *nodes[], uint32_t n) {
    memset(p, 0, sizeof *p);
    for (uint32_t i = 0; i < n; i++) {
        if (i >= PF_MAX_NODES || p->used + nodes[i]->enc_len > PF_BLOB_CAP) return 0;
        memcpy(p->blob + p->used, nodes[i]->enc, nodes[i]->enc_len);
        p->refs[i].off = p->used;
        p->refs[i].len = nodes[i]->enc_len;
        p->used += nodes[i]->enc_len;
    }
    p->n_refs = n;
    p->b.blob = p->blob;
    p->b.proof_nodes = p->refs;
    return 1;
}

static void account_proofs_at_official_roots(void) {
    for (unsigned i = 0; i < N_TRIE_VECTORS; i++) {
        const TrieVector *v = &trie_vectors[i];
        if (strcmp(v->file, "hex_encoded_securetrie_test.json") != 0) continue;

        static CEntry e[C_MAX_ENTRIES];
        uint32_t n = apply_ops(v, e, 0);
        uint8_t root[32];
        CHECK(c_root(e, n, root), "%s: node pool exhausted", v->name);
        /* the OFFICIAL root, not the one we just computed: the point is that
         * the walk succeeds against a value from outside this tree */
        u256_t state_root;
        u256_from_hex(v->root, &state_root);
        const CNode *rootnd = &c_pool[0];

        for (unsigned a = 0; a < N_ACCT_VECTORS; a++) {
            const AcctVector *av = &acct_vectors[a];
            if (strcmp(av->vec, v->name) != 0) continue;

            uint8_t addr[20], key[32];
            CHECK(vdecode(av->addr, addr, 20) == 20, "bad address %s", av->addr);
            t_keccak(addr, 20, key);

            const CNode *nodes[PF_MAX_NODES];
            uint32_t nn = c_collect(rootnd, key, 64, nodes, PF_MAX_NODES);
            static ProofBuf pb;
            CHECK(pf_fill(&pb, nodes, nn), "proof buffer too small");

            WitAccount acct;
            memset(&acct, 0, sizeof acct);
            u256_from_hex(av->addr, &acct.address);
            u256_from_hex(av->balance, &acct.balance);
            u256_from_hex(av->storage_root, &acct.storage_root);
            u256_from_hex(av->code_hash, &acct.code_hash);
            acct.nonce = av->nonce;
            acct.code_index = WIT_NONE;
            acct.proof_first = 0;
            acct.proof_count = nn;
            acct.flags = WIT_ACCT_EXISTS;

            CHECK_EQ(wit_mpt_account(&pb.b, &state_root, &acct), WIT_OK);
            checked_acct_proofs++;

            /* negative control: the same proof, one field changed. If this
             * passed, the check above would be saying nothing. */
            WitAccount bad = acct;
            bad.nonce = acct.nonce + 1;
            CHECK_EQ(wit_mpt_account(&pb.b, &state_root, &bad), WIT_E_ACCOUNT_PROOF);

            /* negative control: the proof itself corrupted in its last node */
            uint32_t last = pb.refs[nn - 1].off + pb.refs[nn - 1].len - 1;
            pb.blob[last] ^= 0x01;
            CHECK_EQ(wit_mpt_account(&pb.b, &state_root, &acct), WIT_E_ACCOUNT_PROOF);
            pb.blob[last] ^= 0x01;

            /* negative control: a short proof cannot stand in for a full one */
            if (nn > 1) {
                acct.proof_count = nn - 1;
                CHECK_EQ(wit_mpt_account(&pb.b, &state_root, &acct), WIT_E_ACCOUNT_PROOF);
                acct.proof_count = nn;
            }
        }

        /* Absence, in the same official trie: an address that is not there
         * must prove ABSENT, and must not be acceptable as present. */
        for (unsigned k = 0; k < N_ABSENT_ADDRS; k++) {
            uint8_t addr[20], key[32];
            CHECK(vdecode(absent_addrs[k], addr, 20) == 20, "bad address");
            t_keccak(addr, 20, key);

            const CNode *nodes[PF_MAX_NODES];
            uint32_t nn = c_collect(rootnd, key, 64, nodes, PF_MAX_NODES);
            static ProofBuf pb;
            CHECK(pf_fill(&pb, nodes, nn), "proof buffer too small");

            WitAccount acct;
            memset(&acct, 0, sizeof acct);
            u256_from_hex(absent_addrs[k], &acct.address);
            acct.code_index = WIT_NONE;
            acct.proof_count = nn;
            acct.flags = WIT_ACCT_EMPTY;
            CHECK_EQ(wit_mpt_account(&pb.b, &state_root, &acct), WIT_OK);
            checked_acct_proofs++;

            acct.flags = WIT_ACCT_EXISTS;
            CHECK_EQ(wit_mpt_account(&pb.b, &state_root, &acct), WIT_E_ACCOUNT_PROOF);
        }
    }
}

/* ------------------------------------------------------------------------- *
 * Part B — the real mainnet proof, through wit_open and wit_verify
 * ------------------------------------------------------------------------- */

static _Alignas(8) uint8_t mainnet_buf[MAINNET_BUNDLE_LEN];

static void load_mainnet(void) {
    const char *h = mainnet_bundle_hex;
    for (uint32_t i = 0; i < MAINNET_BUNDLE_LEN; i++) {
        int hi = hexv(h[2 * i]), lo = hexv(h[2 * i + 1]);
        if (hi < 0 || lo < 0) { printf("ABORT: bad vector hex at %u\n", i); failures++; return; }
        mainnet_buf[i] = (uint8_t)(hi * 16 + lo);
    }
    if (strlen(mainnet_bundle_hex) != 2u * MAINNET_BUNDLE_LEN) {
        printf("ABORT: vector length disagrees with MAINNET_BUNDLE_LEN\n");
        failures++;
    }
}

/* Flip one byte and require a specific refusal. The bundle has to be reloaded
 * each time, because wit_verify stops at the first failure and a second edit
 * would not be reached. */
static void expect_tamper(uint32_t off, WitStatus want, const char *what) {
    load_mainnet();
    mainnet_buf[off] ^= 0x01;
    WitBundle b;
    WitStatus st = wit_open(&b, mainnet_buf, sizeof mainnet_buf);
    if (st != WIT_OK) { CHECK_EQ(st, want); return; }
    st = wit_verify(&b);
    if (st != want) {
        printf("FAIL %s:%d: tampering %s gave %d (%s), want %d (%s)\n", __FILE__, __LINE__,
               what, (int)st, wit_status_str(st), (int)want, wit_status_str(want));
        failures++;
    }
    CHECK(b.verified == 0, "a tampered bundle (%s) was marked verified", what);
}

static void mainnet_end_to_end(void) {
    load_mainnet();
    WitBundle b;
    CHECK_EQ(wit_open(&b, mainnet_buf, sizeof mainnet_buf), WIT_OK);
    CHECK_EQ(wit_verify(&b), WIT_OK);
    CHECK(b.verified == 1, "the real bundle did not verify");
    if (!b.verified) return;
    mainnet_verified = 1;

    /* the anchor the user would be shown */
    uint64_t number = 0;
    u256_t block_hash, want_hash;
    CHECK_EQ(wit_anchor(&b, &number, &block_hash), WIT_OK);
    CHECK(number == MAINNET_BLOCK_NUMBER, "anchor number %llu, want %llu",
          (unsigned long long)number, (unsigned long long)MAINNET_BLOCK_NUMBER);
    u256_from_hex(MAINNET_BLOCK_HASH, &want_hash);
    CHECK(u256_same(&block_hash, &want_hash), "anchor block hash is not the real one");

    /* the state root wit_verify proved everything against came OUT of the
     * header bytes that hash to that block hash */
    u256_t want_state;
    u256_from_hex(MAINNET_STATE_ROOT, &want_state);
    CHECK(u256_same(&b.headers[0].state_root, &want_state), "state root is not the real one");

    /* the account, as the trie says it is */
    u256_t weth;
    u256_from_hex(MAINNET_WETH_ADDR, &weth);
    uint32_t ai = 0;
    const WitAccount *a = NULL;
    CHECK_EQ(wit_find_account(&b, &weth, &ai, &a), WIT_OK);
    if (a) {
        u256_t ch, sr;
        u256_from_hex(MAINNET_CODE_HASH, &ch);
        u256_from_hex(MAINNET_STORAGE_ROOT, &sr);
        CHECK(u256_same(&a->code_hash, &ch), "code hash is not the real one");
        CHECK(u256_same(&a->storage_root, &sr), "storage root is not the real one");
        CHECK((a->flags & WIT_ACCT_EXISTS) != 0, "WETH should be present");

        const uint8_t *code = NULL;
        uint64_t code_len = 0;
        CHECK_EQ(wit_find_code(&b, ai, &code, &code_len), WIT_OK);
        CHECK(code_len > 0, "WETH should carry code");

        /* every slot, including the one that is zero because it is absent */
        for (unsigned s = 0; s < MAINNET_N_SLOTS; s++) {
            u256_t key, want;
            const u256_t *got = NULL;
            u256_from_hex(mainnet_slot_keys[s], &key);
            u256_from_hex(mainnet_slot_values[s], &want);
            CHECK_EQ(wit_find_slot(&b, ai, &key, &got), WIT_OK);
            CHECK(got && u256_same(got, &want), "slot %s has the wrong value",
                  mainnet_slot_keys[s]);
        }

        /* a slot the bundle does not carry is a refusal, not a zero */
        u256_t absent_key;
        const u256_t *got = NULL;
        u256_from_hex("0x1111111111111111111111111111111111111111111111111111111111111111",
                      &absent_key);
        CHECK_EQ(wit_find_slot(&b, ai, &absent_key, &got), WIT_E_NO_SLOT);
    }

    /* the account the trie says does NOT exist */
    u256_t gone;
    u256_from_hex(MAINNET_ABSENT_ADDR, &gone);
    const WitAccount *ga = NULL;
    CHECK_EQ(wit_find_account(&b, &gone, NULL, &ga), WIT_OK);
    CHECK(ga && (ga->flags & WIT_ACCT_EMPTY) != 0,
          "the absent account should be flagged proved-absent");

    /* Negative controls. Each flips one byte of the real bundle; the offsets
     * come from the generator, so they name a specific field rather than a
     * lucky position. */
    expect_tamper(MAINNET_OFF_HDR_RLP_BYTE,   WIT_E_HEADER_HASH,   "a byte of the header RLP");
    expect_tamper(MAINNET_OFF_CACHED_SROOT,   WIT_E_HEADER_RLP,    "the cached state root");
    expect_tamper(MAINNET_OFF_CODE_BYTE,      WIT_E_CODE_HASH,     "a byte of the code");
    expect_tamper(MAINNET_OFF_ACCT_LEAF_BYTE, WIT_E_ACCOUNT_PROOF, "the account's leaf node");
    expect_tamper(MAINNET_OFF_ACCT_BALANCE,   WIT_E_ACCOUNT_PROOF, "the account's balance");
    expect_tamper(MAINNET_OFF_SLOT_LEAF_BYTE, WIT_E_SLOT_PROOF,    "a storage leaf node");
    expect_tamper(MAINNET_OFF_SLOT_VALUE,     WIT_E_SLOT_PROOF,    "a storage slot's value");
}

/* ------------------------------------------------------------------------- */

int main(void) {
    official_trie_roots();
    account_proofs_at_official_roots();
    mainnet_end_to_end();

    printf("official trie roots reproduced: %u/%u\n", checked_roots, (unsigned)N_TRIE_VECTORS);
    printf("proofs walked at official roots: %u\n", checked_acct_proofs);
    printf("nodes cross-checked against t_leaf: %u, against t_branch: %u\n",
           checked_leaf_vs_t_leaf, checked_branch_vs_t_branch);
    printf("real mainnet block %llu end to end (header hash -> state root -> account"
           " -> %d storage slots -> code): %s\n",
           (unsigned long long)MAINNET_BLOCK_NUMBER, (int)MAINNET_N_SLOTS,
           mainnet_verified ? "verified" : "NOT VERIFIED");
    printf("long-form list headers agreeing with t_rlp_wrap_list: %u"
           "  (the 2026-11-25 truncation fix)\n", long_len_nodes_checked);
    if (failures) { printf("\n%d FAILURE(S)\n", failures); return 1; }
    printf("\nconformance OK\n");
    return 0;
}
