/*
 * witness.h — the transaction witness bundle, and why it has this shape.
 *
 * On a Linux host the engine's callbacks reach a world: a state database, an
 * RPC node, a Lisp image holding the chain. A signing device has none of that.
 * Everything the EVM can observe must arrive WITH the transaction, verified
 * against one anchor the user is shown. That inverts the host layer: every
 * "world hook" in `EvmCallbacks` becomes a lookup into this bundle, and the
 * bundle is untrusted input until it is checked.
 *
 * ## The rule that shapes everything else
 *
 * **A witness miss is a REFUSAL, not a default.**
 *
 * If execution reads a slot the bundle does not contain, the device cannot
 * know its value. Returning zero — which is what a lazy world does, and what
 * `eita_sh_fault`'s "absent = zero" means on a host that can always fetch
 * more — would let an incomplete or crafted bundle produce an effect display
 * that is wrong and entirely plausible. That is the exact attack clear signing
 * exists to prevent, so there is no zero-fill anywhere below: every lookup is
 * total, returning either a value that has been checked against the anchor or
 * a `WitStatus` saying why it cannot.
 *
 * The same applies to a proof that does not verify, a code blob whose hash
 * does not match its account, and a header chain that does not link. All of
 * them are one outcome: we do not know the state, so we do not sign.
 *
 * ## What is trusted, and what the user sees
 *
 * Nothing in the bundle is trusted. The chain of custody is:
 *
 *   the user is shown  block number + block hash
 *     │  keccak256(header RLP) == that block hash        (wit_verify)
 *   the anchor header, as bytes
 *     │  state_root parsed OUT of that RLP, not taken from a convenience field
 *   the state root
 *     │  Merkle-Patricia proof per account                (wit_verify)
 *   each account: nonce, balance, codeHash, storageRoot
 *     │  proof per slot against that account's storageRoot
 *   each storage slot
 *
 * Code needs no proof of its own: it is self-verifying, because
 * keccak256(code) must equal the account's codeHash. Older block hashes, for
 * BLOCKHASH, chain back from the anchor by parentHash.
 *
 * So one keccak over the anchor header binds the entire bundle to a number and
 * a hash the user can check against any block explorer. That is the whole
 * trust argument, and it is why the header RLP is carried rather than its
 * parsed fields.
 *
 * ## Why verification is up front, not lazy
 *
 * `wit_verify` checks everything before execution starts. Lazy verification
 * would save work on a bundle that over-approximates (an access list usually
 * does), but it spreads a security decision across the run and makes "did the
 * EVM observe anything unverified?" a question about control flow instead of
 * an invariant. After `wit_verify` succeeds, the bundle IS the state at that
 * root, and nothing the interpreter does can observe anything else.
 *
 * ## Why the format looks like this
 *
 * - **One contiguous buffer, offset-indexed, read in place.** The bundle
 *   arrives over USB into SRAM once and is never parsed into a heap
 *   structure. A parser that allocates is a parser that can fail halfway, and
 *   the Xous userspace heap is 512 KiB by default.
 *
 * - **Engine-native number form: `u256_t`, four 64-bit little-endian limbs.**
 *   Addresses, balances, hashes, slot keys and values are stored exactly as
 *   `EvmState` and `world_slots.h` want them, so the hot path — a lookup per
 *   SLOAD — does no conversion at all. Big-endian/RLP form appears only inside
 *   `wit_verify`, which is where the hashing happens.
 *
 * - **Everything 8-byte aligned, and that is a hard requirement, not tidiness.**
 *   bao1x's VexRiscv RAISES LoadAddressMisaligned (`VexRiscv_CramSoC.sv`:11207
 *   -> :5296); a `u256_t` read at an odd offset kills the process. `wit_open`
 *   rejects a bundle whose sections are not aligned rather than trusting the
 *   producer.
 *
 * - **Sorted sections, binary search.** Accounts ascending by address, slots
 *   ascending by (account index, key). O(log n) lookups with no hash table and
 *   no allocation. Canonical order is also checked by `wit_open`, which makes
 *   "two entries for one slot" unrepresentable rather than a question.
 *
 * - **Code carries its own tail padding.** `evm_state.h` requires `code` to be
 *   padded at least 31 bytes past `code_size`, because PUSH<n> reads a full
 *   32-byte word from `code + pc` and masks afterwards. The bundle supplies
 *   that padding, so `EvmState.code` can point straight into the buffer with
 *   no copy and no per-frame allocation.
 *
 * ## How a refusal gets out of the interpreter
 *
 * The state-access callbacks return a gas charge (`EvmCallbacks`), so they
 * have no way to return an error. They signal a refusal by setting
 * `WitHost.refusal` and returning `gas_left + 1`, which trips the engine's
 * existing out-of-gas path — the one that sets halted/reverted and unwinds
 * each frame cleanly, including out of nested CALLs, since the host context is
 * shared by every frame of the tx.
 *
 * `gas_left + 1` rather than UINT64_MAX on purpose: on rv32 `gas` is narrowed
 * to 32 bits with a frame-entry guard, so the charge is subtracted 32-bit
 * wide, and a fixed sentinel has an edge case at `gas_left == 0xffffffff`.
 * Reading the live `gas_left` has none.
 *
 * **The host must check `refusal` BEFORE it interprets halted/reverted.** A
 * witness miss unwinds through the same path a real revert does, and showing a
 * miss as "this transaction reverts" would be a wrong effect claim — the
 * failure mode this file exists to prevent.
 */
#ifndef EITA_WITNESS_H
#define EITA_WITNESS_H

#include <stdint.h>
#include <stddef.h>
#include "evm_state.h"
#include "tx_state.h"
#include "world_slots.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- *
 * Status
 *
 * One enum for every way the device can decline to evaluate. These are shown
 * to the user, so each one says what is missing, not just that something is.
 * ------------------------------------------------------------------------- */
typedef enum {
    WIT_OK = 0,

    /* structural — wit_open */
    WIT_E_MAGIC,            /* not a witness bundle, or a version we do not know */
    WIT_E_TRUNCATED,        /* a section or blob reference runs past the buffer */
    WIT_E_ALIGN,            /* a section is not 8-byte aligned (see the header) */
    WIT_E_ORDER,            /* accounts or slots not in canonical ascending order */
    WIT_E_DUPLICATE,        /* two entries for one address or one slot */
    WIT_E_RANGE,            /* an index (account, code, proof) is out of bounds */

    /* cryptographic — wit_verify */
    WIT_E_UNVERIFIED,       /* a lookup was attempted before wit_verify succeeded */
    WIT_E_HEADER_HASH,      /* keccak256(header RLP) != the claimed block hash */
    WIT_E_HEADER_CHAIN,     /* header[i+1] is not header[i]'s parent */
    WIT_E_HEADER_RLP,       /* the anchor header is not well-formed RLP */
    WIT_E_ACCOUNT_PROOF,    /* an account does not prove against the state root */
    WIT_E_SLOT_PROOF,       /* a slot does not prove against its storage root */
    WIT_E_CODE_HASH,        /* keccak256(code) != the account's codeHash */
    WIT_E_CODE_PAD,         /* code is not padded 31 bytes (evm_state.h) */

    /* a miss during execution — the refusals that matter most */
    WIT_E_NO_ACCOUNT,       /* the tx touched an account the bundle does not carry */
    WIT_E_NO_SLOT,          /* …a storage slot */
    WIT_E_NO_CODE,          /* …the code of an account whose codeHash is nonzero */
    WIT_E_NO_BLOCKHASH,     /* …a block hash outside the carried chain */

    /* limits and scope */
    WIT_E_TOO_BIG,          /* the bundle's working set exceeds what we budgeted */
    WIT_E_FORK,             /* a fork this host does not implement (see wit_host.h) */
    WIT_E_UNSUPPORTED,      /* an opcode path this host does not implement yet */
    WIT_E_TX_MISMATCH,      /* the producer's raw transaction bytes disagree with the
                               fields the device encoded and would sign */
    WIT_E_NOT_IMPLEMENTED,  /* a CHECK is not written yet — distinct from a check that
                               FAILED, so a half-built verifier can never read as a
                               pass and can never be mistaken for one */

    /* sub-call frames (wit_host.c). Appended, never reordered. */
    WIT_E_DEPTH,            /* calls nest deeper than the frame budget — OUR bound, not
                               the EVM's 1024, which makes a call FAIL rather than
                               making the device unable to evaluate it */
    WIT_E_NO_FRAMES,        /* a sub-call with no frame pool or balance overlay installed */
    WIT_E_PRECOMPILE,       /* a call to a precompiled contract's address */
    WIT_E_DELEGATION,       /* the callee is an EIP-7702 delegation designator */
    WIT_E_NO_CREATE,        /* CREATE / CREATE2 — see wit_host.c's cb_create */
    WIT_E_NO_SELFDESTRUCT,  /* SELFDESTRUCT — see wit_host.c's cb_selfdestruct */
    WIT_E_REVERT,           /* a reverting frame's state could not be fully restored */
    WIT_E_BALANCE,          /* the sender cannot afford the transaction's own value —
                               a transaction the chain REJECTS, not an execution that
                               reverts, and a screen must not show them alike */
} WitStatus;

/* A human-readable reason, for the confirmation screen. Never NULL. */
const char *wit_status_str(WitStatus s);

/* ------------------------------------------------------------------------- *
 * On-the-wire layout
 *
 * Every offset is a byte offset from the start of the bundle buffer and must
 * be a multiple of 8. Every length is in bytes. All integers little-endian,
 * which is the device's byte order, so the buffer is usable as-is.
 * ------------------------------------------------------------------------- */

#define WIT_MAGIC   0x31425745u     /* "EWB1" */
#define WIT_VERSION 1u

/* Accounts, slots and headers are capped so that a malformed count cannot make
 * the structural checks quadratic or the budget unbounded. These are far above
 * any real transaction; the real limit is the 512 KiB heap and SRAM. */
#define WIT_MAX_ACCOUNTS 1024u
#define WIT_MAX_SLOTS    8192u
#define WIT_MAX_CODES    1024u
#define WIT_MAX_HEADERS  256u       /* BLOCKHASH sees at most 256 blocks back */
#define WIT_CODE_PAD     31u        /* evm_state.h's requirement on `code` */

typedef struct {
    uint32_t magic;          /*  0 */
    uint16_t version;        /*  4 */
    uint16_t flags;          /*  6 */
    uint64_t chain_id;       /*  8 */
    uint64_t fork;           /* 16 — Fork.ord, the argument to eita_set_fork */
    uint32_t n_accounts;     /* 24 */
    uint32_t n_slots;        /* 28 */
    uint32_t n_codes;        /* 32 */
    uint32_t n_headers;      /* 36 — [0] is the anchor, increasing index = older */
    uint32_t n_proof_nodes;  /* 40 */
    uint32_t off_accounts;   /* 44 */
    uint32_t off_slots;      /* 48 */
    uint32_t off_codes;      /* 52 */
    uint32_t off_headers;    /* 56 */
    uint32_t off_proof_nodes;/* 60 */
    uint32_t off_blob;       /* 64 — code bytes, proof nodes, header RLP, tx */
    uint32_t blob_len;       /* 68 */
    uint32_t off_tx;         /* 72 — the candidate transaction, blob-relative */
    uint32_t tx_len;         /* 76 */
    uint32_t total_len;      /* 80 — must equal the buffer length exactly */
    uint32_t reserved;       /* 84 */
} WitHeaderBlock;            /* 88 bytes */

/* A reference into the blob region. */
typedef struct {
    uint32_t off;            /* blob-relative */
    uint32_t len;
} WitBlobRef;

enum {
    WIT_ACCT_EXISTS = 1u << 0,  /* present in the trie (a proof of presence) */
    WIT_ACCT_EMPTY  = 1u << 1,  /* proved ABSENT: nonce/balance/code all zero */
};

typedef struct {
    u256_t   address;        /*   0 — 20 bytes, right-aligned, as EvmState.address */
    u256_t   balance;        /*  32 */
    u256_t   code_hash;      /*  64 — keccak256(code); KECCAK_EMPTY when none */
    u256_t   storage_root;   /*  96 — the root the slot proofs are checked against */
    uint64_t nonce;          /* 128 */
    uint32_t code_index;     /* 136 — into the codes section, or WIT_NONE */
    uint32_t slot_first;     /* 140 — this account's run in the slots section */
    uint32_t slot_count;     /* 144 */
    uint32_t proof_first;    /* 148 — its run in the proof-node section */
    uint32_t proof_count;    /* 152 */
    uint32_t flags;          /* 156 — WIT_ACCT_* */
} WitAccount;                /* 160 bytes, 8-aligned */

typedef struct {
    u256_t   key;            /*  0 */
    u256_t   value;          /* 32 */
    uint32_t account;        /* 64 — into the accounts section */
    uint32_t proof_first;    /* 68 */
    uint32_t proof_count;    /* 72 */
    uint32_t flags;          /* 76 */
} WitSlot;                   /* 80 bytes, 8-aligned */

typedef struct {
    uint32_t blob_off;       /*  0 — the code bytes */
    uint32_t len;            /*  4 — code_size; at least WIT_CODE_PAD zero bytes follow */
    uint32_t pad_len;        /*  8 */
    uint32_t reserved;       /* 12 */
} WitCode;                   /* 16 bytes */

/* The derived fields are a CACHE. `wit_verify` recomputes each one from the
 * RLP and fails on any mismatch, so nothing here is trusted — carrying them
 * only keeps the lookup path from re-parsing RLP. */
typedef struct {
    u256_t   block_hash;     /*  0 — keccak256(rlp) */
    u256_t   state_root;     /* 32 — parsed out of rlp */
    u256_t   parent_hash;    /* 64 — parsed out of rlp */
    uint64_t number;         /* 96 */
    uint64_t timestamp;      /* 104 */
    uint32_t rlp_off;        /* 112 — blob-relative; the header as bytes */
    uint32_t rlp_len;        /* 116 */
} WitBlockHeader;            /* 120 bytes, 8-aligned */

#define WIT_NONE 0xffffffffu

/* ------------------------------------------------------------------------- *
 * The opened bundle
 * ------------------------------------------------------------------------- */
typedef struct {
    const uint8_t        *buf;
    size_t                len;
    const WitHeaderBlock *h;
    const WitAccount     *accounts;
    const WitSlot        *slots;
    const WitCode        *codes;
    const WitBlockHeader *headers;
    const WitBlobRef     *proof_nodes;
    const uint8_t        *blob;
    int                   verified;   /* set only by a successful wit_verify */
} WitBundle;

/* Structural validation: magic, version, every offset and length in bounds,
 * every section 8-aligned, counts within the caps, accounts and slots in
 * canonical ascending order with no duplicates, every index in range, and each
 * code blob's padding present. Verifies NO proof — `verified` stays 0, so
 * every lookup refuses with WIT_E_UNVERIFIED until wit_verify runs.
 *
 * `buf` must outlive `b` and be 8-byte aligned. Nothing is copied. */
WitStatus wit_open(WitBundle *b, const uint8_t *buf, size_t len);

/* The cryptographic check, in the order the trust argument needs:
 *   1. keccak256(anchor header RLP) == headers[0].block_hash
 *   2. state_root / parent_hash / number parsed out of that RLP match the cache
 *   3. headers[i+1].block_hash == headers[i].parent_hash, for the whole chain
 *   4. every account proves against headers[0].state_root
 *   5. every slot proves against its account's storage_root
 *   6. keccak256(code) == account.code_hash, for every account with code
 * On WIT_OK, `verified` is set and the bundle is the state at that root. */
WitStatus wit_verify(WitBundle *b);

/* The anchor the user is shown. Valid after wit_open; meaningful after
 * wit_verify. */
WitStatus wit_anchor(const WitBundle *b, uint64_t *number, u256_t *block_hash);

/* ------------------------------------------------------------------------- *
 * Lookups — total, O(log n), allocation-free, and refusing on a miss
 * ------------------------------------------------------------------------- */
WitStatus wit_find_account(const WitBundle *b, const u256_t *addr,
                           uint32_t *index, const WitAccount **out);
WitStatus wit_find_slot(const WitBundle *b, uint32_t account, const u256_t *key,
                        const u256_t **out);
/* `code` points into the bundle and is already padded, so it can be installed
 * directly as EvmState.code. `len` is code_size. An account with
 * code_hash == KECCAK_EMPTY yields len 0 and a valid pointer. */
WitStatus wit_find_code(const WitBundle *b, uint32_t account,
                        const uint8_t **code, uint64_t *len);
WitStatus wit_find_block_hash(const WitBundle *b, uint64_t number, u256_t *out);
/* The producer's raw copy of the candidate transaction.
 *
 * **These bytes are NOT what the device signs**, and nothing may hash them to
 * produce a signature. The device signs what it ENCODES from the transaction's
 * fields (`wit_tx.h`), so that the thing displayed and the thing signed are
 * one object rather than two paths that can disagree.
 *
 * The only legitimate use of this copy is `wit_tx_crosscheck`: re-encode,
 * compare, refuse on a difference. Carrying it as a second SOURCE would
 * reintroduce exactly the problem the encoder removes. (The field predates
 * that decision, which is why this comment is here rather than the field
 * being gone — a future version should carry the fields instead.) */
WitStatus wit_tx(const WitBundle *b, const uint8_t **tx, uint32_t *len);

#ifdef __cplusplus
}
#endif
#endif /* EITA_WITNESS_H */
