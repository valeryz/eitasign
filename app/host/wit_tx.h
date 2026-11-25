/*
 * wit_tx.h — the transaction, as fields, and the bytes the device signs.
 *
 * ## Why the device encodes rather than parses
 *
 * A signature commits to `keccak256(0x02 ‖ rlp([...]))`. So the device has to
 * produce that byte string. There are two ways round, and they are not
 * equally safe:
 *
 *   PARSE raw bytes      the display comes from the parse, the signature from
 *                        the bytes — two paths, and a parser bug means the
 *                        user saw one transaction and signed another
 *   ENCODE from fields   the signed payload is DERIVED from the displayed
 *                        fields, so display and signature are the same object
 *                        by construction and there is no second path
 *
 * This file is the second. Three things make that decisive rather than
 * stylistic:
 *
 * * **Canonical encoding stops being a problem.** The hard part of RLP
 *   parsing is not structure, it is REJECTING non-canonical input: integers
 *   with leading zeros, long-form lengths where short would do, nested length
 *   arithmetic. Miss one and the device displays a transaction whose hash
 *   differs from the one a node computes. An encoder is canonical by
 *   construction; there is nothing to reject.
 * * **The untrusted-length arithmetic disappears.** An RLP parser over
 *   attacker-controlled bytes is a classic memory-safety target on a 32-bit
 *   MCU. An encoder over already-typed fields has no length it did not
 *   compute itself.
 * * **The producer is never trusted.** Its parse is a transport format, not a
 *   claim. If the host mis-parses, the device encodes and signs what it
 *   DISPLAYED, so the user still got what they approved. The failure mode is
 *   "the intended action does not happen", never "the user signed something
 *   they did not see" — the same class as a witness miss.
 *
 * ## Two rules that follow, and are easy to lose
 *
 * 1. **No producer-supplied hash may ever be signed.** The bundle must carry
 *    no field that is signable directly; `wit_tx_sighash` is the only source.
 * 2. **There must be exactly one path.** If a raw-bytes copy of the
 *    transaction is also carried, it may be used ONLY as a cross-check —
 *    re-encode, compare, refuse on mismatch — never as the thing hashed.
 *    Carrying both as sources reintroduces the dual-path problem this file
 *    exists to remove. (`witness.h`'s `off_tx`/`tx_len` predate this and are
 *    advisory; see the note there.)
 *
 * ## Scope
 *
 * **EIP-1559 (type 2) only.** Legacy, EIP-2930, EIP-4844 blob and EIP-7702
 * set-code transactions each have a different field list, and a different
 * signing-hash shape in the legacy case (EIP-155 folds the chain id in
 * differently). Each is refused by name rather than approximated; adding one
 * is a field list and a prefix, which is why the encoder below is written as
 * a list of items rather than as nine inline calls.
 *
 * The encoder is validated against five real mainnet transactions by
 * reconstructing the SIGNED form and checking it hashes to the transaction
 * hash the chain recorded (test_wit_tx.c) — including one with a four-entry,
 * nine-key access list, one contract creation, and one with 1 KB of calldata.
 */
#ifndef EITA_WIT_TX_H
#define EITA_WIT_TX_H

#include "witness.h"

#ifdef __cplusplus
extern "C" {
#endif

/* EIP-2718 type byte. Only this one is implemented; see the header. */
#define WIT_TX_EIP1559 0x02

/* One access-list entry: an address and a run in the shared key array. */
typedef struct {
    u256_t   address;
    uint32_t key_first;        /* index into WitTx.access_keys */
    uint32_t n_keys;
} WitAccessEntry;

typedef struct {
    uint64_t chain_id;
    uint64_t nonce;
    u256_t   max_priority_fee;
    u256_t   max_fee;
    uint64_t gas_limit;
    /* 0 means a contract creation, which RLP-encodes as the EMPTY STRING —
     * not as twenty zero bytes. Getting that wrong changes the hash. */
    int      has_to;
    u256_t   to;
    u256_t   value;
    const uint8_t        *data;
    uint64_t              data_len;
    const WitAccessEntry *access;
    uint32_t              n_access;
    const u256_t         *access_keys;
    uint32_t              n_access_keys;
} WitTx;

/* `0x02 ‖ rlp([chain_id, nonce, max_priority_fee, max_fee, gas_limit, to,
 *              value, data, access_list])` — the nine-field payload a
 * signature is taken over. Writes into `out` (caller's buffer, `cap` bytes)
 * and sets `*len`. WIT_E_TOO_BIG if it does not fit; nothing is written past
 * `cap`. */
WitStatus wit_tx_sigpayload(const WitTx *t, uint8_t *out, size_t cap, size_t *len);

/* keccak256 of that. The ONLY thing a keystore may be asked to sign. */
WitStatus wit_tx_sighash(const WitTx *t, uint8_t *scratch, size_t cap, u256_t *out);

/* The same with `[y_parity, r, s]` appended — the twelve-field signed form,
 * which is what goes on the wire and what `keccak256` of gives the
 * transaction hash. Needed to hand a signed transaction back to the host, and
 * it is what lets a real mainnet transaction validate this encoder. */
WitStatus wit_tx_signed(const WitTx *t, uint64_t y_parity, const u256_t *r,
                        const u256_t *s, uint8_t *out, size_t cap, size_t *len);

/* keccak256 of the signed form: the transaction hash. */
WitStatus wit_tx_hash(const WitTx *t, uint64_t y_parity, const u256_t *r,
                      const u256_t *s, uint8_t *scratch, size_t cap, u256_t *out);

/* Compare the re-encoded signing payload against a raw copy the producer sent
 * (`wit_tx` in witness.h). This is the ONLY legitimate use of that copy: it
 * turns it from a second source of truth into a check, so a producer whose
 * fields and bytes disagree gets a refusal rather than a signature over
 * whichever one happened to be read. Returns WIT_E_TX_MISMATCH on a
 * difference. Optional — skipping it loses a cross-check, not a guarantee,
 * because the signature follows the fields either way. */
WitStatus wit_tx_crosscheck(const WitTx *t, const uint8_t *raw, uint32_t raw_len,
                            uint8_t *scratch, size_t cap);

#ifdef __cplusplus
}
#endif
#endif /* EITA_WIT_TX_H */
